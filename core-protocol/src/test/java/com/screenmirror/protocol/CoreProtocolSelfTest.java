package com.screenmirror.protocol;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Dependency-free smoke & edge-case suite for {@code :core-protocol}.
 */
public final class CoreProtocolSelfTest {

    public static void main(String[] args) {
        testWirePacketRoundTripAndMtu();
        testXorFecSinglePacketRecoveryWithShortTail();
        testFrameReassemblerBoundaryAndPliCooldown();
        testAdaptiveControllerFpsBeforeResolution();
        testPairingAuthLockoutAndReplayWindow();
        testSpake2P256AndInputEventSmoke();
        System.out.println("CORE_PROTOCOL_SELFTEST: ALL 6 SUITES PASSED");
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError("Assertion failed: " + msg);
        }
    }

    private static void testWirePacketRoundTripAndMtu() {
        byte[] frame = new byte[WirePacket.MAX_PAYLOAD_BYTES * 2 + 123];
        for (int i = 0; i < frame.length; i++) {
            frame[i] = (byte) (i & 0xFF);
        }
        List<WirePacket> frags = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO,
                WirePacket.FLAG_KEYFRAME,
                4,
                100L,
                42L,
                987654321L,
                7,
                frame);
        assertTrue(frags.size() == 3, "expected 3 fragments");
        for (int i = 0; i < frags.size(); i++) {
            byte[] encoded = frags.get(i).encode();
            assertTrue(encoded.length + WirePacket.AEAD_OVERHEAD <= WirePacket.MAX_UDP_DATAGRAM,
                    "outer datagram exceeds 1280 bytes: " + (encoded.length + WirePacket.AEAD_OVERHEAD));
            WirePacket decoded = WirePacket.decode(encoded, 0, encoded.length);
            assertTrue(decoded.frameId == 42L, "frameId mismatch");
            assertTrue(decoded.fragIndex == i && decoded.fragCount == 3, "frag index/count mismatch");
            assertTrue(decoded.isKeyframe(), "keyframe flag lost");
            assertTrue(decoded.isEndOfFrame() == (i == 2), "end-of-frame flag mismatch");
            assertTrue(Arrays.equals(decoded.payload, frags.get(i).payload), "payload mismatch");
        }
    }

    private static void testXorFecSinglePacketRecoveryWithShortTail() {
        byte[] p0 = new byte[WirePacket.MAX_PAYLOAD_BYTES];
        byte[] p1 = new byte[WirePacket.MAX_PAYLOAD_BYTES];
        byte[] p2 = "tail-nal-slice".getBytes(StandardCharsets.UTF_8); // shorter tail fragment
        Arrays.fill(p0, (byte) 0x5A);
        Arrays.fill(p1, (byte) 0x3C);

        List<byte[]> group = new ArrayList<>();
        group.add(p0);
        group.add(p1);
        group.add(p2);

        byte[] parity = XorFec.encodeParity(group);
        assertTrue(parity.length + WirePacket.HEADER_SIZE + WirePacket.AEAD_OVERHEAD <= WirePacket.MAX_UDP_DATAGRAM,
                "FEC parity packet exceeds 1280-byte outer MTU budget");

        // Drop the short tail fragment p2 and recover exact length & bytes
        XorFec.RecoveredPacket recTail = XorFec.recoverSingle(new byte[][] { p0, p1, null }, parity);
        assertTrue(recTail != null && recTail.missingIndex == 2, "failed to recover index 2");
        assertTrue(Arrays.equals(recTail.payload, p2), "recovered tail payload mismatch");

        // Drop p0 and recover
        XorFec.RecoveredPacket recHead = XorFec.recoverSingle(new byte[][] { null, p1, p2 }, parity);
        assertTrue(recHead != null && recHead.missingIndex == 0, "failed to recover index 0");
        assertTrue(Arrays.equals(recHead.payload, p0), "recovered head payload mismatch");

        // Two losses must return null
        assertTrue(XorFec.recoverSingle(new byte[][] { null, p1, null }, parity) == null,
                "double loss should not recover");
    }

    private static void testFrameReassemblerBoundaryAndPliCooldown() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);

        // 1) Frame 1 (keyframe) arrives with 1 of 3 fragments dropped, repaired via XOR FEC
        byte[] frame1Data = new byte[WirePacket.MAX_PAYLOAD_BYTES * 2 + 50];
        for (int i = 0; i < frame1Data.length; i++) {
            frame1Data[i] = (byte) (i * 7);
        }
        List<WirePacket> f1 = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 3, 1L, 1L, 1000L, 1, frame1Data);
        List<byte[]> payloads1 = Arrays.asList(f1.get(0).payload, f1.get(1).payload, f1.get(2).payload);
        WirePacket f1Parity = new WirePacket(
                WirePacket.TYPE_FEC_PARITY, 0, 3, 4L, 1L, 0, 1, 1000L, 1, XorFec.encodeParity(payloads1));

        assertTrue(reassembler.onPacket(f1.get(0), 100L).frame == null, "frame 1 should wait");
        // Drop f1.get(1) intentionally
        assertTrue(reassembler.onPacket(f1.get(2), 102L).frame == null, "frame 1 should wait for parity");
        FrameReassembler.IngestResult r1 = reassembler.onPacket(f1Parity, 104L);
        assertTrue(r1.frame != null && r1.frame.recoveredViaFec, "frame 1 must recover via FEC");
        assertTrue(Arrays.equals(r1.frame.data, frame1Data), "FEC-recovered frame bytes mismatch");
        assertTrue(!r1.requestPli, "no PLI should be emitted on FEC-repaired frame");

        // 2) Frame 2 (P-frame) loses 2 fragments -> incomplete when Frame 3 (P-frame) completes -> triggers PLI
        byte[] f2Data = new byte[WirePacket.MAX_PAYLOAD_BYTES * 2 + 20];
        List<WirePacket> f2 = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, 0, 3, 10L, 2L, 2000L, 2, f2Data);
        reassembler.onPacket(f2.get(0), 200L); // only 1 of 3 arrives

        byte[] f3Data = "small-p-frame".getBytes(StandardCharsets.UTF_8);
        List<WirePacket> f3 = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, 0, 1, 20L, 3L, 3000L, 3, f3Data);
        FrameReassembler.IngestResult r3 = reassembler.onPacket(f3.get(0), 220L);
        assertTrue(r3.frame == null, "P-frame 3 must be dropped while awaiting keyframe after frame 2 loss");
        assertTrue(r3.requestPli, "first unrecoverable loss must emit PLI");
        assertTrue(reassembler.isAwaitingKeyframe(), "must await keyframe");

        // 3) Frame 4 (P-frame) within 350 ms cooldown -> dropped, NO second PLI storm
        List<WirePacket> f4 = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, 0, 1, 21L, 4L, 4000L, 4, f3Data);
        FrameReassembler.IngestResult r4 = reassembler.onPacket(f4.get(0), 300L);
        assertTrue(r4.frame == null, "P-frame 4 must be dropped while awaiting keyframe");
        assertTrue(!r4.requestPli, "PLI must be suppressed within 350 ms cooldown");

        // 4) Frame 5 (P-frame) after 350 ms cooldown -> emits second PLI
        List<WirePacket> f5 = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, 0, 1, 22L, 5L, 5000L, 5, f3Data);
        FrameReassembler.IngestResult r5 = reassembler.onPacket(f5.get(0), 600L);
        assertTrue(r5.frame == null && r5.requestPli, "PLI should re-emit after 350 ms cooldown");

        // 5) Frame 6 (IDR keyframe) arrives -> exits awaitingKeyframe and emits clean frame
        byte[] f6Data = "idr-keyframe".getBytes(StandardCharsets.UTF_8);
        List<WirePacket> f6 = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 1, 23L, 6L, 6000L, 6, f6Data);
        FrameReassembler.IngestResult r6 = reassembler.onPacket(f6.get(0), 620L);
        assertTrue(r6.frame != null && Arrays.equals(r6.frame.data, f6Data), "IDR keyframe must decode");
        assertTrue(!reassembler.isAwaitingKeyframe(), "awaitingKeyframe should clear on IDR");
    }

    private static void testAdaptiveControllerFpsBeforeResolution() {
        AdaptiveController ctrl = new AdaptiveController();
        AdaptiveController.EncoderProfile p0 = ctrl.currentProfile();
        assertTrue(p0.targetFps == 60 && p0.width == 1920 && p0.height == 1080, "expected 1080p60 start");

        // First heavy congestion event: drops FPS 60 -> 30 BEFORE scaling resolution
        AdaptiveController.EncoderProfile p1 = ctrl.update(75.0, 0.05, 0.1, 3, 0);
        assertTrue(p1.targetFps == 30, "expected FPS step-down to 30 first");
        assertTrue(p1.width == 1920 && p1.height == 1080, "resolution must stay 1080p on first step-down");
        assertTrue(p1.fecGroupSize == 4, "FEC should tighten to 4 under heavy loss");

        // Sustained heavy congestion at 30 FPS eventually scales resolution down to 720p
        ctrl.update(80.0, 0.06, 0.1, 2, 0);
        AdaptiveController.EncoderProfile p3 = ctrl.update(85.0, 0.06, 0.1, 2, 0);
        assertTrue(p3.width == 1280 && p3.height == 720 && p3.resolutionChanged, "expected 720p downscale");
    }

    private static void testPairingAuthLockoutAndReplayWindow() {
        PairingAuth auth = new PairingAuth();
        byte[] key = auth.getSessionKeyCopy();
        assertTrue(key.length == 32, "session key must be 256 bits");

        // 5 failed attempts trigger 30s lockout
        for (int i = 0; i < PairingAuth.MAX_PIN_ATTEMPTS; i++) {
            assertTrue(auth.verifyPin("000000-wrong", 1000L + i) == null, "wrong PIN must fail");
        }
        assertTrue(auth.isLockedOut(1010L), "must lock out after 5 bad attempts");

        String rotatedPin = auth.rotatePairingSecret();
        assertTrue(rotatedPin.length() == 6, "PIN must be 6 digits");
        assertTrue(auth.verifyPin(rotatedPin, 2000L) != null, "valid PIN must yield session key");

        // Replay window test
        PairingAuth.ReplayWindow rw = new PairingAuth.ReplayWindow();
        assertTrue(!rw.accept(0L), "nonce 0 must be rejected");
        assertTrue(rw.accept(10L), "nonce 10 accepted");
        assertTrue(!rw.accept(10L), "duplicate nonce 10 rejected");
        assertTrue(rw.accept(8L), "out-of-order nonce 8 within 64-window accepted");
        assertTrue(!rw.accept(8L), "duplicate nonce 8 rejected");
        assertTrue(rw.accept(100L), "nonce 100 advances window");
        assertTrue(!rw.accept(20L), "stale nonce 20 outside 64-window rejected");
    }

    private static void testSpake2P256AndInputEventSmoke() {
        PairingAuth.P256Curve.EcPoint g = PairingAuth.P256Curve.G;
        assertTrue(PairingAuth.P256Curve.isOnCurve(g), "G must be on P-256");
        assertTrue(PairingAuth.P256Curve.isOnCurve(PairingAuth.P256Curve.M), "M must be on P-256");
        assertTrue(PairingAuth.P256Curve.isOnCurve(PairingAuth.P256Curve.N), "N must be on P-256");
        assertTrue(g.multiply(PairingAuth.P256Curve.ORDER).isInfinity(), "ORDER * G == O");

        PairingAuth rxAuth = new PairingAuth();
        String pin = rxAuth.rotatePairingSecret();
        PairingAuth.SenderHandshake tx = new PairingAuth.SenderHandshake(pin);
        byte caps = (byte) (PairingAuth.CODEC_CAP_H264 | PairingAuth.CODEC_CAP_HEVC);
        byte[] hello = tx.createHelloPayload(caps);
        byte[] challenge = rxAuth.handleAuthHello("192.168.1.40:5555", hello, caps, 1000L);
        assertTrue(challenge != null, "SPAKE2 challenge generated");
        byte[] proof = tx.processChallengeAndCreateAuth(pin, challenge);
        PairingAuth.ReceiverAuthResult rxRes = rxAuth.handleClientAuthProof("192.168.1.40:5555", proof, 1005L);
        assertTrue(rxRes != null, "SPAKE2 receiver auth succeeded");
        PairingAuth.DirectionalKeys txKeys = tx.verifyServerOkAndFinish(rxRes.serverOkPayload);
        assertTrue(txKeys != null, "SPAKE2 mutual confirmation succeeded");
        assertTrue(Arrays.equals(txKeys.txKey, rxRes.keys.rxKey), "SPAKE2 S->R keys match");
        assertTrue(Arrays.equals(txKeys.rxKey, rxRes.keys.txKey), "SPAKE2 R->S keys match");
        txKeys.zeroizeAll();
        rxRes.keys.zeroizeAll();

        byte[] inputPayload = WirePacket.encodeInputEventPayload(
                WirePacket.INPUT_ACTION_TAP, 32768, 49152, 123456L);
        WirePacket pkt = new WirePacket(WirePacket.TYPE_INPUT_EVENT, 0, 0, 99L, 0L, 0, 1, 5000L, 0, inputPayload);
        WirePacket dec = WirePacket.decode(pkt.encode(), 0, pkt.encodedLength());
        WirePacket.InputEvent ev = WirePacket.decodeInputEventPayload(dec.payload);
        assertTrue(ev.action == WirePacket.INPUT_ACTION_TAP
                && ev.normX == 32768
                && ev.normY == 49152
                && ev.timestampMs == 123456L,
                "TYPE_INPUT_EVENT round-trip failed");
    }
}
