package com.screenmirror.protocol;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Comprehensive QA edge-case and regression test suite for {@code :core-protocol}.
 *
 * <p>Covers wire boundaries, uint16/uint32 wraparound, out-of-order &amp; multi-loss FEC,
 * reassembler memory/allocation bounds, adaptive thermal/oscillation edge cases, and
 * pairing lockout / anti-replay boundary conditions.
 */
public final class QaEdgeCaseTest {

    private static int passed = 0;
    private static int failed = 0;
    private static final List<String> failures = new ArrayList<>();

    public static void main(String[] args) {
        run("A1_WirePacketZeroLengthTruncatedAndNullInputs", QaEdgeCaseTest::testWirePacketZeroLengthTruncatedAndNullInputs);
        run("A2_WirePacketOversizedAndMtuBoundaries", QaEdgeCaseTest::testWirePacketOversizedAndMtuBoundaries);
        run("A3_WirePacketUint16Uint32AndTimestampWrapAround", QaEdgeCaseTest::testWirePacketUint16Uint32AndTimestampWrapAround);
        run("A4_WirePacketAuthLockedRoundTripAndBounds", QaEdgeCaseTest::testWirePacketAuthLockedRoundTripAndBounds);
        run("A5_WirePacketHevcCodecFlagRoundTrip", QaEdgeCaseTest::testWirePacketHevcCodecFlagRoundTrip);
        run("A6_WirePacketInputEventRoundTripAndBounds", QaEdgeCaseTest::testWirePacketInputEventRoundTripAndBounds);
        run("A7_WirePacketControlVolumeRoundTripAndBounds", QaEdgeCaseTest::testWirePacketControlVolumeRoundTripAndBounds);

        run("B1_XorFecBoundaryGroupSizesAndZeroLengthPayloads", QaEdgeCaseTest::testXorFecBoundaryGroupSizesAndZeroLengthPayloads);
        run("B2_XorFecMalformedAndMultiLossRecoveryFailure", QaEdgeCaseTest::testXorFecMalformedAndMultiLossRecoveryFailure);

        run("C1_FrameReassemblerOutOfOrderFragmentsWithinFrame", QaEdgeCaseTest::testFrameReassemblerOutOfOrderFragmentsWithinFrame);
        run("C2_FrameReassemblerMultiLossVsFecRecoveryAndCooldown", QaEdgeCaseTest::testFrameReassemblerMultiLossVsFecRecoveryAndCooldown);
        run("C3_FrameReassemblerMemoryAndAllocationBounds", QaEdgeCaseTest::testFrameReassemblerMemoryAndAllocationBounds);
        run("C4_FrameReassemblerUint32FrameIdWrapAround", QaEdgeCaseTest::testFrameReassemblerUint32FrameIdWrapAround);
        run("C5_FrameReassemblerOutOfOrderParityBeforeData", QaEdgeCaseTest::testFrameReassemblerOutOfOrderParityBeforeData);
        run("C6_FrameReassemblerOutOfOrderFrameEvictionOrder", QaEdgeCaseTest::testFrameReassemblerOutOfOrderFrameEvictionOrder);
        run("C7_FrameReassemblerMultiGroupKeyframeFec", QaEdgeCaseTest::testFrameReassemblerMultiGroupKeyframeFec);
        run("C8_FrameReassemblerTailSingleFragmentFecRecovery", QaEdgeCaseTest::testFrameReassemblerTailSingleFragmentFecRecovery);

        run("D1_AdaptiveControllerCongestionRecoveryAndOscillation", QaEdgeCaseTest::testAdaptiveControllerCongestionRecoveryAndOscillation);
        run("D2_AdaptiveControllerThermalThrottling", QaEdgeCaseTest::testAdaptiveControllerThermalThrottling);
        run("D3_AdaptiveControllerInfinityAndNaNRttResilience", QaEdgeCaseTest::testAdaptiveControllerInfinityAndNaNRttResilience);
        run("D4_AdaptiveControllerFecRepairThresholdAndStepping", QaEdgeCaseTest::testAdaptiveControllerFecRepairThresholdAndStepping);
        run("D5_AdaptiveControllerOrientationAwareScalingAndPresetCap", QaEdgeCaseTest::testAdaptiveControllerOrientationAwareScalingAndPresetCap);
        run("D6_AdaptiveControllerQualityPresetsAnd20MbpsBounds", QaEdgeCaseTest::testAdaptiveControllerQualityPresetsAnd20MbpsBounds);
        run("D7_AdaptiveControllerStepUpCooldownPreventsOscillation", QaEdgeCaseTest::testAdaptiveControllerStepUpCooldownPreventsOscillation);
        run("D8_AdaptiveControllerSharpTextPreset", QaEdgeCaseTest::testAdaptiveControllerSharpTextPreset);

        run("E1_PairingAuthLockoutExpiryAndRotation", QaEdgeCaseTest::testPairingAuthLockoutExpiryAndRotation);
        run("E2_PairingAuthReplayWindowBoundariesAndWrap", QaEdgeCaseTest::testPairingAuthReplayWindowBoundariesAndWrap);
        run("E3_PairingAuthPerPeerLockoutIsolationAndBounds", QaEdgeCaseTest::testPairingAuthPerPeerLockoutIsolationAndBounds);
        run("E4_P256ArithmeticAndSpake2RoundTrip", QaEdgeCaseTest::testP256ArithmeticAndSpake2RoundTrip);
        run("E5_ReplayWindowWraparoundAndConstantTimePinEdgeCases", QaEdgeCaseTest::testReplayWindowWraparoundAndConstantTimePinEdgeCases);

        System.out.println("========================================");
        System.out.println("QA_EDGE_CASE_TEST SUMMARY: passed=" + passed + ", failed=" + failed + ", total=" + (passed + failed));
        for (String f : failures) {
            System.out.println("  FAIL: " + f);
        }
        if (failed > 0) {
            System.exit(1);
        }
    }

    private static void run(String name, Runnable body) {
        try {
            body.run();
            passed++;
            System.out.println("[PASS] " + name);
        } catch (Throwable t) {
            failed++;
            String detail = name + " -> " + t.getClass().getSimpleName() + ": " + t.getMessage();
            failures.add(detail);
            System.out.println("[FAIL] " + detail);
        }
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void assertThrows(Class<? extends Throwable> expected, Runnable action, String msg) {
        try {
            action.run();
        } catch (Throwable t) {
            if (expected.isInstance(t)) {
                return;
            }
            throw new AssertionError(msg + " (wrong exception: " + t.getClass().getName() + ")", t);
        }
        throw new AssertionError(msg + " (expected " + expected.getSimpleName() + " but succeeded)");
    }

    // ---- Group A: WirePacket ----

    private static void testWirePacketZeroLengthTruncatedAndNullInputs() {
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(null, 0, 0), "null buffer");
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(new byte[0], 0, 0), "0-byte buffer");
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(new byte[27], 0, 27), "27-byte truncated header");
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(new byte[28], -1, 28), "negative offset");
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(new byte[28], 1, 28), "offset+length OOB");

        // Unsupported version
        byte[] badVer = new WirePacket(WirePacket.TYPE_PING, 0, 0, 1L, 1L, 0, 1, 0L, 0, new byte[0]).encode();
        badVer[0] = 2;
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(badVer, 0, badVer.length), "unsupported version 2");
        badVer[0] = 0;
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(badVer, 0, badVer.length), "unsupported version 0");

        // Payload length header mismatch
        byte[] mismatch = new WirePacket(WirePacket.TYPE_PING, 0, 0, 1L, 1L, 0, 1, 0L, 0, new byte[4]).encode();
        ByteBuffer.wrap(mismatch).order(ByteOrder.BIG_ENDIAN).putShort(26, (short) 10);
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(mismatch, 0, mismatch.length), "payloadLen mismatch");

        // Invalid video fragCount / fragIndex
        byte[] zeroFragCount = new WirePacket(WirePacket.TYPE_VIDEO, 0, 0, 1L, 1L, 0, 0, 0L, 0, new byte[1]).encode();
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(zeroFragCount, 0, zeroFragCount.length), "video fragCount=0");

        byte[] badFragIdx = new WirePacket(WirePacket.TYPE_VIDEO, 0, 0, 1L, 1L, 2, 2, 0L, 0, new byte[1]).encode();
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(badFragIdx, 0, badFragIdx.length), "video fragIndex>=fragCount");

        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_VIDEO, 0, 0, 1L, 1L, 0, 1, 0L, 0, null),
                "null payload");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.fragmentFrame(WirePacket.TYPE_VIDEO, 0, 0, 1L, 1L, 0L, 0, null),
                "fragmentFrame null");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.fragmentFrame(WirePacket.TYPE_VIDEO, 0, 0, 1L, 1L, 0L, 0, new byte[0]),
                "fragmentFrame 0-length");
    }

    private static void testWirePacketOversizedAndMtuBoundaries() {
        byte[] maxVideoPayload = new byte[WirePacket.MAX_PAYLOAD_BYTES];
        WirePacket maxVideo = new WirePacket(WirePacket.TYPE_VIDEO, 0, 1, 1L, 1L, 0, 1, 123L, 1, maxVideoPayload);
        assertTrue(maxVideo.encodedLength() == 1254, "max video encodedLength must be 1254");
        assertTrue(maxVideo.encodedLength() + WirePacket.AEAD_OVERHEAD <= WirePacket.MAX_UDP_DATAGRAM, "must fit 1280 MTU");

        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_VIDEO, 0, 1, 1L, 1L, 0, 1, 123L, 1, new byte[WirePacket.MAX_PAYLOAD_BYTES + 1]),
                "video payload 1227 must fail");

        byte[] maxParityPayload = new byte[WirePacket.MAX_PAYLOAD_BYTES + 2];
        WirePacket maxParity = new WirePacket(WirePacket.TYPE_FEC_PARITY, 0, 1, 1L, 1L, 0, 1, 123L, 1, maxParityPayload);
        assertTrue(maxParity.encodedLength() == WirePacket.MAX_INNER_PACKET, "max parity encodedLength must be 1256");
        assertTrue(maxParity.encodedLength() + WirePacket.AEAD_OVERHEAD == WirePacket.MAX_UDP_DATAGRAM, "outer datagram == 1280");
        WirePacket decodedMaxParity = WirePacket.decode(maxParity.encode(), 0, maxParity.encodedLength());
        assertTrue(decodedMaxParity.payload.length == 1228, "max parity decode");

        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_FEC_PARITY, 0, 1, 1L, 1L, 0, 1, 123L, 1, new byte[WirePacket.MAX_PAYLOAD_BYTES + 3]),
                "parity payload 1229 must fail");

        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decode(new byte[WirePacket.MAX_UDP_DATAGRAM + 1], 0, WirePacket.MAX_UDP_DATAGRAM + 1),
                "1281-byte packet must fail");

        // 0-length valid video packet decode
        WirePacket zeroVideo = new WirePacket(WirePacket.TYPE_VIDEO, 0, 0, 1L, 1L, 0, 1, 0L, 0, new byte[0]);
        WirePacket decodedZero = WirePacket.decode(zeroVideo.encode(), 0, zeroVideo.encodedLength());
        assertTrue(decodedZero.payload.length == 0, "0-byte video payload decode");
    }

    private static void testWirePacketUint16Uint32AndTimestampWrapAround() {
        WirePacket maxVideoFields = new WirePacket(
                WirePacket.TYPE_VIDEO,
                WirePacket.FLAG_KEYFRAME | WirePacket.FLAG_END_OF_FRAME,
                0xFF,
                0xFFFFFFFFL,
                0xFFFFFFFFL,
                WirePacket.MAX_FRAGMENTS_PER_FRAME - 1,
                WirePacket.MAX_FRAGMENTS_PER_FRAME,
                Long.MIN_VALUE,
                0xFFFF,
                new byte[] { 0x42 });
        byte[] rawVideo = maxVideoFields.encode();
        WirePacket dec = WirePacket.decode(rawVideo, 0, rawVideo.length);
        assertTrue(dec.fecGroupSize == 0xFF, "fecGroupSize 255");
        assertTrue(dec.seqNum == 0xFFFFFFFFL, "seqNum uint32 max");
        assertTrue(dec.frameId == 0xFFFFFFFFL, "frameId uint32 max");
        assertTrue(dec.fragIndex == WirePacket.MAX_FRAGMENTS_PER_FRAME - 1, "fragIndex max valid");
        assertTrue(dec.fragCount == WirePacket.MAX_FRAGMENTS_PER_FRAME, "fragCount MAX_FRAGMENTS_PER_FRAME");
        assertTrue(dec.timestampUs == Long.MIN_VALUE, "timestampUs MIN_VALUE");
        assertTrue(dec.fecGroupId == 0xFFFF, "fecGroupId uint16 max");

        // Reject TYPE_VIDEO decode when fragCount > MAX_FRAGMENTS_PER_FRAME
        byte[] overMaxFrag = new WirePacket(
                WirePacket.TYPE_VIDEO, 0, 1, 1L, 1L, 0, WirePacket.MAX_FRAGMENTS_PER_FRAME + 1, 0L, 0, new byte[] { 1 }).encode();
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decode(overMaxFrag, 0, overMaxFrag.length),
                "video fragCount > MAX_FRAGMENTS_PER_FRAME must fail decode");

        // Non-video packet still preserves full uint16 header fields
        byte[] maxNonVideo = new WirePacket(
                WirePacket.TYPE_AUDIO, 0, 0xFF, 0xFFFFFFFFL, 0xFFFFFFFFL, 0xFFFE, 0xFFFF, Long.MIN_VALUE, 0xFFFF, new byte[] { 0x42 }).encode();
        WirePacket decNonVideo = WirePacket.decode(maxNonVideo, 0, maxNonVideo.length);
        assertTrue(decNonVideo.fragIndex == 0xFFFE && decNonVideo.fragCount == 0xFFFF, "uint16 header fields");

        // fragmentFrame uint32 seqNum wraparound 0xFFFFFFFF -> 0 -> 1
        byte[] threeFragsData = new byte[WirePacket.MAX_PAYLOAD_BYTES * 2 + 10];
        List<WirePacket> frags = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, 0, 3, 0xFFFFFFFFL, 0xFFFFFFFFL, Long.MAX_VALUE, 0xFFFF, threeFragsData);
        assertTrue(frags.size() == 3, "expected 3 frags");
        assertTrue(frags.get(0).seqNum == 0xFFFFFFFFL, "seq 0");
        assertTrue(frags.get(1).seqNum == 0L, "seq 1 wrapped to 0");
        assertTrue(frags.get(2).seqNum == 1L, "seq 2 wrapped to 1");
        assertTrue(frags.get(0).timestampUs == Long.MAX_VALUE, "timestamp MAX_VALUE");

        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_VIDEO, 0, 1, 0L, 0L, -1, 1, 0L, 0, new byte[1]),
                "negative fragIndex");
        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_VIDEO, 0, 1, 0L, 0L, 0, 0x10000, 0L, 0, new byte[1]),
                "fragCount > 0xFFFF");
    }

    private static void testWirePacketAuthLockedRoundTripAndBounds() {
        assertTrue(WirePacket.TYPE_AUTH_LOCKED == 0x13, "TYPE_AUTH_LOCKED must be 0x13");
        byte[] payload32 = WirePacket.encodeAuthLockedPayload(45L);
        assertTrue(payload32.length == 4, "4-byte uint32 payload");
        WirePacket pkt32 = new WirePacket(WirePacket.TYPE_AUTH_LOCKED, 0, 0, 7L, 0L, 0, 1, 0L, 0, payload32);
        WirePacket dec32 = WirePacket.decode(pkt32.encode(), 0, pkt32.encodedLength());
        assertTrue(dec32.type == WirePacket.TYPE_AUTH_LOCKED, "decoded type");
        assertTrue(WirePacket.decodeAuthLockedSeconds(dec32.payload) == 45L, "decoded 45s");

        byte[] payload16 = ByteBuffer.allocate(2).order(ByteOrder.BIG_ENDIAN).putShort((short) 120).array();
        WirePacket pkt16 = new WirePacket(WirePacket.TYPE_AUTH_LOCKED, 0, 0, 8L, 0L, 0, 1, 0L, 0, payload16);
        WirePacket dec16 = WirePacket.decode(pkt16.encode(), 0, pkt16.encodedLength());
        assertTrue(WirePacket.decodeAuthLockedSeconds(dec16.payload) == 120L, "decoded 120s uint16");

        for (int badLen : new int[] { 0, 1, 3, 5 }) {
            byte[] badRaw = new WirePacket(WirePacket.TYPE_AUTH_LOCKED, 0, 0, 9L, 0L, 0, 1, 0L, 0, new byte[badLen]).encode();
            assertThrows(IllegalArgumentException.class,
                    () -> WirePacket.decode(badRaw, 0, badRaw.length),
                    "TYPE_AUTH_LOCKED length " + badLen + " must be rejected");
        }
    }

    private static void testWirePacketHevcCodecFlagRoundTrip() {
        assertTrue(WirePacket.FLAG_CODEC_HEVC == 0x20, "FLAG_CODEC_HEVC must be 0x20");
        byte[] payload = new byte[] { 0x40, 0x01, 0x0C, 0x01 };
        WirePacket pkt = new WirePacket(
                WirePacket.TYPE_VIDEO,
                WirePacket.FLAG_KEYFRAME | WirePacket.FLAG_END_OF_FRAME | WirePacket.FLAG_CODEC_HEVC,
                8, 15L, 3L, 0, 1, 456_000L, 1, payload);
        WirePacket dec = WirePacket.decode(pkt.encode(), 0, pkt.encodedLength());
        assertTrue((dec.flags & WirePacket.FLAG_CODEC_HEVC) != 0, "FLAG_CODEC_HEVC must survive round-trip");
        assertTrue(dec.isKeyframe() && dec.isEndOfFrame(), "keyframe and EOF flags preserved");
    }

    private static void testWirePacketInputEventRoundTripAndBounds() {
        assertTrue(WirePacket.TYPE_INPUT_EVENT == 0x14, "TYPE_INPUT_EVENT must be 0x14");
        for (int action : new int[] { WirePacket.INPUT_ACTION_HIDE, WirePacket.INPUT_ACTION_MOVE, WirePacket.INPUT_ACTION_TAP }) {
            byte[] payload = WirePacket.encodeInputEventPayload(action, 0, 65535, 0xABCD1234L);
            assertTrue(payload.length == 12, "TYPE_INPUT_EVENT payload must be 12 bytes");
            WirePacket pkt = new WirePacket(WirePacket.TYPE_INPUT_EVENT, 0, 0, 1L, 0L, 0, 1, 900L, 0, payload);
            WirePacket dec = WirePacket.decode(pkt.encode(), 0, pkt.encodedLength());
            WirePacket.InputEvent ev = WirePacket.decodeInputEventPayload(dec.payload);
            assertTrue(ev.action == action && ev.normX == 0 && ev.normY == 65535 && ev.timestampMs == 0xABCD1234L,
                    "input event round-trip failed for action=" + action);
        }

        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.encodeInputEventPayload(3, 100, 100),
                "action=3 must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.encodeInputEventPayload(-1, 100, 100),
                "action=-1 must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.encodeInputEventPayload(1, -1, 100),
                "normX=-1 must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.encodeInputEventPayload(1, 100, 65536),
                "normY=65536 must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decodeInputEventPayload(null),
                "null input event payload must be rejected");

        // uint32 timestampMs max (0xFFFFFFFFL) and non-zero reserved trailing bytes
        byte[] maxTsPayload = WirePacket.encodeInputEventPayload(WirePacket.INPUT_ACTION_TAP, 32768, 16384, 0xFFFFFFFFL);
        maxTsPayload[9] = 0x7F;
        WirePacket maxTsPkt = new WirePacket(WirePacket.TYPE_INPUT_EVENT, 0, 0, 2L, 0L, 0, 1, 1000L, 0, maxTsPayload);
        WirePacket decMaxTs = WirePacket.decode(maxTsPkt.encode(), 0, maxTsPkt.encodedLength());
        WirePacket.InputEvent maxTsEv = WirePacket.decodeInputEventPayload(decMaxTs.payload);
        assertTrue(maxTsEv.action == WirePacket.INPUT_ACTION_TAP
                && maxTsEv.normX == 32768
                && maxTsEv.normY == 16384
                && maxTsEv.timestampMs == 0xFFFFFFFFL,
                "uint32 max timestampMs round-trip failed");

        // Invalid action byte (3 and 255) rejected by WirePacket.decode
        for (int badAction : new int[] { 3, 255 }) {
            byte[] badActionRaw = new WirePacket(
                    WirePacket.TYPE_INPUT_EVENT, 0, 0, 3L, 0L, 0, 1, 0L, 0,
                    WirePacket.encodeInputEventPayload(WirePacket.INPUT_ACTION_MOVE, 10, 20, 0L)).encode();
            badActionRaw[WirePacket.HEADER_SIZE] = (byte) badAction;
            assertThrows(IllegalArgumentException.class,
                    () -> WirePacket.decode(badActionRaw, 0, badActionRaw.length),
                    "TYPE_INPUT_EVENT decode must reject action=" + badAction);
        }

        for (int badLen : new int[] { 0, 5, 11, 13, 64 }) {
            byte[] badPkt = new byte[WirePacket.HEADER_SIZE + badLen];
            ByteBuffer bb = ByteBuffer.wrap(badPkt).order(ByteOrder.BIG_ENDIAN);
            bb.put((byte) WirePacket.PROTOCOL_VERSION);
            bb.put((byte) WirePacket.TYPE_INPUT_EVENT);
            bb.put((byte) 0);
            bb.put((byte) 0);
            bb.putInt(1);
            bb.putInt(0);
            bb.putShort((short) 0);
            bb.putShort((short) 1);
            bb.putLong(0L);
            bb.putShort((short) 0);
            bb.putShort((short) badLen);
            assertThrows(IllegalArgumentException.class,
                    () -> WirePacket.decode(badPkt, 0, badPkt.length),
                    "TYPE_INPUT_EVENT with length " + badLen + " must be rejected");
        }
    }

    // ---- Group B: XorFec ----

    private static void testXorFecBoundaryGroupSizesAndZeroLengthPayloads() {
        assertThrows(IllegalArgumentException.class, () -> XorFec.encodeParity(null), "null FEC list");
        assertThrows(IllegalArgumentException.class, () -> XorFec.encodeParity(new ArrayList<>()), "empty FEC list");

        List<byte[]> maxGroup = new ArrayList<>(255);
        for (int i = 0; i < 255; i++) {
            maxGroup.add(new byte[] { (byte) i });
        }
        byte[] maxParity = XorFec.encodeParity(maxGroup);
        byte[][] slots255 = new byte[255][];
        for (int i = 0; i < 255; i++) {
            slots255[i] = (i == 123) ? null : maxGroup.get(i);
        }
        XorFec.RecoveredPacket rec255 = XorFec.recoverSingle(slots255, maxParity);
        assertTrue(rec255 != null && rec255.missingIndex == 123 && rec255.payload.length == 1 && rec255.payload[0] == 123,
                "255-packet FEC recovery failed");

        maxGroup.add(new byte[] { 1 });
        assertThrows(IllegalArgumentException.class, () -> XorFec.encodeParity(maxGroup), "256-packet FEC must fail");

        assertThrows(IllegalArgumentException.class,
                () -> XorFec.encodeParity(Arrays.asList(new byte[WirePacket.MAX_PAYLOAD_BYTES + 1])),
                "oversized FEC payload must fail");

        // Zero-length packet recovery
        byte[] p0 = new byte[0];
        byte[] p1 = new byte[WirePacket.MAX_PAYLOAD_BYTES];
        Arrays.fill(p1, (byte) 0xA5);
        byte[] p2 = new byte[] { 1, 2, 3, 4, 5 };
        byte[] parity = XorFec.encodeParity(Arrays.asList(p0, p1, p2));

        XorFec.RecoveredPacket rec0 = XorFec.recoverSingle(new byte[][] { null, p1, p2 }, parity);
        assertTrue(rec0 != null && rec0.missingIndex == 0 && rec0.payload.length == 0, "0-length payload recovery");

        XorFec.RecoveredPacket rec1 = XorFec.recoverSingle(new byte[][] { p0, null, p2 }, parity);
        assertTrue(rec1 != null && rec1.missingIndex == 1 && Arrays.equals(rec1.payload, p1), "max-length payload recovery");

        // 1-packet FEC group
        byte[] singleParity = XorFec.encodeParity(Arrays.asList(p2));
        XorFec.RecoveredPacket recSingle = XorFec.recoverSingle(new byte[][] { null }, singleParity);
        assertTrue(recSingle != null && Arrays.equals(recSingle.payload, p2), "1-packet FEC recovery");
    }

    private static void testXorFecMalformedAndMultiLossRecoveryFailure() {
        byte[] p0 = new byte[] { 10, 20, 30 };
        byte[] p1 = new byte[] { 40, 50 };
        byte[] parity = XorFec.encodeParity(Arrays.asList(p0, p1));

        assertTrue(XorFec.recoverSingle(null, parity) == null, "null slots");
        assertTrue(XorFec.recoverSingle(new byte[][] { p0, p1 }, null) == null, "null parity");
        assertTrue(XorFec.recoverSingle(new byte[][] { p0, null }, new byte[1]) == null, "1-byte parity");
        assertTrue(XorFec.recoverSingle(new byte[][] { p0, p1 }, parity) == null, "0 missing packets");
        assertTrue(XorFec.recoverSingle(new byte[][] { null, null }, parity) == null, "2 missing packets");
        assertTrue(XorFec.recoverSingle(new byte[0][], parity) == null, "empty slots");

        // Corrupt parity length header -> recoveredLen > acc.length
        byte[] corruptLen = Arrays.copyOf(parity, parity.length);
        corruptLen[0] = (byte) 0x7F;
        corruptLen[1] = (byte) 0xFF;
        assertTrue(XorFec.recoverSingle(new byte[][] { p0, null }, corruptLen) == null, "corrupt length > acc.length");

        // Parity shorter than surviving packet
        byte[] shortParity = new byte[] { 0, 1, 0x55 };
        assertTrue(XorFec.recoverSingle(new byte[][] { p0, null }, shortParity) == null, "parity shorter than data packet");
    }

    // ---- Group C: FrameReassembler ----

    private static void testFrameReassemblerOutOfOrderFragmentsWithinFrame() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        byte[] frameData = new byte[WirePacket.MAX_PAYLOAD_BYTES * 4 + 333];
        for (int i = 0; i < frameData.length; i++) {
            frameData[i] = (byte) ((i * 13) ^ 0x5A);
        }
        List<WirePacket> frags = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 5, 1L, 10L, 5000L, 1, frameData);
        assertTrue(frags.size() == 5, "expected 5 frags");

        // Deliver out of order + duplicate fragment 2
        assertTrue(reassembler.onPacket(frags.get(4), 100L).frame == null, "wait");
        assertTrue(reassembler.onPacket(frags.get(2), 101L).frame == null, "wait");
        assertTrue(reassembler.onPacket(frags.get(2), 102L).frame == null, "duplicate must not advance count");
        assertTrue(reassembler.onPacket(frags.get(0), 103L).frame == null, "wait");
        assertTrue(reassembler.onPacket(frags.get(3), 104L).frame == null, "wait");

        // Bogus fragCount for same frameId must be ignored safely
        WirePacket badFragCount = new WirePacket(WirePacket.TYPE_VIDEO, 0, 5, 99L, 10L, 0, 99, 5000L, 1, new byte[4]);
        assertTrue(reassembler.onPacket(badFragCount, 104L).frame == null, "bad fragCount ignored");

        FrameReassembler.IngestResult done = reassembler.onPacket(frags.get(1), 105L);
        assertTrue(done.frame != null && !done.requestPli, "frame must assemble cleanly");
        assertTrue(Arrays.equals(done.frame.data, frameData), "out-of-order reassembled bytes mismatch");
    }

    private static void testFrameReassemblerMultiLossVsFecRecoveryAndCooldown() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        byte[] data = new byte[WirePacket.MAX_PAYLOAD_BYTES * 3 + 77];
        for (int i = 0; i < data.length; i++) data[i] = (byte) i;

        // Frame 1 (keyframe, 4 frags, fecGroupSize=4): lose frag 2, recover via parity
        List<WirePacket> f1 = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 4, 1L, 1L, 100L, 1, data);
        byte[] p1 = XorFec.encodeParity(Arrays.asList(f1.get(0).payload, f1.get(1).payload, f1.get(2).payload, f1.get(3).payload));
        WirePacket parity1 = new WirePacket(WirePacket.TYPE_FEC_PARITY, 0, 4, 5L, 1L, 0, 1, 100L, 1, p1);
        reassembler.onPacket(f1.get(0), 10L);
        reassembler.onPacket(f1.get(1), 11L);
        reassembler.onPacket(f1.get(3), 12L);
        FrameReassembler.IngestResult r1 = reassembler.onPacket(parity1, 13L);
        assertTrue(r1.frame != null && r1.frame.recoveredViaFec, "single drop must recover");
        assertTrue(Arrays.equals(r1.frame.data, data), "FEC recovered data mismatch");

        // Frame 2 (P-frame, 4 frags): lose 2 frags -> unrecoverable even with parity
        List<WirePacket> f2 = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, 0, 4, 10L, 2L, 200L, 2, data);
        byte[] p2 = XorFec.encodeParity(Arrays.asList(f2.get(0).payload, f2.get(1).payload, f2.get(2).payload, f2.get(3).payload));
        WirePacket parity2 = new WirePacket(WirePacket.TYPE_FEC_PARITY, 0, 4, 15L, 2L, 0, 1, 200L, 2, p2);
        reassembler.onPacket(f2.get(0), 20L);
        reassembler.onPacket(f2.get(3), 21L);
        assertTrue(reassembler.onPacket(parity2, 22L).frame == null, "double drop cannot recover");

        // Frame 3 (P-frame): completes -> evicts frame 2, enters awaitingKeyframe, emits PLI
        WirePacket f3 = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_END_OF_FRAME, 1, 20L, 3L, 0, 1, 300L, 3, new byte[] { 1 });
        FrameReassembler.IngestResult r3 = reassembler.onPacket(f3, 30L);
        assertTrue(r3.frame == null && r3.requestPli && reassembler.isAwaitingKeyframe(), "must drop P-frame and emit PLI");

        // SPS/PPS config packet during awaitingKeyframe MUST still pass through without clearing awaitingKeyframe
        WirePacket sps = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_CONFIG_SPS_PPS | WirePacket.FLAG_END_OF_FRAME, 1, 21L, 4L, 0, 1, 310L, 4, new byte[] { 0x67, 0x42 });
        FrameReassembler.IngestResult r4 = reassembler.onPacket(sps, 40L);
        assertTrue(r4.frame != null && (r4.frame.flags & WirePacket.FLAG_CONFIG_SPS_PPS) != 0, "SPS/PPS config must pass while awaiting keyframe");
        assertTrue(reassembler.isAwaitingKeyframe(), "SPS/PPS alone must not clear awaitingKeyframe");
    }

    private static void testFrameReassemblerMemoryAndAllocationBounds() {
        assertThrows(IllegalArgumentException.class, () -> new FrameReassembler(-1L, 4), "negative cooldown");
        assertThrows(IllegalArgumentException.class, () -> new FrameReassembler(100L, 1), "maxInFlightFrames < 2");

        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        byte[] payload = new byte[128];
        for (long id = 1L; id <= 1000L; id++) {
            WirePacket half = new WirePacket(WirePacket.TYPE_VIDEO, 0, 0, id * 2, id, 0, 2, id * 16_000L, 0, payload);
            reassembler.onPacket(half, id * 16L);
        }
        assertTrue(reassembler.getDroppedFrames() == 996L, "expected 996 evictions, got " + reassembler.getDroppedFrames());
        reassembler.reset();
        assertTrue(!reassembler.isAwaitingKeyframe(), "reset must clear awaitingKeyframe");
    }

    private static void testFrameReassemblerUint32FrameIdWrapAround() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        byte[] p = "frame".getBytes(StandardCharsets.UTF_8);

        WirePacket fPrev = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME | WirePacket.FLAG_END_OF_FRAME, 1, 1L, 0xFFFFFFFEL, 0, 1, 1000L, 1, p);
        WirePacket fMax = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_END_OF_FRAME, 1, 2L, 0xFFFFFFFFL, 0, 1, 2000L, 2, p);
        WirePacket fWrap0 = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_END_OF_FRAME, 1, 3L, 0L, 0, 1, 3000L, 3, p);
        WirePacket fWrap1 = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_END_OF_FRAME, 1, 4L, 1L, 0, 1, 4000L, 4, p);

        assertTrue(reassembler.onPacket(fPrev, 10L).frame != null, "0xFFFFFFFE should emit");
        assertTrue(reassembler.onPacket(fMax, 20L).frame != null, "0xFFFFFFFF should emit");
        assertTrue(reassembler.onPacket(fWrap0, 30L).frame != null, "wrapped frameId=0 must NOT be dropped as stale");
        assertTrue(reassembler.onPacket(fWrap1, 40L).frame != null, "wrapped frameId=1 must NOT be dropped as stale");
    }

    private static void testFrameReassemblerOutOfOrderParityBeforeData() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        byte[] frameData = new byte[WirePacket.MAX_PAYLOAD_BYTES * 2 + 40];
        Arrays.fill(frameData, (byte) 0x33);
        List<WirePacket> frags = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 3, 1L, 50L, 5000L, 5, frameData);
        byte[] parityBytes = XorFec.encodeParity(Arrays.asList(frags.get(0).payload, frags.get(1).payload, frags.get(2).payload));
        WirePacket parityPkt = new WirePacket(WirePacket.TYPE_FEC_PARITY, 0, 3, 4L, 50L, 0, 1, 5000L, 5, parityBytes);

        // Parity arrives BEFORE any data fragment, and fragment 0 is lost
        reassembler.onPacket(parityPkt, 100L);
        reassembler.onPacket(frags.get(1), 101L);
        FrameReassembler.IngestResult res = reassembler.onPacket(frags.get(2), 102L);
        assertTrue(res.frame != null && res.frame.recoveredViaFec,
                "out-of-order FEC parity arriving before data fragments must still recover lost fragment");
    }

    private static void testFrameReassemblerOutOfOrderFrameEvictionOrder() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        byte[] chunk = new byte[] { 1, 2, 3 };

        // Out-of-order incomplete frames arrive: 5 first, then 2, 3, 4
        reassembler.onPacket(new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 1, 1L, 5L, 0, 2, 500L, 1, chunk), 10L);
        reassembler.onPacket(new WirePacket(WirePacket.TYPE_VIDEO, 0, 1, 2L, 2L, 0, 2, 200L, 2, chunk), 11L);
        reassembler.onPacket(new WirePacket(WirePacket.TYPE_VIDEO, 0, 1, 3L, 3L, 0, 2, 300L, 3, chunk), 12L);
        reassembler.onPacket(new WirePacket(WirePacket.TYPE_VIDEO, 0, 1, 4L, 4L, 0, 2, 400L, 4, chunk), 13L);

        // Frame 6 arrives (inFlight hits cap 4 -> should evict frameId 2, NOT frameId 5!)
        reassembler.onPacket(new WirePacket(WirePacket.TYPE_VIDEO, 0, 1, 5L, 6L, 0, 2, 600L, 5, chunk), 14L);

        // Now complete keyframe 5 -> must still exist in inFlight and emit!
        FrameReassembler.IngestResult r5 = reassembler.onPacket(
                new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME | WirePacket.FLAG_END_OF_FRAME, 1, 6L, 5L, 1, 2, 500L, 1, chunk),
                15L);
        assertTrue(r5.frame != null && r5.frame.frameId == 5L,
                "newest in-flight frame 5 was wrongly evicted before older frame 2");
    }

    private static void testFrameReassemblerMultiGroupKeyframeFec() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        byte[] keyframe = new byte[WirePacket.MAX_PAYLOAD_BYTES * 9 + 100]; // 10 fragments
        for (int i = 0; i < keyframe.length; i++) keyframe[i] = (byte) (i & 0xFF);

        List<WirePacket> frags = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 5, 1L, 100L, 9000L, 1, keyframe);
        assertTrue(frags.size() == 10, "expected 10 fragments");

        // Group 1 (frags 0..4, fecGroupId=1), Group 2 (frags 5..9, fecGroupId=2)
        byte[] parityG1 = XorFec.encodeParity(Arrays.asList(
                frags.get(0).payload, frags.get(1).payload, frags.get(2).payload, frags.get(3).payload, frags.get(4).payload));
        byte[] parityG2 = XorFec.encodeParity(Arrays.asList(
                frags.get(5).payload, frags.get(6).payload, frags.get(7).payload, frags.get(8).payload, frags.get(9).payload));

        // Drop frag 1 (group 1) and frag 8 (group 2)
        for (int i = 0; i < 10; i++) {
            if (i == 1 || i == 8) continue;
            WirePacket orig = frags.get(i);
            int gId = (i < 5) ? 1 : 2;
            reassembler.onPacket(new WirePacket(
                    orig.type, orig.flags, 5, orig.seqNum, orig.frameId, orig.fragIndex, orig.fragCount, orig.timestampUs, gId, orig.payload),
                    100L + i);
        }
        reassembler.onPacket(new WirePacket(WirePacket.TYPE_FEC_PARITY, 0, 5, 20L, 100L, 0, 1, 9000L, 1, parityG1), 115L);
        FrameReassembler.IngestResult res = reassembler.onPacket(
                new WirePacket(WirePacket.TYPE_FEC_PARITY, 0, 5, 21L, 100L, 0, 1, 9000L, 2, parityG2), 116L);
        assertTrue(res.frame != null && Arrays.equals(res.frame.data, keyframe),
                "multi-group keyframe FEC failed to recover 1 loss per fecGroupId");
    }

    private static void testFrameReassemblerTailSingleFragmentFecRecovery() {
        // Case 1: chunkIdx (0-based fecGroupId = fragIdx / fecGroupSize), fragCount = fecGroupSize + 1
        final int fecGroupSize = 4;
        byte[] frameData = new byte[WirePacket.MAX_PAYLOAD_BYTES * fecGroupSize + 99]; // 5 fragments
        for (int i = 0; i < frameData.length; i++) {
            frameData[i] = (byte) ((i * 31) ^ 0x4D);
        }
        List<WirePacket> frags = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, fecGroupSize, 1L, 10L, 5000L, 0, frameData);
        assertTrue(frags.size() == fecGroupSize + 1, "expected fecGroupSize + 1 fragments");

        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        // Deliver chunk 0 (frags 0..3 with fecGroupId = 0); drop lone tail fragment 4 (chunk 1, fecGroupId = 1)
        for (int i = 0; i < fecGroupSize; i++) {
            WirePacket orig = frags.get(i);
            reassembler.onPacket(new WirePacket(
                    orig.type, orig.flags, fecGroupSize, orig.seqNum, orig.frameId,
                    orig.fragIndex, orig.fragCount, orig.timestampUs, 0, orig.payload), 100L + i);
        }
        byte[] tailParity = XorFec.encodeParity(Arrays.asList(frags.get(fecGroupSize).payload));
        WirePacket tailParityPkt = new WirePacket(
                WirePacket.TYPE_FEC_PARITY, 0, fecGroupSize, 20L, 10L, 0, 1, 5000L, 1, tailParity);
        FrameReassembler.IngestResult res = reassembler.onPacket(tailParityPkt, 110L);
        assertTrue(res.frame != null && res.frame.recoveredViaFec,
                "lone tail fragment (fragCount = fecGroupSize + 1) must recover via FEC");
        assertTrue(Arrays.equals(res.frame.data, frameData), "recovered tail frame bytes mismatch");

        // Case 2: sequential non-zero fecGroupId (e.g., chunk 0 = 42, chunk 1 = 43) and reject mismatched group 999
        FrameReassembler r2 = new FrameReassembler(350L, 4);
        for (int i = 0; i < fecGroupSize; i++) {
            WirePacket orig = frags.get(i);
            r2.onPacket(new WirePacket(
                    orig.type, orig.flags, fecGroupSize, orig.seqNum + 100, 11L,
                    orig.fragIndex, orig.fragCount, orig.timestampUs, 42, orig.payload), 200L + i);
        }
        WirePacket bogusTailParity = new WirePacket(
                WirePacket.TYPE_FEC_PARITY, 0, fecGroupSize, 120L, 11L, 0, 1, 5000L, 999, tailParity);
        assertTrue(r2.onPacket(bogusTailParity, 210L).frame == null,
                "mismatched fecGroupId=999 must not recover lone tail fragment");
        WirePacket seqTailParity = new WirePacket(
                WirePacket.TYPE_FEC_PARITY, 0, fecGroupSize, 121L, 11L, 0, 1, 5000L, 43, tailParity);
        FrameReassembler.IngestResult res2 = r2.onPacket(seqTailParity, 211L);
        assertTrue(res2.frame != null && res2.frame.recoveredViaFec && Arrays.equals(res2.frame.data, frameData),
                "sequential non-zero fecGroupId tail recovery failed");
    }

    // ---- Group D: AdaptiveController ----

    private static void testAdaptiveControllerCongestionRecoveryAndOscillation() {
        AdaptiveController ctrl = new AdaptiveController();

        // Heavy congestion until hitting floor (540p30 @ 800 kbps)
        AdaptiveController.EncoderProfile p = ctrl.currentProfile();
        for (int i = 0; i < 20; i++) {
            p = ctrl.update(100.0, 0.10, 0.2, 4, 0);
            assertTrue(p.bitrateBps >= AdaptiveController.MIN_BITRATE_BPS, "bitrate below floor");
            assertTrue(p.targetFps == 30 || p.targetFps == 60, "invalid FPS");
        }
        assertTrue(p.width == 960 && p.height == 540 && p.targetFps == 30 && p.bitrateBps == AdaptiveController.MIN_BITRATE_BPS,
                "expected 540p30 at MIN_BITRATE_BPS");

        // Sustained healthy recovery back to 1080p60 @ BALANCED max (10 Mbps)
        for (int i = 0; i < 40; i++) {
            p = ctrl.update(4.0, 0.0, 0.0, 0, 0);
        }
        assertTrue(p.width == 1920 && p.height == 1080 && p.targetFps == 60
                && p.bitrateBps == AdaptiveController.QualityPreset.BALANCED.maxBitrateBps,
                "expected full recovery to 1080p60 at BALANCED maxBitrateBps");

        // Oscillation stress (alternating heavy/clean ticks)
        for (int i = 0; i < 100; i++) {
            if (i % 2 == 0) {
                p = ctrl.update(90.0, 0.05, 0.1, 2, 0);
            } else {
                p = ctrl.update(5.0, 0.0, 0.0, 0, 0);
            }
            assertTrue(p.bitrateBps >= AdaptiveController.MIN_BITRATE_BPS && p.bitrateBps <= AdaptiveController.MAX_BITRATE_BPS,
                    "bitrate out of bounds during oscillation");
            assertTrue(p.fecGroupSize >= 4 && p.fecGroupSize <= 8, "FEC group size out of bounds");
        }
    }

    private static void testAdaptiveControllerThermalThrottling() {
        AdaptiveController ctrl = new AdaptiveController();
        // Moderate thermal (status 2): FPS drops 60 -> 30, resolution stays 1080p
        AdaptiveController.EncoderProfile p1 = ctrl.update(5.0, 0.0, 0.0, 0, 2);
        assertTrue(p1.targetFps == 30 && p1.fpsChanged && p1.width == 1920 && p1.height == 1080,
                "moderate thermal must drop FPS to 30 at 1080p with fpsChanged=true");

        // Severe thermal (status 3): scales resolution down at each tick after FPS=30
        AdaptiveController.EncoderProfile p2 = ctrl.update(5.0, 0.0, 0.0, 0, 3);
        assertTrue(p2.width == 1280 && p2.height == 720 && p2.resolutionChanged, "severe thermal step 1 -> 720p");
        AdaptiveController.EncoderProfile p3 = ctrl.update(5.0, 0.0, 0.0, 0, 4);
        assertTrue(p3.width == 960 && p3.height == 540 && p3.resolutionChanged, "critical thermal step 2 -> 540p");

        // Thermal status 2 must block upward bitrate/FPS/resolution recovery even with clean link
        int bBefore = p3.bitrateBps;
        for (int i = 0; i < 10; i++) {
            p3 = ctrl.update(4.0, 0.0, 0.0, 0, 2);
        }
        assertTrue(p3.bitrateBps <= bBefore && p3.targetFps == 30 && p3.width == 960,
                "thermal status 2 must prevent upward recovery");
    }

    private static void testAdaptiveControllerInfinityAndNaNRttResilience() {
        AdaptiveController ctrl = new AdaptiveController();
        ctrl.update(Double.NaN, 0.0, 0.0, 0, 0);
        assertTrue(!Double.isNaN(ctrl.getRttEwmaMs()), "NaN RTT must not poison EWMA");

        ctrl.update(-10.0, 0.0, 0.0, 0, 0);
        assertTrue(ctrl.getRttEwmaMs() >= 0.0, "negative RTT must be ignored");

        ctrl.update(Double.POSITIVE_INFINITY, 0.0, 0.0, 0, 0);
        for (int i = 0; i < 20; i++) {
            ctrl.update(5.0, 0.0, 0.0, 0, 0);
        }
        assertTrue(Double.isFinite(ctrl.getRttEwmaMs()),
                "Infinity RTT permanently poisoned rttEwmaMs=" + ctrl.getRttEwmaMs());
    }

    private static void testAdaptiveControllerFecRepairThresholdAndStepping() {
        AdaptiveController ctrl = new AdaptiveController();

        // Elevated RTT (35ms) and moderate thermal with fecRepairRate <= 0.05 and loss <= 0.03: keep fecGroupSize = 8
        AdaptiveController.EncoderProfile pMildRtt = ctrl.update(35.0, 0.01, 0.05, 0, 2);
        assertTrue(pMildRtt.fecGroupSize == 8, "fecGroupSize must stay 8 at fecRepairRate=0.05, loss=0.01");

        // Severe thermal with 0 loss / 0 repairs: keep fecGroupSize = 8
        AdaptiveController.EncoderProfile pThermal = ctrl.update(5.0, 0.0, 0.0, 0, 3);
        assertTrue(pThermal.fecGroupSize == 8, "fecGroupSize must stay 8 on thermal alone without loss/repairs");

        // fecRepairRate > 0.05 (6%): steps 8 -> 5
        AdaptiveController.EncoderProfile pStep5 = ctrl.update(5.0, 0.0, 0.06, 0, 0);
        assertTrue(pStep5.fecGroupSize == 5, "fecGroupSize must step 8 -> 5 when fecRepairRate > 0.05");

        // High fecRepairRate (> 10%) while already at 5: steps 5 -> 4
        AdaptiveController.EncoderProfile pStep4 = ctrl.update(5.0, 0.0, 0.12, 0, 0);
        assertTrue(pStep4.fecGroupSize == 4, "fecGroupSize must step 5 -> 4 when fecRepairRate > 0.10");

        // Clean interval returns fecGroupSize to 8
        AdaptiveController.EncoderProfile pClean = ctrl.update(5.0, 0.0, 0.0, 0, 0);
        assertTrue(pClean.fecGroupSize == 8, "fecGroupSize must return to 8 when link is clean");

        // Unrecovered lossRatio > 0.03 tightens fecGroupSize to 4
        AdaptiveController.EncoderProfile pLoss = ctrl.update(5.0, 0.04, 0.0, 0, 0);
        assertTrue(pLoss.fecGroupSize == 4, "fecGroupSize must tighten to 4 when lossRatio > 0.03");
    }

    private static void testAdaptiveControllerOrientationAwareScalingAndPresetCap() {
        // Portrait phone 1080x2400 at 1080p, 720p, 540p long-edge caps -> multiples of 16, no stretching
        AdaptiveController.ResolutionTier p1080 = AdaptiveController.computeTargetDimensions(1080, 2400, 1920);
        assertTrue(p1080.width == 864 && p1080.height == 1920, "expected 864x1920, got " + p1080.width + "x" + p1080.height);
        assertTrue(p1080.width % 16 == 0 && p1080.height % 16 == 0, "1080p portrait must be multiple of 16");

        AdaptiveController.ResolutionTier p720 = AdaptiveController.computeTargetDimensions(1080, 2400, 1280);
        assertTrue(p720.width == 576 && p720.height == 1280, "expected 576x1280, got " + p720.width + "x" + p720.height);
        assertTrue(p720.width % 16 == 0 && p720.height % 16 == 0, "720p portrait must be multiple of 16");

        AdaptiveController.ResolutionTier p540 = AdaptiveController.computeTargetDimensions(1080, 2400, 960);
        assertTrue(p540.width == 432 && p540.height == 960, "expected 432x960, got " + p540.width + "x" + p540.height);

        // Landscape 2560x1440 -> 1280x720
        AdaptiveController.ResolutionTier l720 = AdaptiveController.computeTargetDimensions(2560, 1440, 1280);
        assertTrue(l720.width == 1280 && l720.height == 720, "expected 1280x720");

        assertThrows(IllegalArgumentException.class,
                () -> AdaptiveController.computeTargetDimensions(0, 1080, 1920),
                "zero source width must fail");

        AdaptiveController ctrl = new AdaptiveController();
        ctrl.setSourceDimensions(1080, 2400);
        ctrl.setMaxTierIndex(1); // Balanced 720p cap
        AdaptiveController.EncoderProfile capped = ctrl.currentProfile();
        assertTrue(capped.width == 576 && capped.height == 1280, "capped 720p portrait profile");
        for (int i = 0; i < 15; i++) {
            capped = ctrl.update(4.0, 0.0, 0.0, 0, 0);
        }
        assertTrue(capped.width == 576 && capped.height == 1280, "preset cap must prevent upscaling above 720p");
    }

    private static void testAdaptiveControllerQualityPresetsAnd20MbpsBounds() {
        assertTrue(AdaptiveController.MAX_BITRATE_BPS == 20_000_000, "MAX_BITRATE_BPS must be 20_000_000");

        AdaptiveController ctrl = new AdaptiveController();
        assertTrue(ctrl.getQualityPreset() == AdaptiveController.QualityPreset.BALANCED,
                "default preset must be BALANCED");
        assertThrows(IllegalArgumentException.class, () -> ctrl.setQualityPreset(null),
                "null QualityPreset must throw");

        // LOW_LATENCY: 800k..12M, fecGroupSize=12, tighter RTT threshold, holds 60fps on single spike
        ctrl.setQualityPreset(AdaptiveController.QualityPreset.LOW_LATENCY);
        assertTrue(ctrl.getQualityPreset() == AdaptiveController.QualityPreset.LOW_LATENCY, "preset LOW_LATENCY");
        assertTrue(ctrl.currentProfile().fecGroupSize == 12, "LOW_LATENCY base fecGroupSize must be 12");
        assertTrue(!ctrl.currentProfile().preferHevc, "LOW_LATENCY must not force preferHevc");

        AdaptiveController.EncoderProfile pLow = ctrl.currentProfile();
        for (int i = 0; i < 20; i++) {
            pLow = ctrl.update(5.0, 0.0, 0.0, 0, 0);
        }
        assertTrue(pLow.bitrateBps == 12_000_000 && pLow.fecGroupSize == 12,
                "LOW_LATENCY must cap at 12 Mbps with fecGroupSize 12");

        // Single heavy tick holds 60fps in LOW_LATENCY; second consecutive heavy tick drops to 30fps
        pLow = ctrl.update(100.0, 0.05, 0.0, 2, 0);
        assertTrue(pLow.targetFps == 60, "LOW_LATENCY must hold 60fps on single transient spike");
        pLow = ctrl.update(100.0, 0.05, 0.0, 2, 0);
        assertTrue(pLow.targetFps == 30, "LOW_LATENCY must drop to 30fps on sustained congestion");

        // HIGH_QUALITY: starts at 12M, ramps to 20M, preferHevc=true, fecGroupSize=6 on loss
        ctrl.setQualityPreset(AdaptiveController.QualityPreset.HIGH_QUALITY);
        AdaptiveController.EncoderProfile pHigh = ctrl.currentProfile();
        assertTrue(pHigh.bitrateBps == 12_000_000 && pHigh.preferHevc,
                "HIGH_QUALITY must start at 12 Mbps and preferHevc=true");
        for (int i = 0; i < 25; i++) {
            pHigh = ctrl.update(4.0, 0.0, 0.0, 0, 0);
        }
        assertTrue(pHigh.bitrateBps == 20_000_000,
                "HIGH_QUALITY must reach 20_000_000 bps, got " + pHigh.bitrateBps);

        AdaptiveController.EncoderProfile pHighLoss = ctrl.update(4.0, 0.04, 0.0, 0, 0);
        assertTrue(pHighLoss.fecGroupSize == 6,
                "HIGH_QUALITY must use fecGroupSize 6 on loss, got " + pHighLoss.fecGroupSize);

        for (int i = 0; i < 25; i++) {
            pHigh = ctrl.update(120.0, 0.10, 0.2, 3, 0);
        }
        assertTrue(pHigh.bitrateBps == AdaptiveController.MIN_BITRATE_BPS
                && pHigh.width == 960 && pHigh.height == 540 && pHigh.targetFps == 30,
                "HIGH_QUALITY must still degrade to 540p30 floor under severe congestion");
    }

    private static void testAdaptiveControllerStepUpCooldownPreventsOscillation() {
        AdaptiveController ctrl = new AdaptiveController();
        // Ramp bitrate slightly so FPS restore threshold (3.5 Mbps) is already met
        AdaptiveController.EncoderProfile p = ctrl.currentProfile();
        assertTrue(p.targetFps == 60 && p.width == 1920, "must start at 1080p60");

        // 1. Trigger FPS downgrade (60 -> 30) via heavy congestion
        p = ctrl.update(100.0, 0.05, 0.0, 2, 0);
        assertTrue(p.targetFps == 30 && p.fpsChanged, "expected FPS downgrade to 30");

        // Immediate clean intervals must NOT bounce FPS back to 60 until cooldown expires
        for (int i = 0; i < AdaptiveController.STEP_UP_COOLDOWN_INTERVALS; i++) {
            p = ctrl.update(4.0, 0.0, 0.0, 0, 0);
            assertTrue(p.targetFps == 30,
                    "FPS bounced back up prematurely at cooldown interval " + (i + 1));
        }
        // Next clean interval after cooldown expires restores 60 FPS
        p = ctrl.update(4.0, 0.0, 0.0, 0, 0);
        assertTrue(p.targetFps == 60 && p.fpsChanged, "FPS must restore to 60 after cooldown expires");

        // 2. Trigger resolution downgrade (1080p -> 720p) via packet loss/NACK without RTT EWMA tail:
        // 1st heavy drops FPS->30, 2nd+3rd drop 1080p->720p
        ctrl.update(10.0, 0.05, 0.0, 2, 0);
        ctrl.update(10.0, 0.05, 0.0, 2, 0);
        p = ctrl.update(10.0, 0.05, 0.0, 2, 0);
        assertTrue(p.targetFps == 30 && p.width == 1280 && p.height == 720 && p.resolutionChanged,
                "expected resolution downgrade to 720p30");

        // Immediate clean intervals must NOT bounce FPS or resolution back up during cooldown
        for (int i = 0; i < AdaptiveController.STEP_UP_COOLDOWN_INTERVALS; i++) {
            p = ctrl.update(4.0, 0.0, 0.0, 0, 0);
            assertTrue(p.targetFps == 30 && p.width == 1280,
                    "FPS/resolution bounced prematurely at cooldown interval " + (i + 1));
        }
        // After cooldown expires: first restores 60 FPS, then restores 1080p
        p = ctrl.update(4.0, 0.0, 0.0, 0, 0);
        assertTrue(p.targetFps == 60, "expected FPS=60 after cooldown");
        p = ctrl.update(4.0, 0.0, 0.0, 0, 0);
        assertTrue(p.width == 1920 && p.height == 1080, "expected 1080p after cooldown");
    }

    // ---- Group E: PairingAuth ----

    private static void testPairingAuthLockoutExpiryAndRotation() {
        PairingAuth auth = new PairingAuth();
        byte[] k1 = auth.getSessionKeyCopy();
        k1[0] ^= (byte) 0xFF; // Mutating copy must not affect internal key
        assertTrue(!Arrays.equals(k1, auth.getSessionKeyCopy()), "getSessionKeyCopy must return defensive copy");

        String pin = auth.rotatePairingSecret();
        assertTrue(pin.matches("\\d{6}"), "PIN must be 6 ASCII digits");

        // Null candidate must not throw NPE and must not consume attempts
        for (int i = 0; i < 10; i++) {
            assertTrue(auth.verifyPin(null, 100L + i) == null, "null PIN must return null");
        }
        assertTrue(!auth.isLockedOut(200L), "null PIN attempts should not trigger lockout");

        // 4 bad attempts: not locked out yet
        for (int i = 0; i < PairingAuth.MAX_PIN_ATTEMPTS - 1; i++) {
            assertTrue(auth.verifyPin("xxxxxx", 1000L + i) == null, "bad PIN");
        }
        assertTrue(!auth.isLockedOut(1010L), "4 bad attempts must not lock out");

        // 5th bad attempt at t=2000 locks out until 2000 + 30000 = 32000
        assertTrue(auth.verifyPin("xxxxxx", 2000L) == null, "5th bad attempt");
        assertTrue(auth.isLockedOut(2000L), "must lock out immediately at 2000");
        assertTrue(auth.isLockedOut(31999L) && auth.remainingLockoutMs(31999L) == 1L, "1ms remaining at 31999");
        assertTrue(auth.verifyPin(pin, 31999L) == null, "valid PIN must be rejected during lockout");

        // Lockout expires at exact 32000
        assertTrue(!auth.isLockedOut(32000L) && auth.remainingLockoutMs(32000L) == 0L, "lockout expired at 32000");
        assertTrue(auth.verifyPin(pin, 32000L) != null, "valid PIN must succeed after lockout expiry");

        // HMAC proof verification
        byte[] nonce = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        byte[] proof = PairingAuth.computePinProof(pin, nonce);
        assertTrue(PairingAuth.verifyPinProof(proof, Arrays.copyOf(proof, proof.length)), "valid proof");
        byte[] badProof = Arrays.copyOf(proof, proof.length);
        badProof[0] ^= 1;
        assertTrue(!PairingAuth.verifyPinProof(proof, badProof), "tampered proof");
        assertTrue(!PairingAuth.verifyPinProof(proof, null), "null proof");

        // Rotation clears lockout and invalidates old PIN
        for (int i = 0; i < PairingAuth.MAX_PIN_ATTEMPTS; i++) {
            auth.verifyPin("bad", 40_000L);
        }
        assertTrue(auth.isLockedOut(40_001L), "locked out before rotation");
        byte[] prevKey = auth.getSessionKeyCopy();
        String pin2 = auth.rotatePairingSecret();
        assertTrue(!auth.isLockedOut(40_001L), "rotation must clear lockout");
        assertTrue(!Arrays.equals(prevKey, auth.getSessionKeyCopy()), "rotation must change session key");
        if (!pin2.equals(pin)) {
            assertTrue(auth.verifyPin(pin, 40_002L) == null, "old PIN invalidated after rotation");
        }
        assertTrue(auth.verifyPin(pin2, 40_003L) != null, "new PIN works");
    }

    private static void testPairingAuthReplayWindowBoundariesAndWrap() {
        PairingAuth.ReplayWindow rw = new PairingAuth.ReplayWindow();
        assertTrue(!rw.accept(0L), "0 rejected");
        assertTrue(!rw.accept(-1L), "-1 rejected");
        assertTrue(!rw.accept(Long.MIN_VALUE), "MIN_VALUE rejected");

        assertTrue(rw.accept(100L), "100 accepted");
        assertTrue(rw.getHighestNonce() == 100L, "highest == 100");
        assertTrue(rw.accept(37L), "100 - 63 = 37 accepted");
        assertTrue(!rw.accept(37L), "37 replay rejected");
        assertTrue(!rw.accept(36L), "100 - 64 = 36 rejected");

        // Exact shift = 64 jump
        assertTrue(rw.accept(164L), "164 accepted");
        assertTrue(!rw.accept(100L), "164 - 64 = 100 rejected");
        assertTrue(rw.accept(101L), "164 - 63 = 101 accepted");

        // Max signed long boundary
        assertTrue(rw.accept(Long.MAX_VALUE), "MAX_VALUE accepted");
        assertTrue(!rw.accept(Long.MAX_VALUE), "MAX_VALUE replay rejected");
        assertTrue(rw.accept(Long.MAX_VALUE - 63L), "MAX_VALUE - 63 accepted");
        assertTrue(!rw.accept(Long.MAX_VALUE - 64L), "MAX_VALUE - 64 rejected");
    }

    private static void testPairingAuthPerPeerLockoutIsolationAndBounds() {
        PairingAuth auth = new PairingAuth();
        String pin = auth.rotatePairingSecret();
        byte[] nonce = new byte[] { 11, 22, 33, 44, 55, 66, 77, 88 };
        byte[] expected = PairingAuth.computePinProof(pin, nonce);
        byte[] bad = Arrays.copyOf(expected, expected.length);
        bad[0] ^= 0x55;

        String badPeerPort1 = "192.168.1.50:41001";
        String badPeerPort2 = "192.168.1.50:41002";
        String goodPeer = "192.168.1.60:52000";

        // 5 failed proofs from badPeer across two source ports -> locks out 192.168.1.50 bucket
        for (int i = 0; i < PairingAuth.MAX_PIN_ATTEMPTS; i++) {
            String src = (i % 2 == 0) ? badPeerPort1 : badPeerPort2;
            assertTrue(!auth.verifyPinProofForPeer(src, expected, bad, 1000L + i), "bad proof fails");
        }
        assertTrue(auth.isLockedOutForPeer(badPeerPort1, 1010L), "badPeerPort1 locked out");
        assertTrue(auth.isLockedOutForPeer(badPeerPort2, 1010L), "same IP different port also locked out");
        assertTrue(auth.remainingLockoutMsForPeer(badPeerPort1, 1010L) > 0L, "remaining lockout > 0");
        assertTrue(!auth.verifyPinProofForPeer(badPeerPort1, expected, expected, 1010L),
                "even valid proof from locked-out peer rejected");

        // Good peer on different LAN IP is completely unaffected
        assertTrue(!auth.isLockedOutForPeer(goodPeer, 1010L), "goodPeer must NOT be locked out");
        assertTrue(auth.verifyPinProofForPeer(goodPeer, expected, Arrays.copyOf(expected, expected.length), 1010L),
                "goodPeer valid proof must succeed");

        // Bounded 64-entry cap: flood 100 distinct peer IPs (1 failure each) and verify badPeer lockout survives
        for (int i = 1; i <= 100; i++) {
            auth.verifyPinProofForPeer("10.0.0." + i + ":5000", expected, bad, 2000L + i);
        }
        assertTrue(auth.getTrackedPeerCount() <= PairingAuth.MAX_PEER_LOCKOUT_ENTRIES,
                "peer lockout map must stay bounded <= 64, got " + auth.getTrackedPeerCount());
        assertTrue(auth.isLockedOutForPeer(badPeerPort1, 2200L),
                "active locked-out peer must not be evicted by non-locked floods");
    }

    private static void testP256ArithmeticAndSpake2RoundTrip() {
        PairingAuth.P256Curve.EcPoint g = PairingAuth.P256Curve.G;
        PairingAuth.P256Curve.EcPoint inf = PairingAuth.P256Curve.INFINITY;

        // Identity & negation & scalar edge cases (0, 1, -1, n, n+1, INFINITY)
        assertTrue(g.add(inf).equals(g), "G + O == G");
        assertTrue(inf.add(g).equals(g), "O + G == G");
        assertTrue(inf.dbl().isInfinity(), "2 * O == O");
        assertTrue(inf.negate().isInfinity(), "-O == O");
        assertTrue(inf.multiply(BigInteger.valueOf(7)).isInfinity(), "7 * O == O");
        assertTrue(g.multiply(BigInteger.ZERO).isInfinity(), "0 * G == O");
        assertTrue(g.multiply(BigInteger.ONE).equals(g), "1 * G == G");
        assertTrue(g.multiply(BigInteger.valueOf(-1)).equals(g.negate()), "(-1) * G == -G");
        assertTrue(g.multiply(PairingAuth.P256Curve.ORDER.add(BigInteger.ONE)).equals(g), "(n+1) * G == G");
        assertTrue(g.add(g.negate()).isInfinity(), "G + (-G) == O");
        assertTrue(PairingAuth.P256Curve.M.add(PairingAuth.P256Curve.M.negate()).isInfinity(), "M + (-M) == O");
        assertTrue(PairingAuth.P256Curve.N.add(PairingAuth.P256Curve.N.negate()).isInfinity(), "N + (-N) == O");
        PairingAuth.P256Curve.EcPoint mn = PairingAuth.P256Curve.M.add(PairingAuth.P256Curve.N);
        assertTrue(mn.add(mn.negate()).isInfinity(), "(M+N) + (-(M+N)) == O");
        assertTrue(PairingAuth.P256Curve.M.dbl().equals(PairingAuth.P256Curve.M.add(PairingAuth.P256Curve.M)),
                "M.dbl() == M + M");
        assertTrue(PairingAuth.P256Curve.EcPoint.of(null, null).isInfinity(), "EcPoint.of(null, null) == O");

        // Doubling vs addition & scalar multiplication laws
        PairingAuth.P256Curve.EcPoint g2a = g.dbl();
        PairingAuth.P256Curve.EcPoint g2b = g.add(g);
        PairingAuth.P256Curve.EcPoint g2c = g.multiply(BigInteger.valueOf(2));
        assertTrue(g2a.equals(g2b) && g2a.equals(g2c), "2*G consistency");

        PairingAuth.P256Curve.EcPoint g3a = g2a.add(g);
        PairingAuth.P256Curve.EcPoint g3b = g.multiply(BigInteger.valueOf(3));
        assertTrue(g3a.equals(g3b), "3*G consistency");

        BigInteger a = new BigInteger("123456789012345678901234567890123456789");
        BigInteger b = new BigInteger("987654321098765432109876543210987654321");
        PairingAuth.P256Curve.EcPoint lhs = g.multiply(a).add(g.multiply(b));
        PairingAuth.P256Curve.EcPoint rhs = g.multiply(a.add(b));
        assertTrue(lhs.equals(rhs), "a*G + b*G == (a+b)*G");

        // Order annihilates G, M, N
        assertTrue(g.multiply(PairingAuth.P256Curve.ORDER).isInfinity(), "n*G == O");
        assertTrue(PairingAuth.P256Curve.M.multiply(PairingAuth.P256Curve.ORDER).isInfinity(), "n*M == O");
        assertTrue(PairingAuth.P256Curve.N.multiply(PairingAuth.P256Curve.ORDER).isInfinity(), "n*N == O");
        assertTrue(g.multiply(PairingAuth.P256Curve.ORDER.subtract(BigInteger.ONE)).equals(g.negate()),
                "(n-1)*G == -G");

        // Deterministic M and N distinct from G and each other
        assertTrue(!PairingAuth.P256Curve.M.equals(g) && !PairingAuth.P256Curve.N.equals(g), "M, N != G");
        assertTrue(!PairingAuth.P256Curve.M.equals(PairingAuth.P256Curve.N), "M != N");
        assertTrue(PairingAuth.P256Curve.M.equals(PairingAuth.P256Curve.tryAndIncrement("SM-SPAKE2-M-v1")),
                "M must be deterministic");
        assertTrue(PairingAuth.P256Curve.N.equals(PairingAuth.P256Curve.tryAndIncrement("SM-SPAKE2-N-v1")),
                "N must be deterministic");

        // Uncompressed point encoding round-trip & malformed rejection
        byte[] enc = g3a.encodeUncompressed();
        assertTrue(enc.length == 65 && enc[0] == 0x04, "65-byte uncompressed format");
        assertTrue(PairingAuth.P256Curve.decodeUncompressed(enc).equals(g3a), "decodeUncompressed round-trip");
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.P256Curve.decodeUncompressed(Arrays.copyOf(enc, 64)),
                "64-byte truncated point must fail");
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.P256Curve.decodeUncompressed(Arrays.copyOf(enc, 66)),
                "66-byte oversized point must fail");
        byte[] compressedTag = Arrays.copyOf(enc, 65);
        compressedTag[0] = 0x02;
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.P256Curve.decodeUncompressed(compressedTag),
                "0x02 compressed prefix must fail");

        // SPAKE2 scalar w always in [1, n-1]
        BigInteger wSample = PairingAuth.deriveSpake2ScalarW("000001".getBytes(StandardCharsets.US_ASCII));
        assertTrue(wSample.signum() > 0 && wSample.compareTo(PairingAuth.P256Curve.ORDER) < 0,
                "SPAKE2 scalar w must be in [1, n-1]");

        // Full SPAKE2 handshake with createHelloPayload(pin, caps)
        PairingAuth rx = new PairingAuth();
        String pin = rx.rotatePairingSecret();
        PairingAuth.SenderHandshake tx = new PairingAuth.SenderHandshake();
        byte[] hello = tx.createHelloPayload(pin, PairingAuth.CODEC_CAP_H264);
        byte[] chal = rx.handleAuthHello("192.168.1.77:51000", hello, PairingAuth.CODEC_CAP_H264, 5000L);
        assertTrue(chal != null, "SPAKE2 challenge generated");
        byte[] proof = tx.processChallengeAndCreateAuth(pin, chal);
        PairingAuth.ReceiverAuthResult res = rx.handleClientAuthProof("192.168.1.77:51000", proof, 5005L);
        assertTrue(res != null, "SPAKE2 receiver auth succeeded");
        PairingAuth.DirectionalKeys txKeys = tx.verifyServerOkAndFinish(res.serverOkPayload);
        assertTrue(txKeys != null, "SPAKE2 mutual confirmation succeeded");
        txKeys.zeroizeAll();
        res.keys.zeroizeAll();

        // PIN-deferred mode (0x00 || x*G) full round-trip + idempotent duplicate HELLO
        PairingAuth.SenderHandshake deferredTx = new PairingAuth.SenderHandshake();
        byte[] defHello = deferredTx.createHelloPayload(PairingAuth.CODEC_CAP_H264);
        byte[] defChal = rx.handleAuthHello("192.168.1.78:51000", defHello, PairingAuth.CODEC_CAP_H264, 6000L);
        assertTrue(defChal != null, "PIN-deferred challenge generated");
        byte[] defChalDup = rx.handleAuthHello("192.168.1.78:51000", defHello, PairingAuth.CODEC_CAP_H264, 6002L);
        assertTrue(Arrays.equals(defChal, defChalDup), "duplicate HELLO must return identical challenge");
        byte[] defProof = deferredTx.processChallengeAndCreateAuth(pin, defChal);
        PairingAuth.ReceiverAuthResult defRes = rx.handleClientAuthProof("192.168.1.78:51000", defProof, 6005L);
        assertTrue(defRes != null, "PIN-deferred receiver auth succeeded");
        PairingAuth.DirectionalKeys defKeys = deferredTx.verifyServerOkAndFinish(defRes.serverOkPayload);
        assertTrue(defKeys != null, "PIN-deferred mutual confirmation succeeded");
        defKeys.zeroizeAll();
        defRes.keys.zeroizeAll();

        // Mismatched PIN between createHelloPayload(pin1) and processChallengeAndCreateAuth(pin2) must fail auth
        String otherPin = "123456".equals(pin) ? "654321" : "123456";
        PairingAuth.SenderHandshake mismatchTx = new PairingAuth.SenderHandshake(otherPin);
        byte[] mmHello = mismatchTx.createHelloPayload(PairingAuth.CODEC_CAP_H264);
        byte[] mmChal = rx.handleAuthHello("192.168.1.79:51000", mmHello, PairingAuth.CODEC_CAP_H264, 7000L);
        byte[] mmProof = mismatchTx.processChallengeAndCreateAuth(pin, mmChal);
        assertTrue(rx.handleClientAuthProof("192.168.1.79:51000", mmProof, 7005L) == null,
                "mismatched blinding PIN vs confirmation PIN must fail authentication");
    }

    private static void testReplayWindowWraparoundAndConstantTimePinEdgeCases() {
        PairingAuth.ReplayWindow rw = new PairingAuth.ReplayWindow();
        assertTrue(rw.accept(Long.MAX_VALUE), "MAX_VALUE accepted");
        assertTrue(!rw.accept(Long.MAX_VALUE + 1L), "signed wraparound MAX_VALUE+1 (MIN_VALUE) must be rejected");
        assertTrue(!rw.accept(0L), "0 must be rejected");
        assertTrue(rw.getHighestNonce() == Long.MAX_VALUE, "highestNonce must remain MAX_VALUE");

        PairingAuth auth = new PairingAuth();
        String pin = auth.rotatePairingSecret();
        assertTrue(auth.verifyPin("", 100L) == null, "empty PIN rejected");
        assertTrue(auth.verifyPin("000000", 101L) == null, "000000 PIN rejected");
        assertTrue(auth.verifyPin(pin + " ", 102L) == null, "PIN with trailing space rejected");
        assertTrue(auth.verifyPin(pin.substring(0, 5), 103L) == null, "5-digit PIN prefix rejected");
        assertTrue(auth.verifyPin(pin, 104L) != null, "exact PIN accepted before lockout");

        byte[] nonce = new byte[] { 9, 8, 7, 6, 5, 4, 3, 2 };
        byte[] expected = PairingAuth.computePinProof(pin, nonce);
        byte[] firstByteDiff = Arrays.copyOf(expected, expected.length);
        firstByteDiff[0] ^= 0x80;
        assertTrue(!PairingAuth.verifyPinProof(expected, firstByteDiff), "first-byte difference rejected");
        assertTrue(!PairingAuth.verifyPinProof(expected, Arrays.copyOf(expected, 31)), "31-byte truncated proof rejected");
        assertTrue(!PairingAuth.verifyPinProof(expected, Arrays.copyOf(expected, 33)), "33-byte extended proof rejected");
    }

    private static void testWirePacketControlVolumeRoundTripAndBounds() {
        assertTrue(WirePacket.TYPE_CONTROL_VOLUME == 0x15, "TYPE_CONTROL_VOLUME must be 0x15");
        for (int vol : new int[] { 0, 50, 100 }) {
            byte[] payload = WirePacket.encodeControlVolumePayload(vol);
            assertTrue(payload.length == 1, "TYPE_CONTROL_VOLUME payload must be 1 byte");
            WirePacket pkt = new WirePacket(WirePacket.TYPE_CONTROL_VOLUME, 0, 0, 1L, 0L, 0, 1, 500L, 0, payload);
            WirePacket dec = WirePacket.decode(pkt.encode(), 0, pkt.encodedLength());
            assertTrue(dec.type == WirePacket.TYPE_CONTROL_VOLUME, "decoded type must be TYPE_CONTROL_VOLUME");
            assertTrue(WirePacket.decodeControlVolumePayload(dec.payload) == vol,
                    "volume round-trip mismatch for vol=" + vol);
        }

        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.encodeControlVolumePayload(-1),
                "volume=-1 must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.encodeControlVolumePayload(101),
                "volume=101 must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_CONTROL_VOLUME, 0, 0, 1L, 0L, 0, 1, 0L, 0, new byte[] { 101 }),
                "volume=101 payload must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_CONTROL_VOLUME, 0, 0, 1L, 0L, 0, 1, 0L, 0, new byte[2]),
                "2-byte TYPE_CONTROL_VOLUME payload must be rejected");

        byte[] badLenRaw = new byte[WirePacket.HEADER_SIZE];
        ByteBuffer bb = ByteBuffer.wrap(badLenRaw).order(ByteOrder.BIG_ENDIAN);
        bb.put((byte) WirePacket.PROTOCOL_VERSION);
        bb.put((byte) WirePacket.TYPE_CONTROL_VOLUME);
        bb.put((byte) 0);
        bb.put((byte) 0);
        bb.putInt(1);
        bb.putInt(0);
        bb.putShort((short) 0);
        bb.putShort((short) 1);
        bb.putLong(0L);
        bb.putShort((short) 0);
        bb.putShort((short) 0);
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decode(badLenRaw, 0, badLenRaw.length),
                "0-byte TYPE_CONTROL_VOLUME must be rejected on decode");

        byte[] badValRaw = new WirePacket(
                WirePacket.TYPE_CONTROL_VOLUME, 0, 0, 1L, 0L, 0, 1, 0L, 0,
                WirePacket.encodeControlVolumePayload(42)).encode();
        badValRaw[WirePacket.HEADER_SIZE] = (byte) 101;
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decode(badValRaw, 0, badValRaw.length),
                "volume=101 must be rejected on decode");
    }

    private static void testAdaptiveControllerSharpTextPreset() {
        AdaptiveController ctrl = new AdaptiveController();
        ctrl.setQualityPreset(AdaptiveController.QualityPreset.SHARP_TEXT);
        AdaptiveController.EncoderProfile initial = ctrl.currentProfile();
        assertTrue(initial.width == 1920 && initial.height == 1080, "SHARP_TEXT must start at 1080p");
        assertTrue(initial.targetFps == 30, "SHARP_TEXT must target 30 fps");
        assertTrue(initial.bitrateBps == 4_500_000, "SHARP_TEXT default bitrate must be 4_500_000");
        assertTrue(initial.fecGroupSize == 10, "SHARP_TEXT base fecGroupSize must be 10");
        assertTrue(!initial.preferHevc, "SHARP_TEXT must have preferHevc=false");

        AdaptiveController.EncoderProfile p = initial;
        for (int i = 0; i < 20; i++) {
            p = ctrl.update(5.0, 0.0, 0.0, 0, 0);
        }
        assertTrue(p.bitrateBps == 8_000_000, "SHARP_TEXT must ramp up to 8_000_000 bps, got " + p.bitrateBps);
        assertTrue(p.targetFps == 30, "SHARP_TEXT must stay at 30 fps, got " + p.targetFps);
        assertTrue(p.width == 1920 && p.height == 1080, "SHARP_TEXT must stay at 1080p");
        assertTrue(p.fecGroupSize == 10, "SHARP_TEXT clean fecGroupSize must be 10");

        // Severe thermal drops 1080p30 -> 720p30, then clean recovery restores 1080p30 (never 60fps)
        p = ctrl.update(5.0, 0.0, 0.0, 0, 3);
        assertTrue(p.width == 1280 && p.height == 720 && p.targetFps == 30, "expected 720p30 after thermal");
        for (int i = 0; i < 25; i++) {
            p = ctrl.update(4.0, 0.0, 0.0, 0, 0);
        }
        assertTrue(p.width == 1920 && p.height == 1080 && p.targetFps == 30,
                "SHARP_TEXT must recover to 1080p30 (prioritizing resolution over 60fps)");
    }
}
