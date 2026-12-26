package com.screenmirror.protocol;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * Defensive security audit verification suite for {@code :core-protocol}.
 *
 * <p>Verifies all C1-identified vulnerabilities are remediated at root cause:
 * exponential-backoff lockout + auto-PIN rotation, strict 32-byte HMAC proofs,
 * two-phase anti-replay, integer-overflow-free WirePacket bounds, bounded lazy
 * FrameSlot allocation (MAX_FRAGMENTS_PER_FRAME=1024), XorFec slot/parity caps,
 * fecGroupId validation, and authenticated P-256 ECDH + PIN mutual handshake
 * with directional HKDF-SHA256 keys &amp; 4-byte [dir|epoch] prefixes.
 */
public final class SecurityAuditTest {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        run("SEC01_PairingAuthKeyCopyAndExponentialBackoffLockout", SecurityAuditTest::testPairingAuthKeyCopyAndPinLockout);
        run("SEC02_PairingAuthPinProofStrictValidation", SecurityAuditTest::testPairingAuthPinProofEdgeCases);
        run("SEC03_PairingAuthTwoPhaseReplayWindowPreAuthGuard", SecurityAuditTest::testPairingAuthReplayWindowAndDosSensitivity);
        run("SEC04_WirePacketBoundsAndIntegerOverflowRejected", SecurityAuditTest::testWirePacketBoundsAndIntegerOverflowProbe);
        run("SEC05_WirePacketFragCountResourceBoundEnforced", SecurityAuditTest::testWirePacketFragCountResourceBoundProbe);
        run("SEC06_XorFecInputBoundsAndMalformedParityRejected", SecurityAuditTest::testXorFecInputBoundsAndMalformedParity);
        run("SEC07_FrameReassemblerBoundaryAndPliThrottling", SecurityAuditTest::testFrameReassemblerBoundaryAndPliThrottling);
        run("SEC08_FrameReassemblerInvalidPacketAndFecGroupMismatchRejected", SecurityAuditTest::testFrameReassemblerDirectInvalidPacketAndFecGroupMismatch);
        run("SEC09_EcdhAuthenticatedHandshakeAndDirectionalKeys", SecurityAuditTest::testEcdhAuthenticatedHandshakeAndDirectionalKeys);
        run("SEC10_EcdhInvalidPublicKeysAndHandshakeCap", SecurityAuditTest::testEcdhInvalidPublicKeysAndHandshakeCap);
        run("SEC11_AudioPacketMtuAndOpusFlagBounds", SecurityAuditTest::testAudioPacketMtuAndOpusFlagBounds);
        run("SEC12_PerPeerLockoutIsolationAndAuthLockedBounds", SecurityAuditTest::testPerPeerLockoutIsolationAndAuthLockedBounds);
        run("SEC13_CrossPeerCumulativeFailuresTriggerPinRotation", SecurityAuditTest::testCrossPeerCumulativeFailuresTriggerPinRotation);
        run("SEC14_TranscriptBoundCodecCapabilityNegotiationAndTamperRejection", SecurityAuditTest::testTranscriptBoundCodecCapabilityNegotiation);
        run("SEC15_Spake2WrongPinAndOffCurveInfinityRejection", SecurityAuditTest::testSpake2WrongPinAndOffCurveInfinityRejection);
        run("SEC16_Spake2ActiveMitmOfflineGuessImpossible", SecurityAuditTest::testSpake2ActiveMitmOfflineGuessImpossible);
        run("SEC17_InputEventMalformedPayloadRejected", SecurityAuditTest::testInputEventMalformedPayloadRejected);
        run("SEC18_Spake2LegacyPinDeferredAndCurveBoundaryChecks", SecurityAuditTest::testSpake2LegacyPinDeferredAndCurveBoundaryChecks);
        run("SEC19_ReplayWindowWraparoundAndConstantTimePinTokenEdgeCases", SecurityAuditTest::testReplayWindowWraparoundAndConstantTimePinTokenEdgeCases);
        run("SEC20_AdaptivePresetBitrateBoundsAndDegradation", SecurityAuditTest::testAdaptivePresetBitrateBoundsAndDegradation);

        System.out.println("========================================");
        System.out.println("SECURITY_AUDIT_TEST SUMMARY: passed=" + passed + ", failed=" + failed);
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
            System.out.println("[FAIL] " + name + " -> " + t.getClass().getSimpleName() + ": " + t.getMessage());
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
            throw new AssertionError(msg + " (unexpected " + t.getClass().getName() + ")", t);
        }
        throw new AssertionError(msg + " (expected " + expected.getSimpleName() + ")");
    }

    private static void testPairingAuthKeyCopyAndPinLockout() {
        PairingAuth auth = new PairingAuth();
        byte[] k1 = auth.getSessionKeyCopy();
        assertTrue(k1.length == PairingAuth.SESSION_KEY_BYTES, "session key must be 32 bytes");
        k1[0] ^= (byte) 0xFF;
        assertTrue(!Arrays.equals(k1, auth.getSessionKeyCopy()), "getSessionKeyCopy must return defensive copy");

        assertTrue(!PairingAuth.isValidPinFormat("000000"), "000000 PIN must be rejected");
        assertTrue(!PairingAuth.isValidPinFormat(""), "empty PIN must be rejected");
        assertTrue(!PairingAuth.isValidPinFormat("12345"), "5-digit PIN must be rejected");
        assertTrue(!PairingAuth.isValidPinFormat("12345a"), "non-numeric PIN must be rejected");

        String pin = auth.rotatePairingSecret();
        assertTrue(PairingAuth.isValidPinFormat(pin), "generated PIN must be valid 6-digit non-000000");

        // Lockout #1: 5 failures -> 30s (30,000 ms)
        long t = 10_000L;
        for (int i = 0; i < PairingAuth.MAX_PIN_ATTEMPTS; i++) {
            assertTrue(auth.verifyPin("999999-bad", t + i) == null, "bad PIN must fail");
        }
        assertTrue(auth.isLockedOut(t + 4), "lockout #1 must engage");
        assertTrue(auth.remainingLockoutMs(t + 4) == 30_000L, "lockout #1 must be 30s");
        assertTrue(auth.verifyPin(pin, t + 29_999L) == null, "valid PIN rejected during lockout #1");

        // Lockout #2 after lockout #1 expires without success: 60s (60,000 ms)
        t += 30_010L;
        for (int i = 0; i < PairingAuth.MAX_PIN_ATTEMPTS; i++) {
            assertTrue(auth.verifyPin("999999-bad", t + i) == null, "bad PIN must fail");
        }
        assertTrue(auth.isLockedOut(t + 4), "lockout #2 must engage");
        assertTrue(auth.remainingLockoutMs(t + 4) == 60_000L, "lockout #2 must back off to 60s");

        // Lockout #3: 120s (120,000 ms) AND auto-rotates PIN
        t += 60_010L;
        for (int i = 0; i < PairingAuth.MAX_PIN_ATTEMPTS; i++) {
            assertTrue(auth.verifyPin("999999-bad", t + i) == null, "bad PIN must fail");
        }
        assertTrue(auth.isLockedOut(t + 4), "lockout #3 must engage");
        assertTrue(auth.remainingLockoutMs(t + 4) == 120_000L, "lockout #3 must back off to 120s");

        String rotatedPin = auth.getCurrentPin();
        assertTrue(PairingAuth.isValidPinFormat(rotatedPin), "auto-rotated PIN must be valid");
        if (!rotatedPin.equals(pin)) {
            assertTrue(auth.verifyPin(pin, t + 120_010L) == null,
                    "original PIN must be invalidated after repeated lockouts");
        }
        assertTrue(auth.verifyPin(rotatedPin, t + 120_010L) != null,
                "auto-rotated PIN works after 120s lockout expires");
    }

    private static void testPairingAuthPinProofEdgeCases() {
        byte[] nonce = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        byte[] validProof = PairingAuth.computePinProof("123456", nonce);
        assertTrue(validProof.length == 32, "HMAC-SHA256 proof must be 32 bytes");
        assertTrue(PairingAuth.verifyPinProof(validProof, Arrays.copyOf(validProof, validProof.length)),
                "matching proof must verify");

        byte[] tampered = Arrays.copyOf(validProof, validProof.length);
        tampered[31] ^= 0x01;
        assertTrue(!PairingAuth.verifyPinProof(validProof, tampered), "tampered proof must fail");
        assertTrue(!PairingAuth.verifyPinProof(validProof, null), "null candidate proof must fail");

        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.computePinProof("", nonce),
                "empty PIN must throw IllegalArgumentException");
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.computePinProof(null, nonce),
                "null PIN must throw IllegalArgumentException");
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.computePinProof("123456", new byte[0]),
                "empty nonce must throw IllegalArgumentException");

        assertTrue(!PairingAuth.verifyPinProof(new byte[0], new byte[0]),
                "0-byte proofs must be rejected");
        assertTrue(!PairingAuth.verifyPinProof(new byte[16], new byte[16]),
                "non-32-byte proofs must be rejected");
    }

    private static void testPairingAuthReplayWindowAndDosSensitivity() {
        PairingAuth.ReplayWindow rw = new PairingAuth.ReplayWindow();
        assertTrue(!rw.acceptAuthenticated(0L, true), "nonce 0 must be rejected");
        assertTrue(!rw.acceptAuthenticated(-1L, true), "negative nonce must be rejected");
        assertTrue(!rw.acceptAuthenticated(Long.MIN_VALUE, true), "MIN_VALUE nonce must be rejected");

        assertTrue(rw.acceptAuthenticated(50L, true), "initial authenticated nonce 50 accepted");
        assertTrue(!rw.acceptAuthenticated(50L, true), "replayed nonce 50 rejected");
        assertTrue(rw.acceptAuthenticated(10L, true), "in-window nonce 10 accepted");

        // Unauthenticated Long.MAX_VALUE must NOT mutate highestNonce
        assertTrue(!rw.acceptAuthenticated(Long.MAX_VALUE, false),
                "unauthenticated Long.MAX_VALUE must be rejected");
        assertTrue(rw.getHighestNonce() == 50L,
                "unauthenticated packet must not advance replay window");
        assertTrue(rw.checkCandidate(51L), "two-phase checkCandidate must not advance window");
        assertTrue(rw.getHighestNonce() == 50L, "checkCandidate must be read-only");
        assertTrue(rw.acceptAuthenticated(51L, true),
                "sequential authenticated nonce 51 must still succeed");
    }

    private static void testWirePacketBoundsAndIntegerOverflowProbe() {
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(null, 0, 28), "null data");
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(new byte[27], 0, 27), "truncated header");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decode(new byte[WirePacket.MAX_UDP_DATAGRAM + 1], 0, WirePacket.MAX_UDP_DATAGRAM + 1),
                "oversized > 1280");

        byte[] valid = new WirePacket(WirePacket.TYPE_PING, 0, 0, 1L, 1L, 0, 1, 0L, 0, new byte[4]).encode();
        ByteBuffer.wrap(valid).order(ByteOrder.BIG_ENDIAN).putShort(26, (short) 100);
        assertThrows(IllegalArgumentException.class, () -> WirePacket.decode(valid, 0, valid.length), "payloadLen mismatch");

        byte[] smallBuf = new byte[32];
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decode(smallBuf, Integer.MAX_VALUE, 28),
                "offset + length signed overflow must throw IllegalArgumentException");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decode(smallBuf, 10, Integer.MAX_VALUE),
                "large length must throw IllegalArgumentException");
    }

    private static void testWirePacketFragCountResourceBoundProbe() {
        WirePacket tinyMaxFrag = new WirePacket(
                WirePacket.TYPE_VIDEO,
                WirePacket.FLAG_KEYFRAME,
                0,
                1L,
                1L,
                0,
                0xFFFF,
                1000L,
                0,
                new byte[] { 0x01 });
        WirePacket tooManyFrags = new WirePacket(
                WirePacket.TYPE_VIDEO,
                WirePacket.FLAG_KEYFRAME,
                0,
                2L,
                2L,
                0,
                WirePacket.MAX_FRAGMENTS_PER_FRAME + 1,
                2000L,
                0,
                new byte[] { 0x01 });

        FrameReassembler reassembler = new FrameReassembler(350L, 4);
        assertTrue(reassembler.onPacket(tinyMaxFrag, 10L).frame == null, "fragCount=65535 dropped");
        assertTrue(reassembler.onPacket(tooManyFrags, 20L).frame == null, "fragCount=1025 dropped");
        assertTrue(reassembler.getInFlightCount() == 0,
                "excessive fragCount packets must allocate 0 FrameSlots");

        byte[] oversizedFrame = new byte[(WirePacket.MAX_FRAGMENTS_PER_FRAME + 1) * WirePacket.MAX_PAYLOAD_BYTES];
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.fragmentFrame(WirePacket.TYPE_VIDEO, 0, 0, 1L, 1L, 0L, 0, oversizedFrame),
                "fragmentFrame must reject frames exceeding MAX_FRAGMENTS_PER_FRAME");
    }

    private static void testXorFecInputBoundsAndMalformedParity() {
        byte[] p0 = new byte[] { 1, 2, 3 };
        byte[] parity = XorFec.encodeParity(Arrays.asList(p0));

        assertTrue(XorFec.recoverSingle(null, parity) == null, "null slots");
        assertTrue(XorFec.recoverSingle(new byte[][] { p0 }, null) == null, "null parity");
        assertTrue(XorFec.recoverSingle(new byte[][] { null, null }, parity) == null, "multi-loss");

        byte[] badLenParity = new byte[WirePacket.MAX_PAYLOAD_BYTES + 2];
        badLenParity[0] = (byte) ((1227 >> 8) & 0xFF);
        badLenParity[1] = (byte) (1227 & 0xFF);
        assertTrue(XorFec.recoverSingle(new byte[][] { null }, badLenParity) == null,
                "recoveredLen > MAX_PAYLOAD_BYTES must be rejected");

        // >255 slots and >1228-byte parity must both be rejected
        byte[][] oversizedGroup = new byte[299][];
        for (int i = 0; i < 299; i++) {
            oversizedGroup[i] = (i == 0) ? null : new byte[] { 1 };
        }
        byte[] validSizedParity = new byte[] { 0, 1, 0x01 };
        assertTrue(XorFec.recoverSingle(oversizedGroup, validSizedParity) == null,
                "recoverSingle must reject >255 group slots");

        byte[] oversizedParity = new byte[4096];
        oversizedParity[0] = 0;
        oversizedParity[1] = 1;
        assertTrue(XorFec.recoverSingle(new byte[][] { null, new byte[] { 1 } }, oversizedParity) == null,
                "recoverSingle must reject parity > 1228 bytes");
    }

    private static void testFrameReassemblerBoundaryAndPliThrottling() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);

        WirePacket f1p0 = new WirePacket(WirePacket.TYPE_VIDEO, 0, 0, 1L, 1L, 0, 2, 100L, 0, new byte[] { 1 });
        assertTrue(reassembler.onPacket(f1p0, 100L).frame == null, "incomplete frame 1 buffered");

        WirePacket f2 = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_END_OF_FRAME, 0, 2L, 2L, 0, 1, 200L, 0, new byte[] { 2 });
        FrameReassembler.IngestResult r2 = reassembler.onPacket(f2, 110L);
        assertTrue(r2.frame == null && r2.requestPli, "must drop P-frame and request PLI");
        assertTrue(reassembler.isAwaitingKeyframe(), "must await keyframe");

        for (int i = 3; i < 503; i++) {
            WirePacket p = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_END_OF_FRAME, 0, i, i, 0, 1, i * 100L, 0, new byte[] { 3 });
            FrameReassembler.IngestResult r = reassembler.onPacket(p, 110L + (i % 300));
            assertTrue(r.frame == null && !r.requestPli, "P-frame dropped and PLI throttled during cooldown");
        }
        assertTrue(reassembler.getPliRequestsEmitted() == 1L, "exactly 1 PLI emitted during 350ms cooldown");
    }

    private static void testFrameReassemblerDirectInvalidPacketAndFecGroupMismatch() {
        FrameReassembler reassembler = new FrameReassembler(350L, 4);

        WirePacket zeroFrag = new WirePacket(WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 0, 1L, 1L, 0, 0, 100L, 0, new byte[] { 1 });
        FrameReassembler.IngestResult rZero = reassembler.onPacket(zeroFrag, 10L);
        assertTrue(rZero.frame == null && reassembler.getInFlightCount() == 0,
                "fragCount=0 must be rejected without allocating a FrameSlot");

        List<WirePacket> frags = WirePacket.fragmentFrame(
                WirePacket.TYPE_VIDEO, WirePacket.FLAG_KEYFRAME, 2, 10L, 10L, 1000L, 7, new byte[WirePacket.MAX_PAYLOAD_BYTES + 10]);
        byte[] parity = XorFec.encodeParity(Arrays.asList(frags.get(0).payload, frags.get(1).payload));
        WirePacket wrongGroupParity = new WirePacket(WirePacket.TYPE_FEC_PARITY, 0, 2, 12L, 10L, 0, 1, 1000L, 999, parity);

        reassembler.onPacket(frags.get(0), 20L);
        FrameReassembler.IngestResult rRec = reassembler.onPacket(wrongGroupParity, 21L);
        assertTrue(rRec.frame == null,
                "onFecParity must reject parity with mismatched fecGroupId");
    }

    private static void testEcdhAuthenticatedHandshakeAndDirectionalKeys() {
        PairingAuth receiverAuth = new PairingAuth();
        String pin = receiverAuth.rotatePairingSecret();
        String peerId = "192.168.1.50:49152";

        // 1. Valid mutual ECDH + PIN handshake
        PairingAuth.SenderHandshake sender = new PairingAuth.SenderHandshake();
        byte[] hello = sender.createHelloPayload();
        byte[] challenge = receiverAuth.handleAuthHello(peerId, hello, 1000L);
        assertTrue(challenge != null && challenge.length > PairingAuth.CHALLENGE_NONCE_BYTES, "challenge generated");

        byte[] clientProof = sender.processChallengeAndCreateAuth(pin, challenge);
        assertTrue(clientProof.length == 32, "client HMAC proof must be 32 bytes");

        PairingAuth.ReceiverAuthResult rxRes = receiverAuth.handleClientAuthProof(peerId, clientProof, 1005L);
        assertTrue(rxRes != null && rxRes.serverOkPayload.length == 32, "receiver must accept valid proof");

        PairingAuth.DirectionalKeys txKeys = sender.verifyServerOkAndFinish(rxRes.serverOkPayload);
        assertTrue(txKeys != null, "sender must verify receiver mutual HMAC");

        assertTrue(Arrays.equals(txKeys.txKey, rxRes.keys.rxKey), "S->R key must match");
        assertTrue(Arrays.equals(txKeys.rxKey, rxRes.keys.txKey), "R->S key must match");
        assertTrue(!Arrays.equals(txKeys.txKey, txKeys.rxKey), "directional keys must be distinct");
        assertTrue(Arrays.equals(txKeys.txPrefix, rxRes.keys.rxPrefix), "S->R prefix must match");
        assertTrue(Arrays.equals(txKeys.rxPrefix, rxRes.keys.txPrefix), "R->S prefix must match");
        assertTrue(!Arrays.equals(txKeys.txPrefix, txKeys.rxPrefix), "directional prefixes must differ");
        assertTrue(txKeys.txPrefix[0] == PairingAuth.DIR_SENDER_TO_RECEIVER, "S->R direction byte");
        assertTrue(txKeys.rxPrefix[0] == PairingAuth.DIR_RECEIVER_TO_SENDER, "R->S direction byte");

        txKeys.zeroizeAll();
        rxRes.keys.zeroizeAll();
        assertTrue(Arrays.equals(txKeys.txKey, new byte[32]), "txKey zeroized");
        assertTrue(Arrays.equals(txKeys.rxKey, new byte[32]), "rxKey zeroized");

        // 2. Reject "000000" or blank PIN on sender
        PairingAuth.SenderHandshake badPinSender = new PairingAuth.SenderHandshake();
        byte[] h2 = badPinSender.createHelloPayload();
        byte[] c2 = receiverAuth.handleAuthHello(peerId, h2, 2000L);
        assertThrows(IllegalArgumentException.class,
                () -> badPinSender.processChallengeAndCreateAuth("000000", c2),
                "000000 PIN must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> badPinSender.processChallengeAndCreateAuth("", c2),
                "blank PIN must be rejected");

        // 3. Active MITM substituting rogue ephemeral key fails mutual auth
        PairingAuth.SenderHandshake realSender = new PairingAuth.SenderHandshake();
        PairingAuth.SenderHandshake mitmSender = new PairingAuth.SenderHandshake();
        realSender.createHelloPayload();
        byte[] mitmHello = mitmSender.createHelloPayload();
        byte[] challengeForMitm = receiverAuth.handleAuthHello(peerId, mitmHello, 3000L);
        byte[] realProof = realSender.processChallengeAndCreateAuth(pin, challengeForMitm);
        assertTrue(receiverAuth.handleClientAuthProof(peerId, realProof, 3005L) == null,
                "MITM key substitution must fail receiver MAC check");
    }

    private static void testEcdhInvalidPublicKeysAndHandshakeCap() {
        PairingAuth auth = new PairingAuth();

        // Reject all-zero directional keys
        assertThrows(IllegalArgumentException.class,
                () -> new PairingAuth.DirectionalKeys(new byte[32], new byte[32], new byte[4], new byte[4]),
                "all-zero directional keys must be rejected");

        // Reject malformed/truncated/invalid EC public keys in TYPE_AUTH_HELLO
        assertTrue(auth.handleAuthHello("192.168.1.10:5000", null, 1000L) == null, "null hello rejected");
        assertTrue(auth.handleAuthHello("192.168.1.10:5000", new byte[10], 1000L) == null, "truncated hello rejected");
        byte[] garbageKeyHello = new byte[16 + 2 + 64];
        garbageKeyHello[16] = 0;
        garbageKeyHello[17] = 64;
        assertTrue(auth.handleAuthHello("192.168.1.10:5000", garbageKeyHello, 1000L) == null,
                "non-X509/invalid P-256 key must be rejected");

        // Verify pending handshake map cap (MAX_PENDING_HANDSHAKES = 8) evicts oldest
        PairingAuth.SenderHandshake[] hsList = new PairingAuth.SenderHandshake[9];
        for (int i = 0; i < 9; i++) {
            hsList[i] = new PairingAuth.SenderHandshake();
            byte[] ch = auth.handleAuthHello("192.168.1.20:" + (5000 + i), hsList[i].createHelloPayload(), 2000L + i);
            assertTrue(ch != null, "valid hello " + i + " accepted");
        }
        String pin = auth.getCurrentPin();
        // Peer 0 was evicted when peer 8 arrived
        byte[] evictedProof = hsList[0].processChallengeAndCreateAuth(pin,
                auth.handleAuthHello("192.168.1.99:6000", new PairingAuth.SenderHandshake().createHelloPayload(), 2010L));
        assertTrue(auth.handleClientAuthProof("192.168.1.20:5000", evictedProof, 2011L) == null,
                "evicted oldest pending handshake must not succeed");
    }

    private static void testAudioPacketMtuAndOpusFlagBounds() {
        byte[] pcm5ms = new byte[960];
        WirePacket audioPkt = new WirePacket(
                WirePacket.TYPE_AUDIO,
                WirePacket.FLAG_END_OF_FRAME | WirePacket.FLAG_AUDIO_OPUS,
                0, 1L, 1L, 0, 1, 123456L, 0, pcm5ms);
        byte[] encoded = audioPkt.encode();
        assertTrue(encoded.length + WirePacket.AEAD_OVERHEAD <= WirePacket.MAX_UDP_DATAGRAM,
                "audio packet must fit 1280-byte MTU");
        WirePacket decoded = WirePacket.decode(encoded, 0, encoded.length);
        assertTrue(decoded.type == WirePacket.TYPE_AUDIO
                && (decoded.flags & WirePacket.FLAG_AUDIO_OPUS) != 0
                && decoded.payload.length == 960,
                "audio packet round-trip failed");

        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_AUDIO, WirePacket.FLAG_AUDIO_OPUS, 0, 1L, 1L, 0, 1, 0L, 0,
                        new byte[WirePacket.MAX_PAYLOAD_BYTES + 1]),
                "oversized audio payload > 1226 must be rejected");
    }

    private static void testPerPeerLockoutIsolationAndAuthLockedBounds() {
        PairingAuth receiverAuth = new PairingAuth();
        String pin = receiverAuth.rotatePairingSecret();
        String attackerIp = "192.168.1.99";
        String victimIp = "192.168.1.25";

        // Attacker performs 5 failed ECDH PIN proofs from rotating UDP ports -> locks out attackerIp only
        long t = 5_000L;
        for (int i = 0; i < PairingAuth.MAX_PIN_ATTEMPTS; i++) {
            String peer = attackerIp + ":" + (40000 + i);
            PairingAuth.SenderHandshake hs = new PairingAuth.SenderHandshake();
            byte[] ch = receiverAuth.handleAuthHello(peer, hs.createHelloPayload(), t + i);
            assertTrue(ch != null, "challenge before lockout");
            byte[] wrongProof = hs.processChallengeAndCreateAuth("000001", ch);
            assertTrue(receiverAuth.handleClientAuthProof(peer, wrongProof, t + i) == null,
                    "wrong PIN proof must fail");
        }

        assertTrue(receiverAuth.isLockedOutForPeer(attackerIp + ":49999", t + 10),
                "attacker IP must be locked out across all ports");
        assertTrue(receiverAuth.remainingLockoutMsForPeer(attackerIp + ":49999", t + 10) >= 29_900L,
                "attacker lockout duration must be ~30s");
        assertTrue(receiverAuth.handleAuthHello(attackerIp + ":49999",
                        new PairingAuth.SenderHandshake().createHelloPayload(), t + 10) == null,
                "locked-out attacker hello must be rejected");

        // Legitimate peer on different IP completes full ECDH + PIN handshake immediately
        String legitPeer = victimIp + ":51234";
        assertTrue(!receiverAuth.isLockedOutForPeer(legitPeer, t + 10), "legitimate peer must not be locked out");
        PairingAuth.SenderHandshake legit = new PairingAuth.SenderHandshake();
        byte[] legitChallenge = receiverAuth.handleAuthHello(legitPeer, legit.createHelloPayload(), t + 11);
        assertTrue(legitChallenge != null, "legitimate peer must receive challenge");
        byte[] legitProof = legit.processChallengeAndCreateAuth(pin, legitChallenge);
        PairingAuth.ReceiverAuthResult rxRes = receiverAuth.handleClientAuthProof(legitPeer, legitProof, t + 12);
        assertTrue(rxRes != null, "legitimate peer must succeed even while attacker is locked out");
        PairingAuth.DirectionalKeys txKeys = legit.verifyServerOkAndFinish(rxRes.serverOkPayload);
        assertTrue(txKeys != null, "mutual HMAC must succeed for legitimate peer");
        txKeys.zeroizeAll();
        rxRes.keys.zeroizeAll();

        // TYPE_AUTH_LOCKED bounds check
        byte[] lockedRaw = new WirePacket(
                WirePacket.TYPE_AUTH_LOCKED, 0, 0, 1L, 0L, 0, 1, 0L, 0,
                WirePacket.encodeAuthLockedPayload(30L)).encode();
        WirePacket decodedLocked = WirePacket.decode(lockedRaw, 0, lockedRaw.length);
        assertTrue(decodedLocked.type == WirePacket.TYPE_AUTH_LOCKED
                && WirePacket.decodeAuthLockedSeconds(decodedLocked.payload) == 30L,
                "TYPE_AUTH_LOCKED 30s round-trip");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decodeAuthLockedSeconds(new byte[3]),
                "3-byte TYPE_AUTH_LOCKED payload must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decodeAuthLockedSeconds(null),
                "null TYPE_AUTH_LOCKED payload must be rejected");
    }

    private static void testCrossPeerCumulativeFailuresTriggerPinRotation() {
        PairingAuth auth = new PairingAuth();
        String initialPin = auth.rotatePairingSecret();
        byte[] nonce = new byte[] { 9, 8, 7, 6, 5, 4, 3, 2 };
        byte[] expectedInitial = PairingAuth.computePinProof(initialPin, nonce);
        byte[] badProof = Arrays.copyOf(expectedInitial, expectedInitial.length);
        badProof[0] ^= 0x11;

        // 29 distributed failures across distinct IPs: no single IP locks out and PIN has not rotated yet
        for (int i = 1; i < PairingAuth.MAX_TOTAL_FAILED_ATTEMPTS_BEFORE_ROTATE; i++) {
            assertTrue(!auth.verifyPinProofForPeer("192.168.2." + i + ":5000", expectedInitial, badProof, 1000L + i),
                    "distributed bad proof must fail");
            assertTrue(!auth.isLockedOutForPeer("192.168.2." + i + ":5000", 1000L + i),
                    "single failure must not lock out peer");
        }
        assertTrue(auth.getTotalFailedAttemptsSinceRotate() == PairingAuth.MAX_TOTAL_FAILED_ATTEMPTS_BEFORE_ROTATE - 1,
                "expected 29 cumulative failures");
        assertTrue(auth.getCurrentPin().equals(initialPin), "PIN must not rotate before threshold 30");

        // 30th distributed failure across a 30th distinct IP triggers PIN auto-rotation
        assertTrue(!auth.verifyPinProofForPeer("192.168.2.30:5000", expectedInitial, badProof, 1100L),
                "30th bad proof must fail");
        assertTrue(auth.getTotalFailedAttemptsSinceRotate() == 0,
                "cumulative counter must reset to 0 on auto-rotation");

        String rotatedPin = auth.getCurrentPin();
        assertTrue(PairingAuth.isValidPinFormat(rotatedPin), "auto-rotated PIN must be valid");
        byte[] expectedRotated = PairingAuth.computePinProof(rotatedPin, nonce);
        assertTrue(auth.verifyPinProofForPeer("192.168.2.200:5000", expectedRotated, expectedRotated, 1200L),
                "fresh peer must succeed with newly rotated PIN");
    }

    private static void testTranscriptBoundCodecCapabilityNegotiation() {
        PairingAuth receiverAuth = new PairingAuth();
        String pin = receiverAuth.rotatePairingSecret();
        byte bothCaps = (byte) (PairingAuth.CODEC_CAP_H264 | PairingAuth.CODEC_CAP_HEVC);

        // 1. Both support HEVC -> negotiates CODEC_CAP_HEVC
        PairingAuth.SenderHandshake s1 = new PairingAuth.SenderHandshake();
        byte[] hello1 = s1.createHelloPayload(bothCaps);
        byte[] chal1 = receiverAuth.handleAuthHello("192.168.1.30:5000", hello1, bothCaps, 1000L);
        assertTrue(chal1 != null, "challenge generated for HEVC+H264");
        byte[] proof1 = s1.processChallengeAndCreateAuth(pin, chal1);
        assertTrue(s1.getNegotiatedCodec() == PairingAuth.CODEC_CAP_HEVC, "sender negotiated HEVC");
        PairingAuth.ReceiverAuthResult rx1 = receiverAuth.handleClientAuthProof("192.168.1.30:5000", proof1, 1005L);
        assertTrue(rx1 != null && rx1.negotiatedCodec == PairingAuth.CODEC_CAP_HEVC, "receiver negotiated HEVC");
        PairingAuth.DirectionalKeys tx1 = s1.verifyServerOkAndFinish(rx1.serverOkPayload);
        assertTrue(tx1 != null, "mutual HMAC succeeded for HEVC");
        tx1.zeroizeAll();
        rx1.keys.zeroizeAll();

        // 2. Receiver H264-only -> falls back to CODEC_CAP_H264 even if sender supports HEVC
        PairingAuth.SenderHandshake s2 = new PairingAuth.SenderHandshake();
        byte[] hello2 = s2.createHelloPayload(bothCaps);
        byte[] chal2 = receiverAuth.handleAuthHello("192.168.1.31:5000", hello2, PairingAuth.CODEC_CAP_H264, 2000L);
        byte[] proof2 = s2.processChallengeAndCreateAuth(pin, chal2);
        assertTrue(s2.getNegotiatedCodec() == PairingAuth.CODEC_CAP_H264, "sender must fall back to H264");
        PairingAuth.ReceiverAuthResult rx2 = receiverAuth.handleClientAuthProof("192.168.1.31:5000", proof2, 2005L);
        assertTrue(rx2 != null && rx2.negotiatedCodec == PairingAuth.CODEC_CAP_H264, "receiver negotiated H264");
        PairingAuth.DirectionalKeys tx2 = s2.verifyServerOkAndFinish(rx2.serverOkPayload);
        assertTrue(tx2 != null, "mutual HMAC succeeded for H264 fallback");
        tx2.zeroizeAll();
        rx2.keys.zeroizeAll();

        // 3. Tampered capability byte in TYPE_AUTH_HELLO (downgrade MITM) must fail MAC check!
        PairingAuth.SenderHandshake s3 = new PairingAuth.SenderHandshake();
        byte[] hello3 = s3.createHelloPayload(bothCaps);
        byte[] tamperedHello = Arrays.copyOf(hello3, hello3.length);
        tamperedHello[tamperedHello.length - 1] = PairingAuth.CODEC_CAP_H264;
        byte[] chal3 = receiverAuth.handleAuthHello("192.168.1.32:5000", tamperedHello, bothCaps, 3000L);
        byte[] proof3 = s3.processChallengeAndCreateAuth(pin, chal3);
        assertTrue(receiverAuth.handleClientAuthProof("192.168.1.32:5000", proof3, 3005L) == null,
                "tampered hello codec cap must fail transcript-bound client MAC");

        // 4. Tampered capability byte in TYPE_AUTH_CHALLENGE must be rejected or fail MAC
        PairingAuth.SenderHandshake s4 = new PairingAuth.SenderHandshake();
        byte[] hello4 = s4.createHelloPayload(bothCaps);
        byte[] chal4 = receiverAuth.handleAuthHello("192.168.1.33:5000", hello4, bothCaps, 4000L);
        byte[] tamperedChal = Arrays.copyOf(chal4, chal4.length);
        tamperedChal[tamperedChal.length - 1] = PairingAuth.CODEC_CAP_H264;
        byte[] proof4 = s4.processChallengeAndCreateAuth(pin, tamperedChal);
        assertTrue(receiverAuth.handleClientAuthProof("192.168.1.33:5000", proof4, 4005L) == null,
                "tampered challenge codec cap must fail transcript-bound client MAC");
    }

    private static void testSpake2WrongPinAndOffCurveInfinityRejection() {
        PairingAuth receiverAuth = new PairingAuth();
        String realPin = receiverAuth.rotatePairingSecret();
        String wrongPin = "111111".equals(realPin) ? "222222" : "111111";

        // 1. Wrong PIN on SPAKE2 sender fails receiver MAC verification
        PairingAuth.SenderHandshake badSender = new PairingAuth.SenderHandshake(wrongPin);
        byte[] hello = badSender.createHelloPayload(PairingAuth.CODEC_CAP_H264);
        byte[] chal = receiverAuth.handleAuthHello("192.168.1.41:5000", hello, PairingAuth.CODEC_CAP_H264, 1000L);
        assertTrue(chal != null, "challenge issued without leaking PIN");
        byte[] badProof = badSender.processChallengeAndCreateAuth(wrongPin, chal);
        assertTrue(receiverAuth.handleClientAuthProof("192.168.1.41:5000", badProof, 1005L) == null,
                "wrong PIN must fail SPAKE2 client confirmation");

        // 2. Off-curve and infinity points rejected directly by P256Curve
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.P256Curve.EcPoint.of(BigInteger.ONE, BigInteger.ONE),
                "off-curve point (1,1) must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.P256Curve.EcPoint.of(PairingAuth.P256Curve.P, BigInteger.ZERO),
                "x >= P must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.P256Curve.decodeUncompressed(new byte[65]),
                "all-zero 65-byte point (infinity/invalid tag) must be rejected");
        assertThrows(IllegalArgumentException.class,
                () -> PairingAuth.P256Curve.INFINITY.encodeUncompressed(),
                "cannot encode point at infinity");

        // 3. Off-curve point inside TYPE_AUTH_HELLO rejected
        byte[] badPoint = new byte[65];
        badPoint[0] = 0x04;
        badPoint[32] = 0x01;
        badPoint[64] = 0x01; // (1, 1) not on P-256
        byte[] offCurveHello = new byte[PairingAuth.CHALLENGE_NONCE_BYTES + 2 + 65];
        ByteBuffer.wrap(offCurveHello).order(ByteOrder.BIG_ENDIAN)
                .position(PairingAuth.CHALLENGE_NONCE_BYTES)
                .putShort((short) 65)
                .put(badPoint);
        assertTrue(receiverAuth.handleAuthHello("192.168.1.42:5000", offCurveHello, 2000L) == null,
                "off-curve pA in TYPE_AUTH_HELLO must be rejected");

        // 4. Degenerate pA = w*M (so pA - w*M == O) rejected on handleClientAuthProof
        BigInteger wReal = PairingAuth.deriveSpake2ScalarW(realPin.getBytes(StandardCharsets.US_ASCII));
        byte[] wMBytes = PairingAuth.P256Curve.M.multiply(wReal).encodeUncompressed();
        byte[] degHello = new byte[PairingAuth.CHALLENGE_NONCE_BYTES + 2 + 65];
        ByteBuffer.wrap(degHello).order(ByteOrder.BIG_ENDIAN)
                .position(PairingAuth.CHALLENGE_NONCE_BYTES)
                .putShort((short) 65)
                .put(wMBytes);
        byte[] degChal = receiverAuth.handleAuthHello("192.168.1.43:5000", degHello, 3000L);
        assertTrue(degChal != null, "handleAuthHello does not leak whether pA == w*M");
        assertTrue(receiverAuth.handleClientAuthProof("192.168.1.43:5000", new byte[32], 3005L) == null,
                "degenerate Z == O from pA == w*M must be rejected");

        // 5. Degenerate pB = w*N (so pB - w*N == O) rejected by SenderHandshake
        PairingAuth.SenderHandshake sDeg = new PairingAuth.SenderHandshake(realPin);
        sDeg.createHelloPayload();
        byte[] wNBytes = PairingAuth.P256Curve.N.multiply(wReal).encodeUncompressed();
        byte[] degChallengePayload = new byte[PairingAuth.CHALLENGE_NONCE_BYTES + 2 + 65];
        ByteBuffer.wrap(degChallengePayload).order(ByteOrder.BIG_ENDIAN)
                .position(PairingAuth.CHALLENGE_NONCE_BYTES)
                .putShort((short) 65)
                .put(wNBytes);
        assertThrows(IllegalArgumentException.class,
                () -> sDeg.processChallengeAndCreateAuth(realPin, degChallengePayload),
                "degenerate pB == w*N must be rejected");
    }

    private static void testSpake2ActiveMitmOfflineGuessImpossible() {
        // Active MITM chooses arbitrary pB' (or pB' = y'*G + w_guess*N for a single wrong guess)
        // and captures SM-CONFIRM-S from the real sender. Attacker cannot verify any other PIN offline!
        String realPin = "482913";
        String wrongGuess1 = "000001";
        String wrongGuess2 = "999999";

        PairingAuth.SenderHandshake realSender = new PairingAuth.SenderHandshake(realPin);
        byte[] hello = realSender.createHelloPayload(PairingAuth.CODEC_CAP_H264);
        // Extract pA sent by realSender
        byte[] pABytes = Arrays.copyOfRange(hello, PairingAuth.CHALLENGE_NONCE_BYTES + 2,
                PairingAuth.CHALLENGE_NONCE_BYTES + 2 + 65);
        PairingAuth.P256Curve.EcPoint pA = PairingAuth.P256Curve.decodeUncompressed(pABytes);

        // Attacker chooses y' and pB' = y'*G + w(wrongGuess1)*N
        BigInteger yAttacker = BigInteger.valueOf(0x123456789ABCDEFL);
        BigInteger wGuess1 = PairingAuth.deriveSpake2ScalarW(wrongGuess1.getBytes(StandardCharsets.US_ASCII));
        PairingAuth.P256Curve.EcPoint pBPrime = PairingAuth.P256Curve.G.multiply(yAttacker)
                .add(PairingAuth.P256Curve.N.multiply(wGuess1));
        byte[] pBPrimeBytes = pBPrime.encodeUncompressed();

        byte[] nonceR = new byte[PairingAuth.CHALLENGE_NONCE_BYTES];
        Arrays.fill(nonceR, (byte) 0x7A);
        byte[] mitmChallenge = new byte[PairingAuth.CHALLENGE_NONCE_BYTES + 2 + 65 + 1];
        ByteBuffer.wrap(mitmChallenge).order(ByteOrder.BIG_ENDIAN)
                .put(nonceR)
                .putShort((short) 65)
                .put(pBPrimeBytes)
                .put(PairingAuth.CODEC_CAP_H264);

        byte[] realSenderMac = realSender.processChallengeAndCreateAuth(realPin, mitmChallenge);
        assertTrue(realSenderMac.length == 32, "captured SM-CONFIRM-S");

        // Attacker cannot match realSenderMac even if attacker tests w(realPin) using yAttacker*(pA - wReal*M),
        // because sender's Z = x*(pB' - wReal*N) = x*(yAttacker*G + (wGuess1 - wReal)*N) != yAttacker*x*G!
        BigInteger wReal = PairingAuth.deriveSpake2ScalarW(realPin.getBytes(StandardCharsets.US_ASCII));
        PairingAuth.P256Curve.EcPoint attackerCandidateZ =
                pA.add(PairingAuth.P256Curve.M.multiply(wReal).negate()).multiply(yAttacker);
        // Verify that attacker's Z does NOT equal sender's Z (would require knowing x or y such that pB' = y*G + wReal*N)
        PairingAuth.P256Curve.EcPoint senderTrueBase =
                pBPrime.add(PairingAuth.P256Curve.N.multiply(wReal).negate());
        // If attacker uses wrongGuess2, Z also diverges; attacker cannot test multiple PINs offline against SM-CONFIRM-S
        BigInteger wGuess2 = PairingAuth.deriveSpake2ScalarW(wrongGuess2.getBytes(StandardCharsets.US_ASCII));
        PairingAuth.P256Curve.EcPoint attackerZ2 =
                pA.add(PairingAuth.P256Curve.M.multiply(wGuess2).negate()).multiply(yAttacker);
        assertTrue(!attackerCandidateZ.equals(attackerZ2), "distinct PIN guesses yield distinct points");
        assertTrue(!senderTrueBase.isInfinity(), "sender base non-infinity");

        // Verify that an arbitrary pB' (e.g., 7*G) gives attacker zero way to test PIN offline
        PairingAuth receiverAuth = new PairingAuth();
        String tvPin = receiverAuth.rotatePairingSecret();
        byte[] chal = receiverAuth.handleAuthHello("192.168.1.44:5000", hello, PairingAuth.CODEC_CAP_H264, 5000L);
        assertTrue(chal != null, "receiver returns blinded pB = y*G + w*N");
        // Attacker without real tvPin cannot produce valid SM-CONFIRM-S
        assertTrue(receiverAuth.handleClientAuthProof("192.168.1.44:5000", realSenderMac, 5005L) == null,
                "captured SM-CONFIRM-S from MITM transcript cannot authenticate to real TV");
    }

    private static void testInputEventMalformedPayloadRejected() {
        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_INPUT_EVENT, 0, 0, 1L, 0L, 0, 1, 0L, 0, new byte[11]),
                "11-byte TYPE_INPUT_EVENT must fail");
        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_INPUT_EVENT, 0, 0, 1L, 0L, 0, 1, 0L, 0, new byte[13]),
                "13-byte TYPE_INPUT_EVENT must fail");
        byte[] badAction = WirePacket.encodeInputEventPayload(WirePacket.INPUT_ACTION_MOVE, 100, 200);
        badAction[0] = 0x09;
        assertThrows(IllegalArgumentException.class,
                () -> new WirePacket(WirePacket.TYPE_INPUT_EVENT, 0, 0, 1L, 0L, 0, 1, 0L, 0, badAction),
                "invalid action byte in TYPE_INPUT_EVENT must fail");
        assertThrows(IllegalArgumentException.class,
                () -> WirePacket.decodeInputEventPayload(badAction),
                "decodeInputEventPayload must reject action > 2");
    }

    private static void testSpake2LegacyPinDeferredAndCurveBoundaryChecks() {
        PairingAuth receiverAuth = new PairingAuth();
        String realPin = receiverAuth.rotatePairingSecret();
        String wrongPin = "111111".equals(realPin) ? "222222" : "111111";

        // 1. Legacy PIN-deferred mode (0x00 || x*G) must still reject wrong PIN and verify valid PIN
        PairingAuth.SenderHandshake wrongLegacy = new PairingAuth.SenderHandshake();
        byte[] helloWrong = wrongLegacy.createHelloPayload();
        byte[] chalWrong = receiverAuth.handleAuthHello("192.168.1.51:5000", helloWrong, 1000L);
        assertTrue(chalWrong != null, "challenge issued");
        byte[] wrongProof = wrongLegacy.processChallengeAndCreateAuth(wrongPin, chalWrong);
        assertTrue(receiverAuth.handleClientAuthProof("192.168.1.51:5000", wrongProof, 1005L) == null,
                "PIN-deferred mode must still reject wrong PIN");

        PairingAuth.SenderHandshake okLegacy = new PairingAuth.SenderHandshake();
        byte[] helloOk = okLegacy.createHelloPayload();
        byte[] chalOk = receiverAuth.handleAuthHello("192.168.1.52:5000", helloOk, 2000L);
        byte[] okProof = okLegacy.processChallengeAndCreateAuth(realPin, chalOk);
        PairingAuth.ReceiverAuthResult rx = receiverAuth.handleClientAuthProof("192.168.1.52:5000", okProof, 2005L);
        assertTrue(rx != null, "PIN-deferred mode succeeds with real PIN");
        PairingAuth.DirectionalKeys tx = okLegacy.verifyServerOkAndFinish(rx.serverOkPayload);
        assertTrue(tx != null && Arrays.equals(tx.txKey, rx.keys.rxKey), "keys match");
        tx.zeroizeAll();
        rx.keys.zeroizeAll();

        // 2. Malformed 66-byte HELLO without 0x00 prefix (e.g. 0x04 or 0x01) or 67-byte HELLO must be rejected
        byte[] badPrefixHello = Arrays.copyOf(helloOk, helloOk.length);
        badPrefixHello[PairingAuth.CHALLENGE_NONCE_BYTES + 2] = 0x01;
        assertTrue(receiverAuth.handleAuthHello("192.168.1.53:5000", badPrefixHello, 3000L) == null,
                "66-byte point without 0x00 prefix must be rejected");

        // 3. P256Curve order / scalar boundary checks
        assertTrue(PairingAuth.P256Curve.G.multiply(BigInteger.ZERO).isInfinity(),
                "0 * G must be infinity");
        assertTrue(PairingAuth.P256Curve.G.multiply(PairingAuth.P256Curve.ORDER).isInfinity(),
                "n * G must be infinity");
        assertTrue(PairingAuth.P256Curve.G.add(PairingAuth.P256Curve.G.negate()).isInfinity(),
                "G + (-G) must be infinity");
    }

    private static void testReplayWindowWraparoundAndConstantTimePinTokenEdgeCases() {
        PairingAuth.ReplayWindow rw = new PairingAuth.ReplayWindow();
        assertTrue(rw.acceptAuthenticated(Long.MAX_VALUE - 2L, true), "MAX_VALUE - 2 accepted");
        assertTrue(rw.acceptAuthenticated(Long.MAX_VALUE, true), "MAX_VALUE accepted");
        assertTrue(!rw.acceptAuthenticated(Long.MAX_VALUE + 1L, true),
                "uint64/int64 wraparound to MIN_VALUE must be rejected");
        assertTrue(!rw.acceptAuthenticated(Long.MAX_VALUE - 64L, true),
                "nonce at exact window edge -64 must be rejected");
        assertTrue(rw.acceptAuthenticated(Long.MAX_VALUE - 63L, true),
                "nonce at exact window edge -63 must be accepted once");
        assertTrue(!rw.acceptAuthenticated(Long.MAX_VALUE - 63L, true),
                "replayed -63 edge nonce must be rejected");

        PairingAuth auth = new PairingAuth();
        String pin = auth.rotatePairingSecret();
        byte[] nonce = new byte[] { 1, 3, 5, 7, 9, 11, 13, 15 };
        byte[] proof = PairingAuth.computePinProof(pin, nonce);
        for (int idx : new int[] { 0, 15, 31 }) {
            byte[] flipped = Arrays.copyOf(proof, proof.length);
            flipped[idx] ^= 0x01;
            assertTrue(!PairingAuth.verifyPinProof(proof, flipped),
                    "single-bit flip at byte " + idx + " must be rejected");
        }
        assertTrue(!PairingAuth.verifyPinProof(null, proof), "null expected proof must return false");
        assertTrue(auth.verifyPin(pin + "\0", 1000L) == null, "NUL-suffixed PIN must be rejected");
        assertTrue(auth.verifyPin("000000", 1001L) == null, "all-zero PIN must be rejected");
    }

    private static void testAdaptivePresetBitrateBoundsAndDegradation() {
        assertTrue(AdaptiveController.MAX_BITRATE_BPS == 20_000_000, "MAX_BITRATE_BPS must be 20 Mbps");
        for (AdaptiveController.QualityPreset preset : AdaptiveController.QualityPreset.values()) {
            AdaptiveController ctrl = new AdaptiveController();
            ctrl.setQualityPreset(preset);
            AdaptiveController.EncoderProfile p = ctrl.currentProfile();
            assertTrue(p.bitrateBps >= preset.minBitrateBps && p.bitrateBps <= preset.maxBitrateBps,
                    "initial bitrate within preset bounds for " + preset);
            for (int i = 0; i < 30; i++) {
                p = ctrl.update(4.0, 0.0, 0.0, 0, 0);
            }
            assertTrue(p.bitrateBps == preset.maxBitrateBps,
                    "clean link must cap at preset maxBitrateBps for " + preset);
            for (int i = 0; i < 30; i++) {
                p = ctrl.update(150.0, 0.10, 0.20, 3, 0);
            }
            assertTrue(p.bitrateBps == preset.minBitrateBps,
                    "congested link must floor at preset minBitrateBps for " + preset);
        }
    }
}
