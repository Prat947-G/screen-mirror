package com.screenmirror.protocol;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Security primitives for device pairing, balanced PAKE (SPAKE2 over NIST P-256),
 * directional AEAD key derivation, and datagram replay protection:
 * <ul>
 *   <li>CSPRNG 6-digit PIN (never {@code "000000"}) and 256-bit key generation</li>
 *   <li>SPAKE2 over NIST P-256 ({@code secp256r1}) with PBKDF2-HMAC-SHA256 PIN blinding and mutual HMAC confirmation</li>
 *   <li>HKDF-SHA256 derivation of separate directional TX/RX keys and 4-byte {@code [dir|epoch]} prefixes</li>
 *   <li>Constant-time PIN / MAC verification ({@link MessageDigest#isEqual})</li>
 *   <li>Monotonic {@link System#nanoTime()} exponential-backoff lockout (30s -&gt; 60s -&gt; 120s) + PIN auto-rotation</li>
 *   <li>Two-phase 64-packet sliding-window anti-replay filter</li>
 * </ul>
 */
public final class PairingAuth {

    public static final int SESSION_KEY_BYTES = 32;
    public static final int PREFIX_BYTES = 4;
    public static final int CHALLENGE_NONCE_BYTES = 16;
    public static final int PROOF_BYTES = 32;
    public static final int MAX_PIN_ATTEMPTS = 5;
    public static final long LOCKOUT_DURATION_MS = 30_000L;
    public static final long MAX_LOCKOUT_DURATION_MS = 120_000L;
    public static final int LOCKOUTS_BEFORE_PIN_ROTATE = 3;

    public static final byte DIR_SENDER_TO_RECEIVER = 0x01;
    public static final byte DIR_RECEIVER_TO_SENDER = 0x02;

    public static final int AUTH_ROLE_CLIENT_PROOF = 0x01;
    public static final int AUTH_ROLE_SERVER_OK = 0x02;

    public static final byte CODEC_CAP_H264 = 0x01;
    public static final byte CODEC_CAP_HEVC = 0x02;
    private static final byte CODEC_CAP_MASK = (byte) (CODEC_CAP_H264 | CODEC_CAP_HEVC);

    private static final int MAX_PENDING_HANDSHAKES = 8;
    private static final long PENDING_HANDSHAKE_TTL_MS = 15_000L;
    private static final int MAX_EC_PUBKEY_BYTES = 256;
    private static final int SPAKE2_PBKDF2_ITERATIONS = 4096;
    private static final byte[] SPAKE2_PIN_SALT =
            "SM-SPAKE2-PIN-SALT-v1".getBytes(StandardCharsets.US_ASCII);
    public static final int MAX_PEER_LOCKOUT_ENTRIES = 64;
    public static final int MAX_TOTAL_FAILED_ATTEMPTS_BEFORE_ROTATE = 30;

    private final SecureRandom rng = new SecureRandom();
    private final Map<String, PendingReceiverHandshake> pendingHandshakes = new LinkedHashMap<>();
    private final Map<String, LockoutState> peerLockouts = new LinkedHashMap<>(16, 0.75f, true);
    private final LockoutState globalLockout = new LockoutState();

    private byte[] currentPinBytes;
    private byte[] sessionKey;
    private int totalFailedAttemptsSinceRotate = 0;

    private static final class LockoutState {
        int failedAttempts = 0;
        int consecutiveLockouts = 0;
        boolean lockoutActive = false;
        long lockoutUntilMs = 0L;

        boolean isLockedOut(long nowMs) {
            if (!lockoutActive) {
                return false;
            }
            if ((lockoutUntilMs - nowMs) <= 0L) {
                lockoutActive = false;
                return false;
            }
            return true;
        }

        long remainingLockoutMs(long nowMs) {
            if (!isLockedOut(nowMs)) {
                return 0L;
            }
            return Math.max(0L, lockoutUntilMs - nowMs);
        }

        boolean recordFailure(long nowMs) {
            failedAttempts++;
            if (failedAttempts >= MAX_PIN_ATTEMPTS) {
                failedAttempts = 0;
                int shift = Math.min(consecutiveLockouts, 2); // 1x (30s), 2x (60s), 4x (120s)
                long duration = Math.min(MAX_LOCKOUT_DURATION_MS, LOCKOUT_DURATION_MS << shift);
                consecutiveLockouts++;
                lockoutActive = true;
                lockoutUntilMs = nowMs + duration;
                return consecutiveLockouts >= LOCKOUTS_BEFORE_PIN_ROTATE;
            }
            return false;
        }

        void reset() {
            failedAttempts = 0;
            consecutiveLockouts = 0;
            lockoutActive = false;
            lockoutUntilMs = 0L;
        }
    }

    public PairingAuth() {
        rotatePairingSecret();
    }

    /**
     * Pre-initializes NIST P-256 SPAKE2 curve base points ({@code M} and {@code N}) off the UI
     * thread so the first pairing handshake avoids cold-start BigInteger initialization latency.
     */
    public static void prewarm() {
        if (P256Curve.M.isInfinity() || P256Curve.N.isInfinity()) {
            throw new IllegalStateException("P256Curve prewarm failed");
        }
    }

    /**
     * Pure-Java NIST P-256 ({@code secp256r1}) elliptic curve arithmetic using
     * Jacobian coordinates internally and constant-bit-length Montgomery ladder scalar multiplication.
     */
    public static final class P256Curve {
        public static final BigInteger P = new BigInteger(
                "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16);
        public static final BigInteger A = P.subtract(BigInteger.valueOf(3));
        public static final BigInteger B = new BigInteger(
                "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16);
        public static final BigInteger ORDER = new BigInteger(
                "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16);
        private static final BigInteger P_PLUS_1_DIV_4 =
                P.add(BigInteger.ONE).shiftRight(2);
        private static final BigInteger THREE = BigInteger.valueOf(3);
        private static final BigInteger FOUR = BigInteger.valueOf(4);
        private static final BigInteger EIGHT = BigInteger.valueOf(8);

        public static final EcPoint INFINITY = new EcPoint(null, null);
        public static final EcPoint G = new EcPoint(
                new BigInteger("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296", 16),
                new BigInteger("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5", 16));
        public static final EcPoint M = tryAndIncrement("SM-SPAKE2-M-v1");
        public static final EcPoint N = tryAndIncrement("SM-SPAKE2-N-v1");

        static {
            if (G.isInfinity() || !isOnCurve(G)
                    || M.isInfinity() || !isOnCurve(M)
                    || N.isInfinity() || !isOnCurve(N)
                    || M.equals(G) || M.equals(G.negate())
                    || N.equals(G) || N.equals(G.negate())
                    || M.equals(N) || M.equals(N.negate())) {
                throw new IllegalStateException("Invalid P-256 SPAKE2 base points");
            }
        }

        private P256Curve() {}

        public static final class EcPoint {
            public final BigInteger x;
            public final BigInteger y;

            private EcPoint(BigInteger x, BigInteger y) {
                this.x = x;
                this.y = y;
            }

            public static EcPoint of(BigInteger x, BigInteger y) {
                if (x == null || y == null) {
                    return INFINITY;
                }
                EcPoint pt = new EcPoint(x, y);
                if (!isOnCurve(pt)) {
                    throw new IllegalArgumentException("Point is not on NIST P-256");
                }
                return pt;
            }

            public boolean isInfinity() {
                return x == null || y == null;
            }

            public EcPoint negate() {
                if (isInfinity()) {
                    return INFINITY;
                }
                BigInteger ny = y.signum() == 0 ? BigInteger.ZERO : P.subtract(y);
                return new EcPoint(x, ny);
            }

            public EcPoint add(EcPoint other) {
                if (other == null) {
                    throw new IllegalArgumentException("Point must not be null");
                }
                return toAffine(addJac(toJacobian(this), toJacobian(other)));
            }

            public EcPoint dbl() {
                return toAffine(doubleJac(toJacobian(this)));
            }

            public EcPoint multiply(BigInteger scalar) {
                if (scalar == null) {
                    throw new IllegalArgumentException("Scalar must not be null");
                }
                if (isInfinity()) {
                    return INFINITY;
                }
                BigInteger k = scalar.mod(ORDER);
                if (k.signum() == 0) {
                    return INFINITY;
                }
                // Constant-bit-length Montgomery ladder in Jacobian coordinates
                JacPoint r0 = JacPoint.INFINITY;
                JacPoint r1 = toJacobian(this);
                for (int bit = 255; bit >= 0; bit--) {
                    if (k.testBit(bit)) {
                        r0 = addJac(r0, r1);
                        r1 = doubleJac(r1);
                    } else {
                        r1 = addJac(r0, r1);
                        r0 = doubleJac(r0);
                    }
                }
                return toAffine(r0);
            }

            public byte[] encodeUncompressed() {
                if (isInfinity()) {
                    throw new IllegalArgumentException("Cannot encode point at infinity");
                }
                byte[] out = new byte[65];
                out[0] = 0x04;
                writeFixed32(x, out, 1);
                writeFixed32(y, out, 33);
                return out;
            }

            @Override
            public boolean equals(Object obj) {
                if (this == obj) return true;
                if (!(obj instanceof EcPoint)) return false;
                EcPoint other = (EcPoint) obj;
                if (this.isInfinity() || other.isInfinity()) {
                    return this.isInfinity() && other.isInfinity();
                }
                return this.x.equals(other.x) && this.y.equals(other.y);
            }

            @Override
            public int hashCode() {
                return isInfinity() ? 0 : (31 * x.hashCode() + y.hashCode());
            }
        }

        private static final class JacPoint {
            static final JacPoint INFINITY = new JacPoint(BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO);
            final BigInteger x;
            final BigInteger y;
            final BigInteger z;

            JacPoint(BigInteger x, BigInteger y, BigInteger z) {
                this.x = x;
                this.y = y;
                this.z = z;
            }

            boolean isInfinity() {
                return z.signum() == 0;
            }
        }

        private static JacPoint toJacobian(EcPoint p) {
            return p.isInfinity() ? JacPoint.INFINITY : new JacPoint(p.x, p.y, BigInteger.ONE);
        }

        private static EcPoint toAffine(JacPoint jp) {
            if (jp.isInfinity()) {
                return INFINITY;
            }
            BigInteger zInv = jp.z.modInverse(P);
            BigInteger zInv2 = zInv.multiply(zInv).mod(P);
            BigInteger zInv3 = zInv2.multiply(zInv).mod(P);
            BigInteger ax = jp.x.multiply(zInv2).mod(P);
            BigInteger ay = jp.y.multiply(zInv3).mod(P);
            return new EcPoint(ax, ay);
        }

        private static JacPoint doubleJac(JacPoint p) {
            if (p.isInfinity() || p.y.signum() == 0) {
                return JacPoint.INFINITY;
            }
            BigInteger delta = p.z.multiply(p.z).mod(P);
            BigInteger gamma = p.y.multiply(p.y).mod(P);
            BigInteger beta = p.x.multiply(gamma).mod(P);
            // alpha = 3 * (X - Z^2) * (X + Z^2) mod P (since a = -3 on P-256)
            BigInteger alpha = THREE
                    .multiply(p.x.subtract(delta))
                    .multiply(p.x.add(delta))
                    .mod(P);
            BigInteger x3 = alpha.multiply(alpha).subtract(EIGHT.multiply(beta)).mod(P);
            BigInteger yPlusZ = p.y.add(p.z);
            BigInteger z3 = yPlusZ.multiply(yPlusZ).mod(P)
                    .subtract(gamma).subtract(delta).mod(P);
            BigInteger gammaSq = gamma.multiply(gamma).mod(P);
            BigInteger y3 = alpha.multiply(FOUR.multiply(beta).subtract(x3))
                    .subtract(EIGHT.multiply(gammaSq)).mod(P);
            if (z3.signum() == 0) {
                return JacPoint.INFINITY;
            }
            return new JacPoint(x3, y3, z3);
        }

        private static JacPoint addJac(JacPoint p, JacPoint q) {
            if (p.isInfinity()) return q;
            if (q.isInfinity()) return p;

            BigInteger z1z1 = p.z.multiply(p.z).mod(P);
            BigInteger z2z2 = q.z.multiply(q.z).mod(P);
            BigInteger u1 = p.x.multiply(z2z2).mod(P);
            BigInteger u2 = q.x.multiply(z1z1).mod(P);
            BigInteger s1 = p.y.multiply(q.z).mod(P).multiply(z2z2).mod(P);
            BigInteger s2 = q.y.multiply(p.z).mod(P).multiply(z1z1).mod(P);

            if (u1.equals(u2)) {
                if (s1.equals(s2)) {
                    return doubleJac(p);
                }
                return JacPoint.INFINITY;
            }
            BigInteger h = u2.subtract(u1).mod(P);
            BigInteger twoH = h.shiftLeft(1).mod(P);
            BigInteger i = twoH.multiply(twoH).mod(P);
            BigInteger j = h.multiply(i).mod(P);
            BigInteger r = s2.subtract(s1).shiftLeft(1).mod(P);
            BigInteger v = u1.multiply(i).mod(P);

            BigInteger x3 = r.multiply(r).subtract(j).subtract(v.shiftLeft(1)).mod(P);
            BigInteger y3 = r.multiply(v.subtract(x3))
                    .subtract(s1.multiply(j).shiftLeft(1))
                    .mod(P);
            BigInteger zSum = p.z.add(q.z);
            BigInteger z3 = zSum.multiply(zSum).mod(P)
                    .subtract(z1z1).subtract(z2z2).multiply(h).mod(P);
            if (z3.signum() == 0) {
                return JacPoint.INFINITY;
            }
            return new JacPoint(x3, y3, z3);
        }

        public static boolean isOnCurve(EcPoint pt) {
            if (pt == null || pt.isInfinity()) {
                return false;
            }
            BigInteger x = pt.x;
            BigInteger y = pt.y;
            if (x.signum() < 0 || x.compareTo(P) >= 0 || y.signum() < 0 || y.compareTo(P) >= 0) {
                return false;
            }
            BigInteger lhs = y.multiply(y).mod(P);
            BigInteger rhs = x.modPow(THREE, P).add(A.multiply(x)).add(B).mod(P);
            return lhs.equals(rhs);
        }

        public static EcPoint decodeUncompressed(byte[] encoded) {
            if (encoded == null || encoded.length != 65 || encoded[0] != 0x04) {
                throw new IllegalArgumentException("Invalid uncompressed P-256 point encoding");
            }
            byte[] xb = Arrays.copyOfRange(encoded, 1, 33);
            byte[] yb = Arrays.copyOfRange(encoded, 33, 65);
            BigInteger x = new BigInteger(1, xb);
            BigInteger y = new BigInteger(1, yb);
            return EcPoint.of(x, y);
        }

        public static EcPoint tryAndIncrement(String domainLabel) {
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] labelBytes = domainLabel.getBytes(StandardCharsets.US_ASCII);
                for (int counter = 0; counter < 1024; counter++) {
                    md.reset();
                    md.update(labelBytes);
                    md.update((byte) ((counter >>> 24) & 0xFF));
                    md.update((byte) ((counter >>> 16) & 0xFF));
                    md.update((byte) ((counter >>> 8) & 0xFF));
                    md.update((byte) (counter & 0xFF));
                    BigInteger x = new BigInteger(1, md.digest());
                    if (x.compareTo(P) >= 0) {
                        continue;
                    }
                    BigInteger rhs = x.modPow(THREE, P).add(A.multiply(x)).add(B).mod(P);
                    BigInteger y = rhs.modPow(P_PLUS_1_DIV_4, P);
                    if (y.multiply(y).mod(P).equals(rhs)) {
                        if (y.testBit(0)) {
                            y = P.subtract(y);
                        }
                        EcPoint candidate = new EcPoint(x, y);
                        if (!candidate.isInfinity() && isOnCurve(candidate)) {
                            return candidate;
                        }
                    }
                }
                throw new IllegalStateException("tryAndIncrement exhausted for " + domainLabel);
            } catch (IllegalStateException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalStateException("SHA-256 unavailable", e);
            }
        }

        public static void writeFixed32(BigInteger val, byte[] out, int offset) {
            byte[] raw = val.toByteArray();
            int srcPos = 0;
            int len = raw.length;
            if (len > 32 && raw[0] == 0) {
                srcPos = 1;
                len -= 1;
            }
            if (len > 32) {
                throw new IllegalArgumentException("Scalar/coordinate exceeds 32 bytes");
            }
            Arrays.fill(out, offset, offset + 32, (byte) 0);
            System.arraycopy(raw, srcPos, out, offset + (32 - len), len);
        }
    }

    /**
     * Monotonic millisecond clock backed by {@link System#nanoTime()}.
     */
    public static long monotonicNowMs() {
        return System.nanoTime() / 1_000_000L;
    }

    public static void zeroize(byte[] data) {
        if (data != null) {
            Arrays.fill(data, (byte) 0);
        }
    }

    public static boolean isValidPinFormat(String pin) {
        if (pin == null || pin.length() != 6 || "000000".equals(pin)) {
            return false;
        }
        for (int i = 0; i < 6; i++) {
            char c = pin.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    public synchronized String rotatePairingSecret() {
        return rotatePairingSecretInternal(true);
    }

    private String rotatePairingSecretInternal(boolean clearLockout) {
        zeroize(currentPinBytes);
        zeroize(sessionKey);
        clearPendingHandshakes();

        // Generate 000001..999999 so "000000" is never issued
        int pinInt = 1 + rng.nextInt(999_999);
        String pin = String.format("%06d", pinInt);
        this.currentPinBytes = pin.getBytes(StandardCharsets.US_ASCII);
        this.sessionKey = new byte[SESSION_KEY_BYTES];
        rng.nextBytes(this.sessionKey);
        this.globalLockout.failedAttempts = 0;
        this.totalFailedAttemptsSinceRotate = 0;
        if (clearLockout) {
            this.globalLockout.reset();
            this.peerLockouts.clear();
        }
        return pin;
    }

    public synchronized void clearSecrets() {
        zeroize(currentPinBytes);
        zeroize(sessionKey);
        clearPendingHandshakes();
        peerLockouts.clear();
        this.currentPinBytes = null;
        this.sessionKey = null;
    }

    private void clearPendingHandshakes() {
        for (PendingReceiverHandshake pending : pendingHandshakes.values()) {
            pending.zeroize();
        }
        pendingHandshakes.clear();
    }

    public synchronized byte[] getSessionKeyCopy() {
        if (sessionKey == null) {
            throw new IllegalStateException("Session key cleared");
        }
        return Arrays.copyOf(sessionKey, sessionKey.length);
    }

    public synchronized boolean isLockedOut() {
        return isLockedOut(monotonicNowMs());
    }

    public synchronized boolean isLockedOut(long nowMs) {
        return globalLockout.isLockedOut(nowMs);
    }

    public synchronized long remainingLockoutMs() {
        return remainingLockoutMs(monotonicNowMs());
    }

    public synchronized long remainingLockoutMs(long nowMs) {
        return globalLockout.remainingLockoutMs(nowMs);
    }

    public synchronized int getConsecutiveLockouts() {
        return globalLockout.consecutiveLockouts;
    }

    public synchronized boolean isLockedOutForPeer(String peerId) {
        return isLockedOutForPeer(peerId, monotonicNowMs());
    }

    public synchronized boolean isLockedOutForPeer(String peerId, long nowMs) {
        String bucket = extractPeerBucket(peerId);
        if (bucket.isEmpty()) {
            return false;
        }
        LockoutState state = peerLockouts.get(bucket);
        return state != null && state.isLockedOut(nowMs);
    }

    public synchronized long remainingLockoutMsForPeer(String peerId) {
        return remainingLockoutMsForPeer(peerId, monotonicNowMs());
    }

    public synchronized long remainingLockoutMsForPeer(String peerId, long nowMs) {
        String bucket = extractPeerBucket(peerId);
        if (bucket.isEmpty()) {
            return 0L;
        }
        LockoutState state = peerLockouts.get(bucket);
        return state == null ? 0L : state.remainingLockoutMs(nowMs);
    }

    public synchronized int getTrackedPeerCount() {
        return peerLockouts.size();
    }

    public synchronized int getTotalFailedAttemptsSinceRotate() {
        return totalFailedAttemptsSinceRotate;
    }

    /**
     * Per-peer constant-time HMAC proof verification with isolated exponential-backoff
     * lockout per remote IP bucket (bounded to {@link #MAX_PEER_LOCKOUT_ENTRIES}).
     */
    public synchronized boolean verifyPinProofForPeer(
            String peerId, byte[] expectedProof, byte[] candidateProof) {
        return verifyPinProofForPeer(peerId, expectedProof, candidateProof, monotonicNowMs());
    }

    public synchronized boolean verifyPinProofForPeer(
            String peerId, byte[] expectedProof, byte[] candidateProof, long nowMs) {
        String bucket = extractPeerBucket(peerId);
        if (bucket.isEmpty() || isLockedOutForBucketLocked(bucket, nowMs)) {
            return false;
        }
        if (!verifyPinProof(expectedProof, candidateProof)) {
            recordPeerFailedAttemptLocked(bucket, nowMs);
            return false;
        }
        resetPeerLockoutLocked(bucket);
        return true;
    }

    public synchronized String getCurrentPin() {
        return currentPinBytes == null ? "" : new String(currentPinBytes, StandardCharsets.US_ASCII);
    }

    /**
     * Constant-time PIN verification using monotonic {@link System#nanoTime()}.
     */
    public synchronized byte[] verifyPin(String candidatePin) {
        return verifyPin(candidatePin, monotonicNowMs());
    }

    /**
     * Constant-time PIN verification with exponential backoff lockout
     * (30s -&gt; 60s -&gt; 120s) and automatic PIN rotation after repeated lockouts.
     *
     * @return copy of the 256-bit session key on match, or {@code null} on failure / lockout.
     */
    public synchronized byte[] verifyPin(String candidatePin, long nowMs) {
        if (isLockedOut(nowMs) || candidatePin == null || currentPinBytes == null) {
            return null;
        }
        byte[] candidateBytes = candidatePin.getBytes(StandardCharsets.US_ASCII);
        boolean matched;
        try {
            matched = MessageDigest.isEqual(currentPinBytes, candidateBytes);
        } finally {
            zeroize(candidateBytes);
        }

        if (!matched) {
            recordFailedAttemptLocked(nowMs);
            return null;
        }
        resetLockoutStateLocked();
        return Arrays.copyOf(sessionKey, sessionKey.length);
    }

    private void recordFailedAttemptLocked(long nowMs) {
        totalFailedAttemptsSinceRotate++;
        if (globalLockout.recordFailure(nowMs)
                || totalFailedAttemptsSinceRotate >= MAX_TOTAL_FAILED_ATTEMPTS_BEFORE_ROTATE) {
            // Invalidate the PIN after repeated brute-force lockouts while keeping active lockout
            rotatePairingSecretInternal(false);
        }
    }

    private void resetLockoutStateLocked() {
        globalLockout.reset();
        totalFailedAttemptsSinceRotate = 0;
    }

    private static String extractPeerBucket(String peerId) {
        if (peerId == null) {
            return "";
        }
        String trimmed = peerId.trim();
        if (trimmed.isEmpty()) {
            return "";
        }
        int firstColon = trimmed.indexOf(':');
        int lastColon = trimmed.lastIndexOf(':');
        if (firstColon > 0 && firstColon == lastColon) {
            return trimmed.substring(0, firstColon).trim();
        }
        return trimmed;
    }

    private boolean isLockedOutForBucketLocked(String bucket, long nowMs) {
        LockoutState state = peerLockouts.get(bucket);
        return state != null && state.isLockedOut(nowMs);
    }

    private void recordPeerFailedAttemptLocked(String bucket, long nowMs) {
        totalFailedAttemptsSinceRotate++;
        LockoutState state = peerLockouts.get(bucket);
        if (state == null) {
            evictPeerBucketIfFullLocked(nowMs);
            state = new LockoutState();
            peerLockouts.put(bucket, state);
        }
        if (state.recordFailure(nowMs)
                || totalFailedAttemptsSinceRotate >= MAX_TOTAL_FAILED_ATTEMPTS_BEFORE_ROTATE) {
            // Invalidate the PIN after repeated or distributed brute-force attempts while keeping per-peer lockouts active
            rotatePairingSecretInternal(false);
        }
    }

    private void resetPeerLockoutLocked(String bucket) {
        peerLockouts.remove(bucket);
        totalFailedAttemptsSinceRotate = 0;
    }

    private void evictPeerBucketIfFullLocked(long nowMs) {
        if (peerLockouts.size() < MAX_PEER_LOCKOUT_ENTRIES) {
            return;
        }
        // Prefer evicting the oldest non-locked-out peer so attackers cannot flush an active lockout
        Iterator<Map.Entry<String, LockoutState>> it = peerLockouts.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<String, LockoutState> entry = it.next();
            if (!entry.getValue().isLockedOut(nowMs)) {
                it.remove();
                return;
            }
        }
        Iterator<Map.Entry<String, LockoutState>> fallback = peerLockouts.entrySet().iterator();
        if (fallback.hasNext()) {
            fallback.next();
            fallback.remove();
        }
    }

    // ---- Authenticated ECDH + PIN-Bound Mutual Handshake ----

    /**
     * Directional AEAD keys and 4-byte {@code [dir_1B | epoch_3B]} prefixes derived from
     * the authenticated ECDH + PIN handshake.
     */
    public static final class DirectionalKeys {
        public final byte[] txKey;
        public final byte[] rxKey;
        public final byte[] txPrefix;
        public final byte[] rxPrefix;

        public DirectionalKeys(byte[] txKey, byte[] rxKey, byte[] txPrefix, byte[] rxPrefix) {
            if (txKey == null || txKey.length != SESSION_KEY_BYTES
                    || rxKey == null || rxKey.length != SESSION_KEY_BYTES
                    || txPrefix == null || txPrefix.length != PREFIX_BYTES
                    || rxPrefix == null || rxPrefix.length != PREFIX_BYTES) {
                throw new IllegalArgumentException("Directional keys must be 32 bytes with 4-byte prefixes");
            }
            if (isAllZero(txKey) || isAllZero(rxKey)) {
                throw new IllegalArgumentException("All-zero session key rejected");
            }
            this.txKey = Arrays.copyOf(txKey, txKey.length);
            this.rxKey = Arrays.copyOf(rxKey, rxKey.length);
            this.txPrefix = Arrays.copyOf(txPrefix, txPrefix.length);
            this.rxPrefix = Arrays.copyOf(rxPrefix, rxPrefix.length);
        }

        public void zeroizeAll() {
            zeroize(txKey);
            zeroize(rxKey);
            zeroize(txPrefix);
            zeroize(rxPrefix);
        }
    }

    public static final class ReceiverAuthResult {
        public final byte[] serverOkPayload;
        public final DirectionalKeys keys;
        public final byte negotiatedCodec;

        private ReceiverAuthResult(byte[] serverOkPayload, DirectionalKeys keys, byte negotiatedCodec) {
            this.serverOkPayload = serverOkPayload;
            this.keys = keys;
            this.negotiatedCodec = negotiatedCodec;
        }
    }

    private static final class PendingReceiverHandshake {
        final BigInteger ephemeralScalarY;
        final byte[] ephemeralPublicEncoded;
        final byte[] nonceR;
        final byte[] nonceS;
        final P256Curve.EcPoint peerPoint;
        final byte[] peerPublicEncoded;
        final boolean helloBlinded;
        final boolean helloHasCap;
        final byte helloCap;
        final boolean challengeHasCap;
        final byte challengeCap;
        final byte negotiatedCodec;
        final BigInteger scalarW;
        final byte[] wBytes;
        final long createdMs;

        PendingReceiverHandshake(
                BigInteger ephemeralScalarY,
                byte[] ephemeralPublicEncoded,
                byte[] nonceR,
                byte[] nonceS,
                P256Curve.EcPoint peerPoint,
                byte[] peerPublicEncoded,
                boolean helloBlinded,
                boolean helloHasCap,
                byte helloCap,
                boolean challengeHasCap,
                byte challengeCap,
                byte negotiatedCodec,
                BigInteger scalarW,
                byte[] wBytes,
                long createdMs) {
            this.ephemeralScalarY = ephemeralScalarY;
            this.ephemeralPublicEncoded = ephemeralPublicEncoded;
            this.nonceR = nonceR;
            this.nonceS = nonceS;
            this.peerPoint = peerPoint;
            this.peerPublicEncoded = peerPublicEncoded;
            this.helloBlinded = helloBlinded;
            this.helloHasCap = helloHasCap;
            this.helloCap = helloCap;
            this.challengeHasCap = challengeHasCap;
            this.challengeCap = challengeCap;
            this.negotiatedCodec = negotiatedCodec;
            this.scalarW = scalarW;
            this.wBytes = wBytes;
            this.createdMs = createdMs;
        }

        void zeroize() {
            PairingAuth.zeroize(nonceR);
            PairingAuth.zeroize(nonceS);
            PairingAuth.zeroize(wBytes);
        }
    }

    /**
     * Initiator-side (Sender) SPAKE2 over P-256 state machine for {@code TYPE_AUTH_HELLO} -&gt;
     * {@code TYPE_AUTH_CHALLENGE} -&gt; {@code TYPE_AUTH_OK}.
     */
    public static final class SenderHandshake {
        private final SecureRandom rng = new SecureRandom();
        private byte[] initialPinBytes;
        private BigInteger localScalarX;
        private P256Curve.EcPoint localPoint;
        private boolean helloBlinded = false;
        private byte[] localPublicEncoded;
        private byte[] nonceS;
        private byte[] expectedServerOkMac;
        private DirectionalKeys derivedKeys;
        private boolean localSentCodecCaps = false;
        private byte localCodecCaps = CODEC_CAP_H264;
        private byte negotiatedCodec = CODEC_CAP_H264;

        public SenderHandshake() {
        }

        public SenderHandshake(String pin) {
            if (!isValidPinFormat(pin)) {
                throw new IllegalArgumentException("PIN must be 6 digits and not 000000");
            }
            this.initialPinBytes = pin.getBytes(StandardCharsets.US_ASCII);
        }

        public byte[] createHelloPayload() {
            return createHelloInternal(initialPinBytes, false, CODEC_CAP_H264);
        }

        public byte[] createHelloPayload(byte supportedCodecCaps) {
            return createHelloInternal(initialPinBytes, true, supportedCodecCaps);
        }

        public byte[] createHelloPayload(String pin) {
            if (!isValidPinFormat(pin)) {
                throw new IllegalArgumentException("PIN must be 6 digits and not 000000");
            }
            byte[] pinBytes = pin.getBytes(StandardCharsets.US_ASCII);
            try {
                return createHelloInternal(pinBytes, false, CODEC_CAP_H264);
            } finally {
                zeroize(pinBytes);
            }
        }

        public byte[] createHelloPayload(String pin, byte supportedCodecCaps) {
            if (!isValidPinFormat(pin)) {
                throw new IllegalArgumentException("PIN must be 6 digits and not 000000");
            }
            byte[] pinBytes = pin.getBytes(StandardCharsets.US_ASCII);
            try {
                return createHelloInternal(pinBytes, true, supportedCodecCaps);
            } finally {
                zeroize(pinBytes);
            }
        }

        private byte[] createHelloInternal(byte[] pinBytes, boolean includeCodecCaps, byte supportedCodecCaps) {
            if (includeCodecCaps && ((supportedCodecCaps & CODEC_CAP_H264) == 0
                    || (supportedCodecCaps & ~CODEC_CAP_MASK) != 0)) {
                throw new IllegalArgumentException("Invalid codec capability bitmask");
            }
            this.localScalarX = generateRandomScalar(rng);
            this.nonceS = new byte[CHALLENGE_NONCE_BYTES];
            rng.nextBytes(this.nonceS);
            this.localSentCodecCaps = includeCodecCaps;
            this.localCodecCaps = includeCodecCaps ? supportedCodecCaps : CODEC_CAP_H264;
            this.negotiatedCodec = CODEC_CAP_H264;

            P256Curve.EcPoint xG = P256Curve.G.multiply(localScalarX);
            if (pinBytes != null) {
                BigInteger w = deriveSpake2ScalarW(pinBytes);
                P256Curve.EcPoint pA = xG.add(P256Curve.M.multiply(w));
                if (pA.isInfinity()) {
                    throw new IllegalStateException("Degenerate SPAKE2 pA");
                }
                this.localPoint = pA;
                this.helloBlinded = true;
                this.localPublicEncoded = pA.encodeUncompressed();
            } else {
                // PIN-deferred compatibility mode: send 0x00 || uncompressed(x*G)
                this.localPoint = xG;
                this.helloBlinded = false;
                byte[] xEnc = xG.encodeUncompressed();
                this.localPublicEncoded = new byte[1 + xEnc.length];
                this.localPublicEncoded[0] = 0x00;
                System.arraycopy(xEnc, 0, this.localPublicEncoded, 1, xEnc.length);
            }
            return includeCodecCaps
                    ? encodeAuthPubPayload(nonceS, localPublicEncoded, supportedCodecCaps)
                    : encodeAuthPubPayload(nonceS, localPublicEncoded);
        }

        public byte getNegotiatedCodec() {
            return negotiatedCodec;
        }

        public byte[] processChallengeAndCreateAuth(String pin, byte[] challengePayload) {
            if (localScalarX == null || localPoint == null || nonceS == null) {
                throw new IllegalStateException("createHelloPayload must be called first");
            }
            if (!isValidPinFormat(pin)) {
                throw new IllegalArgumentException("PIN must be 6 digits and not 000000");
            }
            DecodedAuthPub challenge = decodeAuthPubPayload(challengePayload);
            P256Curve.EcPoint pB = P256Curve.decodeUncompressed(challenge.publicKeyEncoded);
            byte selectedCodec = CODEC_CAP_H264;
            if (challenge.hasCodecCap) {
                if ((challenge.codecCap != CODEC_CAP_H264 && challenge.codecCap != CODEC_CAP_HEVC)
                        || (challenge.codecCap & localCodecCaps) == 0) {
                    throw new IllegalArgumentException("Server selected unsupported codec capability");
                }
                selectedCodec = challenge.codecCap;
            }
            this.negotiatedCodec = selectedCodec;

            byte[] pinBytes = pin.getBytes(StandardCharsets.US_ASCII);
            byte[] wBytes = new byte[32];
            byte[] zBytes = null;
            byte[] pABytes = null;
            byte[] prk = null;
            byte[] authKey = null;
            byte[] s2rKey = null;
            byte[] r2sKey = null;
            try {
                BigInteger w = deriveSpake2ScalarW(pinBytes);
                P256Curve.writeFixed32(w, wBytes, 0);

                P256Curve.EcPoint base = pB.add(P256Curve.N.multiply(w).negate());
                if (base.isInfinity()) {
                    throw new IllegalArgumentException("Degenerate SPAKE2 point pB - w*N == O");
                }
                P256Curve.EcPoint sharedZ = base.multiply(localScalarX);
                if (sharedZ.isInfinity()) {
                    throw new IllegalArgumentException("Degenerate SPAKE2 shared secret Z == O");
                }
                zBytes = sharedZ.encodeUncompressed();
                pABytes = localPoint.encodeUncompressed();

                byte[] transcriptHash = computeTranscriptHash(
                        nonceS,
                        localPublicEncoded,
                        localSentCodecCaps,
                        localCodecCaps,
                        challenge.nonce,
                        challenge.publicKeyEncoded,
                        challenge.hasCodecCap,
                        challenge.codecCap);

                prk = deriveSpake2MasterPrk(pABytes, challenge.publicKeyEncoded, zBytes, wBytes, transcriptHash);
                authKey = hkdfExpand(prk, concatLabel("sm-auth-v1", transcriptHash), 32);
                s2rKey = hkdfExpand(prk, concatLabel("sm-s2r-v1", transcriptHash), 32);
                r2sKey = hkdfExpand(prk, concatLabel("sm-r2s-v1", transcriptHash), 32);
                byte[] epoch = hkdfExpand(prk, concatLabel("sm-epoch-v1", transcriptHash), 3);

                byte[] s2rPrefix = new byte[] { DIR_SENDER_TO_RECEIVER, epoch[0], epoch[1], epoch[2] };
                byte[] r2sPrefix = new byte[] { DIR_RECEIVER_TO_SENDER, epoch[0], epoch[1], epoch[2] };

                byte[] clientMac = hmacSha256(authKey, concatLabel("SM-CONFIRM-S", transcriptHash));
                this.expectedServerOkMac = hmacSha256(authKey, concatLabel("SM-CONFIRM-R", transcriptHash));
                this.derivedKeys = new DirectionalKeys(s2rKey, r2sKey, s2rPrefix, r2sPrefix);
                return clientMac;
            } finally {
                zeroize(pinBytes);
                zeroize(wBytes);
                zeroize(zBytes);
                zeroize(pABytes);
                zeroize(prk);
                zeroize(authKey);
                zeroize(s2rKey);
                zeroize(r2sKey);
            }
        }

        public DirectionalKeys verifyServerOkAndFinish(byte[] serverOkPayload) {
            if (expectedServerOkMac == null || derivedKeys == null) {
                return null;
            }
            try {
                if (!verifyPinProof(expectedServerOkMac, serverOkPayload)) {
                    derivedKeys.zeroizeAll();
                    derivedKeys = null;
                    return null;
                }
                DirectionalKeys result = derivedKeys;
                derivedKeys = null;
                return result;
            } finally {
                zeroize(expectedServerOkMac);
                expectedServerOkMac = null;
                zeroize(nonceS);
                nonceS = null;
                zeroize(initialPinBytes);
                initialPinBytes = null;
                localScalarX = null;
                localPoint = null;
            }
        }

        public void abort() {
            zeroize(expectedServerOkMac);
            expectedServerOkMac = null;
            if (derivedKeys != null) {
                derivedKeys.zeroizeAll();
                derivedKeys = null;
            }
            zeroize(nonceS);
            nonceS = null;
            zeroize(initialPinBytes);
            initialPinBytes = null;
            localScalarX = null;
            localPoint = null;
        }
    }

    /**
     * Responder-side (Receiver): processes {@code TYPE_AUTH_HELLO}, validates the incoming
     * P-256 point, and returns {@code nonceR || pB} where {@code pB = y*G + w*N}.
     */
    public synchronized byte[] handleAuthHello(String peerKey, byte[] helloPayload) {
        return handleAuthHello(peerKey, helloPayload, CODEC_CAP_H264, false, monotonicNowMs());
    }

    public synchronized byte[] handleAuthHello(String peerKey, byte[] helloPayload, long nowMs) {
        return handleAuthHello(peerKey, helloPayload, CODEC_CAP_H264, false, nowMs);
    }

    public synchronized byte[] handleAuthHello(String peerKey, byte[] helloPayload, byte supportedCodecCaps) {
        return handleAuthHello(peerKey, helloPayload, supportedCodecCaps, true, monotonicNowMs());
    }

    public synchronized byte[] handleAuthHello(
            String peerKey, byte[] helloPayload, byte supportedCodecCaps, long nowMs) {
        return handleAuthHello(peerKey, helloPayload, supportedCodecCaps, true, nowMs);
    }

    private byte[] handleAuthHello(
            String peerKey,
            byte[] helloPayload,
            byte supportedCodecCaps,
            boolean includeCapWhenRequested,
            long nowMs) {
        String bucket = extractPeerBucket(peerKey);
        if (bucket.isEmpty() || isLockedOutForBucketLocked(bucket, nowMs) || currentPinBytes == null) {
            return null;
        }
        pruneExpiredPendingLocked(nowMs);

        DecodedAuthPub hello;
        P256Curve.EcPoint peerPoint;
        boolean helloBlinded;
        try {
            hello = decodeAuthPubPayload(helloPayload);
            if (hello.publicKeyEncoded.length == 65) {
                peerPoint = P256Curve.decodeUncompressed(hello.publicKeyEncoded);
                helloBlinded = true;
            } else if (hello.publicKeyEncoded.length == 66 && hello.publicKeyEncoded[0] == 0x00) {
                peerPoint = P256Curve.decodeUncompressed(
                        Arrays.copyOfRange(hello.publicKeyEncoded, 1, 66));
                helloBlinded = false;
            } else {
                return null;
            }
            if (hello.hasCodecCap
                    && ((hello.codecCap & CODEC_CAP_H264) == 0 || (hello.codecCap & ~CODEC_CAP_MASK) != 0)) {
                return null;
            }
        } catch (IllegalArgumentException e) {
            return null;
        }

        byte safeReceiverCaps = ((supportedCodecCaps & CODEC_CAP_H264) != 0)
                ? (byte) (supportedCodecCaps & CODEC_CAP_MASK)
                : CODEC_CAP_H264;
        boolean challengeHasCap = hello.hasCodecCap || includeCapWhenRequested;
        byte negotiated = (hello.hasCodecCap
                && (hello.codecCap & CODEC_CAP_HEVC) != 0
                && (safeReceiverCaps & CODEC_CAP_HEVC) != 0)
                ? CODEC_CAP_HEVC
                : CODEC_CAP_H264;

        PendingReceiverHandshake existing = pendingHandshakes.get(peerKey);
        if (existing != null) {
            if ((nowMs - existing.createdMs) <= PENDING_HANDSHAKE_TTL_MS
                    && MessageDigest.isEqual(existing.peerPublicEncoded, hello.publicKeyEncoded)
                    && MessageDigest.isEqual(existing.nonceS, hello.nonce)
                    && existing.helloHasCap == hello.hasCodecCap
                    && existing.helloCap == hello.codecCap) {
                return existing.challengeHasCap
                        ? encodeAuthPubPayload(existing.nonceR, existing.ephemeralPublicEncoded, existing.negotiatedCodec)
                        : encodeAuthPubPayload(existing.nonceR, existing.ephemeralPublicEncoded);
            }
            pendingHandshakes.remove(peerKey);
            existing.zeroize();
        }
        while (pendingHandshakes.size() >= MAX_PENDING_HANDSHAKES) {
            Iterator<Map.Entry<String, PendingReceiverHandshake>> it = pendingHandshakes.entrySet().iterator();
            if (!it.hasNext()) break;
            Map.Entry<String, PendingReceiverHandshake> oldest = it.next();
            oldest.getValue().zeroize();
            it.remove();
        }

        BigInteger scalarY = generateRandomScalar(rng);
        BigInteger scalarW = deriveSpake2ScalarW(currentPinBytes);
        byte[] wBytes = new byte[32];
        P256Curve.writeFixed32(scalarW, wBytes, 0);
        P256Curve.EcPoint pB = P256Curve.G.multiply(scalarY).add(P256Curve.N.multiply(scalarW));
        if (pB.isInfinity()) {
            zeroize(wBytes);
            return null;
        }
        byte[] pubEncoded = pB.encodeUncompressed();
        byte[] nonceR = new byte[CHALLENGE_NONCE_BYTES];
        rng.nextBytes(nonceR);

        pendingHandshakes.put(peerKey, new PendingReceiverHandshake(
                scalarY,
                pubEncoded,
                nonceR,
                hello.nonce,
                peerPoint,
                hello.publicKeyEncoded,
                helloBlinded,
                hello.hasCodecCap,
                hello.codecCap,
                challengeHasCap,
                negotiated,
                negotiated,
                scalarW,
                wBytes,
                nowMs));
        return challengeHasCap
                ? encodeAuthPubPayload(nonceR, pubEncoded, negotiated)
                : encodeAuthPubPayload(nonceR, pubEncoded);
    }

    /**
     * Responder-side (Receiver): verifies {@code TYPE_AUTH_OK} client MAC against the active
     * PIN and SPAKE2 shared point {@code Z = y*(pA - w*M)}, enforcing exponential lockout + auto-rotation.
     */
    public synchronized ReceiverAuthResult handleClientAuthProof(String peerKey, byte[] clientProofPayload) {
        return handleClientAuthProof(peerKey, clientProofPayload, monotonicNowMs());
    }

    public synchronized ReceiverAuthResult handleClientAuthProof(
            String peerKey, byte[] clientProofPayload, long nowMs) {
        String bucket = extractPeerBucket(peerKey);
        if (bucket.isEmpty() || isLockedOutForBucketLocked(bucket, nowMs) || currentPinBytes == null) {
            return null;
        }
        pruneExpiredPendingLocked(nowMs);
        PendingReceiverHandshake pending = pendingHandshakes.remove(peerKey);
        if (pending == null) {
            return null;
        }
        if (clientProofPayload == null || clientProofPayload.length != PROOF_BYTES) {
            pending.zeroize();
            recordPeerFailedAttemptLocked(bucket, nowMs);
            return null;
        }

        byte[] pABytes = null;
        byte[] zBytes = null;
        byte[] prk = null;
        byte[] authKey = null;
        byte[] s2rKey = null;
        byte[] r2sKey = null;
        byte[] expectedClientMac = null;
        try {
            P256Curve.EcPoint base = pending.helloBlinded
                    ? pending.peerPoint.add(P256Curve.M.multiply(pending.scalarW).negate())
                    : pending.peerPoint;
            if (base.isInfinity()) {
                recordPeerFailedAttemptLocked(bucket, nowMs);
                return null;
            }
            P256Curve.EcPoint sharedZ = base.multiply(pending.ephemeralScalarY);
            if (sharedZ.isInfinity()) {
                recordPeerFailedAttemptLocked(bucket, nowMs);
                return null;
            }

            pABytes = pending.peerPoint.encodeUncompressed();
            zBytes = sharedZ.encodeUncompressed();
            byte[] transcriptHash = computeTranscriptHash(
                    pending.nonceS,
                    pending.peerPublicEncoded,
                    pending.helloHasCap,
                    pending.helloCap,
                    pending.nonceR,
                    pending.ephemeralPublicEncoded,
                    pending.challengeHasCap,
                    pending.challengeCap);

            prk = deriveSpake2MasterPrk(
                    pABytes,
                    pending.ephemeralPublicEncoded,
                    zBytes,
                    pending.wBytes,
                    transcriptHash);
            authKey = hkdfExpand(prk, concatLabel("sm-auth-v1", transcriptHash), 32);
            expectedClientMac = hmacSha256(authKey, concatLabel("SM-CONFIRM-S", transcriptHash));

            if (!verifyPinProof(expectedClientMac, clientProofPayload)) {
                recordPeerFailedAttemptLocked(bucket, nowMs);
                return null;
            }

            resetPeerLockoutLocked(bucket);
            s2rKey = hkdfExpand(prk, concatLabel("sm-s2r-v1", transcriptHash), 32);
            r2sKey = hkdfExpand(prk, concatLabel("sm-r2s-v1", transcriptHash), 32);
            byte[] epoch = hkdfExpand(prk, concatLabel("sm-epoch-v1", transcriptHash), 3);

            byte[] s2rPrefix = new byte[] { DIR_SENDER_TO_RECEIVER, epoch[0], epoch[1], epoch[2] };
            byte[] r2sPrefix = new byte[] { DIR_RECEIVER_TO_SENDER, epoch[0], epoch[1], epoch[2] };
            byte[] serverOkMac = hmacSha256(authKey, concatLabel("SM-CONFIRM-R", transcriptHash));

            // Receiver transmits with r2s and receives on s2r
            DirectionalKeys rxKeys = new DirectionalKeys(r2sKey, s2rKey, r2sPrefix, s2rPrefix);
            return new ReceiverAuthResult(serverOkMac, rxKeys, pending.negotiatedCodec);
        } catch (IllegalArgumentException e) {
            recordPeerFailedAttemptLocked(bucket, nowMs);
            return null;
        } finally {
            pending.zeroize();
            zeroize(pABytes);
            zeroize(zBytes);
            zeroize(prk);
            zeroize(authKey);
            zeroize(s2rKey);
            zeroize(r2sKey);
            zeroize(expectedClientMac);
        }
    }

    private void pruneExpiredPendingLocked(long nowMs) {
        Iterator<Map.Entry<String, PendingReceiverHandshake>> it = pendingHandshakes.entrySet().iterator();
        while (it.hasNext()) {
            PendingReceiverHandshake entry = it.next().getValue();
            if ((nowMs - entry.createdMs) > PENDING_HANDSHAKE_TTL_MS) {
                entry.zeroize();
                it.remove();
            }
        }
    }

    // ---- PIN Proof & HKDF Helpers ----

    /**
     * Computes an HMAC-SHA256 proof binding a challenge nonce to the shared PIN without
     * sending the PIN in cleartext over the LAN.
     */
    public static byte[] computePinProof(String pin, byte[] challengeNonce) {
        if (pin == null || pin.isEmpty()) {
            throw new IllegalArgumentException("PIN must not be null or empty");
        }
        if (challengeNonce == null || challengeNonce.length == 0) {
            throw new IllegalArgumentException("challengeNonce must not be null or empty");
        }
        byte[] pinBytes = pin.getBytes(StandardCharsets.UTF_8);
        try {
            return hmacSha256(pinBytes, challengeNonce);
        } finally {
            zeroize(pinBytes);
        }
    }

    /**
     * Constant-time verification requiring exact 32-byte SHA-256 HMAC proofs.
     */
    public static boolean verifyPinProof(byte[] expectedProof, byte[] candidateProof) {
        if (expectedProof == null || candidateProof == null
                || expectedProof.length != PROOF_BYTES
                || candidateProof.length != PROOF_BYTES) {
            return false;
        }
        return MessageDigest.isEqual(expectedProof, candidateProof);
    }

    public static byte[] hkdfExtract(byte[] salt, byte[] ikm) {
        byte[] effectiveSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
        return hmacSha256(effectiveSalt, ikm);
    }

    public static byte[] hkdfExpand(byte[] prk, byte[] info, int outLen) {
        if (prk == null || prk.length == 0 || outLen <= 0 || outLen > 255 * 32) {
            throw new IllegalArgumentException("Invalid HKDF-Expand parameters");
        }
        byte[] out = new byte[outLen];
        byte[] t = new byte[0];
        int offset = 0;
        int counter = 1;
        while (offset < outLen) {
            byte[] input = new byte[t.length + (info != null ? info.length : 0) + 1];
            System.arraycopy(t, 0, input, 0, t.length);
            if (info != null) {
                System.arraycopy(info, 0, input, t.length, info.length);
            }
            input[input.length - 1] = (byte) counter++;
            zeroize(t);
            t = hmacSha256(prk, input);
            zeroize(input);
            int copy = Math.min(t.length, outLen - offset);
            System.arraycopy(t, 0, out, offset, copy);
            offset += copy;
        }
        zeroize(t);
        return out;
    }

    private static byte[] deriveSpake2MasterPrk(
            byte[] pABytes,
            byte[] pBBytes,
            byte[] zBytes,
            byte[] wBytes,
            byte[] transcriptHash) {
        int total = 2 + pABytes.length + 2 + pBBytes.length + 2 + zBytes.length + 2 + wBytes.length;
        byte[] ikm = new byte[total];
        ByteBuffer buf = ByteBuffer.wrap(ikm).order(ByteOrder.BIG_ENDIAN);
        try {
            buf.putShort((short) pABytes.length);
            buf.put(pABytes);
            buf.putShort((short) pBBytes.length);
            buf.put(pBBytes);
            buf.putShort((short) zBytes.length);
            buf.put(zBytes);
            buf.putShort((short) wBytes.length);
            buf.put(wBytes);
            return hkdfExtract(transcriptHash, ikm);
        } finally {
            zeroize(ikm);
        }
    }

    /**
     * Derives the non-zero SPAKE2 blinding scalar {@code w} in {@code [1, n-1]} from the
     * 6-digit PIN using 4,096 rounds of PBKDF2-HMAC-SHA256 with domain separation.
     */
    public static BigInteger deriveSpake2ScalarW(byte[] pinBytes) {
        if (pinBytes == null || pinBytes.length == 0) {
            throw new IllegalArgumentException("PIN bytes must not be empty");
        }
        byte[] dk = null;
        for (int attempt = 0; attempt < 16; attempt++) {
            byte[] salt = Arrays.copyOf(SPAKE2_PIN_SALT, SPAKE2_PIN_SALT.length + 1);
            salt[salt.length - 1] = (byte) attempt;
            try {
                dk = pbkdf2HmacSha256(pinBytes, salt, SPAKE2_PBKDF2_ITERATIONS, 48);
                BigInteger w = new BigInteger(1, dk).mod(P256Curve.ORDER);
                if (w.signum() != 0) {
                    return w;
                }
            } finally {
                zeroize(salt);
                zeroize(dk);
                dk = null;
            }
        }
        throw new IllegalStateException("Failed to derive non-zero SPAKE2 scalar");
    }

    private static byte[] pbkdf2HmacSha256(byte[] password, byte[] salt, int iterations, int dkLen) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(password, "HmacSHA256"));
            int hLen = 32;
            int blocks = (dkLen + hLen - 1) / hLen;
            byte[] out = new byte[blocks * hLen];
            byte[] blockSalt = new byte[salt.length + 4];
            System.arraycopy(salt, 0, blockSalt, 0, salt.length);
            byte[] u = null;
            byte[] t = new byte[hLen];
            try {
                for (int block = 1; block <= blocks; block++) {
                    blockSalt[salt.length] = (byte) ((block >>> 24) & 0xFF);
                    blockSalt[salt.length + 1] = (byte) ((block >>> 16) & 0xFF);
                    blockSalt[salt.length + 2] = (byte) ((block >>> 8) & 0xFF);
                    blockSalt[salt.length + 3] = (byte) (block & 0xFF);
                    u = mac.doFinal(blockSalt);
                    System.arraycopy(u, 0, t, 0, hLen);
                    for (int iter = 1; iter < iterations; iter++) {
                        byte[] next = mac.doFinal(u);
                        zeroize(u);
                        u = next;
                        for (int j = 0; j < hLen; j++) {
                            t[j] ^= u[j];
                        }
                    }
                    System.arraycopy(t, 0, out, (block - 1) * hLen, hLen);
                    zeroize(u);
                    u = null;
                }
                return Arrays.copyOf(out, dkLen);
            } finally {
                zeroize(blockSalt);
                zeroize(u);
                zeroize(t);
                zeroize(out);
            }
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    private static BigInteger generateRandomScalar(SecureRandom rng) {
        byte[] buf = new byte[48];
        try {
            BigInteger orderMinusOne = P256Curve.ORDER.subtract(BigInteger.ONE);
            rng.nextBytes(buf);
            return new BigInteger(1, buf).mod(orderMinusOne).add(BigInteger.ONE);
        } finally {
            zeroize(buf);
        }
    }

    private static byte[] computeTranscriptHash(
            byte[] nonceS,
            byte[] pubS,
            boolean helloHasCap,
            byte helloCap,
            byte[] nonceR,
            byte[] pubR,
            boolean challengeHasCap,
            byte challengeCap) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update((byte) nonceS.length);
            md.update(nonceS);
            md.update((byte) ((pubS.length >>> 8) & 0xFF));
            md.update((byte) (pubS.length & 0xFF));
            md.update(pubS);
            if (helloHasCap) {
                md.update((byte) 1);
                md.update(helloCap);
            }
            md.update((byte) nonceR.length);
            md.update(nonceR);
            md.update((byte) ((pubR.length >>> 8) & 0xFF));
            md.update((byte) (pubR.length & 0xFF));
            md.update(pubR);
            if (challengeHasCap) {
                md.update((byte) 1);
                md.update(challengeCap);
            }
            return md.digest();
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static byte[] concatLabel(String label, byte[] transcriptHash) {
        byte[] lbl = label.getBytes(StandardCharsets.US_ASCII);
        byte[] out = new byte[lbl.length + transcriptHash.length];
        System.arraycopy(lbl, 0, out, 0, lbl.length);
        System.arraycopy(transcriptHash, 0, out, lbl.length, transcriptHash.length);
        return out;
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) {
        if (key == null || key.length == 0 || data == null) {
            throw new IllegalArgumentException("HMAC key and data must be non-empty");
        }
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    private static boolean isAllZero(byte[] data) {
        int acc = 0;
        for (byte b : data) {
            acc |= (b & 0xFF);
        }
        return acc == 0;
    }

    private static byte[] encodeAuthPubPayload(byte[] nonce, byte[] pubEncoded) {
        if (nonce.length != CHALLENGE_NONCE_BYTES || pubEncoded.length > MAX_EC_PUBKEY_BYTES) {
            throw new IllegalArgumentException("Invalid auth payload sizes");
        }
        byte[] out = new byte[CHALLENGE_NONCE_BYTES + 2 + pubEncoded.length];
        ByteBuffer buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN);
        buf.put(nonce);
        buf.putShort((short) pubEncoded.length);
        buf.put(pubEncoded);
        return out;
    }

    private static byte[] encodeAuthPubPayload(byte[] nonce, byte[] pubEncoded, byte codecCaps) {
        if (nonce.length != CHALLENGE_NONCE_BYTES || pubEncoded.length > MAX_EC_PUBKEY_BYTES) {
            throw new IllegalArgumentException("Invalid auth payload sizes");
        }
        byte[] out = new byte[CHALLENGE_NONCE_BYTES + 2 + pubEncoded.length + 1];
        ByteBuffer buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN);
        buf.put(nonce);
        buf.putShort((short) pubEncoded.length);
        buf.put(pubEncoded);
        buf.put(codecCaps);
        return out;
    }

    private static final class DecodedAuthPub {
        final byte[] nonce;
        final byte[] publicKeyEncoded;
        final boolean hasCodecCap;
        final byte codecCap;

        DecodedAuthPub(byte[] nonce, byte[] publicKeyEncoded, boolean hasCodecCap, byte codecCap) {
            this.nonce = nonce;
            this.publicKeyEncoded = publicKeyEncoded;
            this.hasCodecCap = hasCodecCap;
            this.codecCap = codecCap;
        }
    }

    private static DecodedAuthPub decodeAuthPubPayload(byte[] payload) {
        if (payload == null || payload.length < CHALLENGE_NONCE_BYTES + 2 + 1) {
            throw new IllegalArgumentException("Auth payload truncated");
        }
        ByteBuffer buf = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        byte[] nonce = new byte[CHALLENGE_NONCE_BYTES];
        buf.get(nonce);
        int pubLen = buf.getShort() & 0xFFFF;
        int baseLen = CHALLENGE_NONCE_BYTES + 2 + pubLen;
        if (pubLen == 0 || pubLen > MAX_EC_PUBKEY_BYTES
                || (payload.length != baseLen && payload.length != baseLen + 1)) {
            throw new IllegalArgumentException("Invalid auth public key length");
        }
        byte[] pub = new byte[pubLen];
        buf.get(pub);
        boolean hasCap = payload.length == baseLen + 1;
        byte cap = hasCap ? buf.get() : CODEC_CAP_H264;
        return new DecodedAuthPub(nonce, pub, hasCap, cap);
    }

    /**
     * Monotonic 64-bit sliding-window anti-replay filter (RFC 6479 style).
     * Supports two-phase {@link #checkCandidate(long)} + {@link #commit(long)} so
     * unauthenticated packets cannot mutate window state.
     */
    public static final class ReplayWindow {
        private long highestNonce = 0L;
        private long bitmap = 0L; // bit 0 corresponds to highestNonce, bit k to highestNonce - k

        public synchronized boolean checkCandidate(long nonce) {
            if (nonce <= 0L) {
                return false;
            }
            if (nonce > highestNonce) {
                return true;
            }
            long diff = highestNonce - nonce;
            if (diff >= 64L) {
                return false;
            }
            long mask = 1L << (int) diff;
            return (bitmap & mask) == 0L;
        }

        public synchronized void commit(long nonce) {
            if (nonce <= 0L) {
                return;
            }
            if (nonce > highestNonce) {
                long shift = nonce - highestNonce;
                if (shift >= 64L) {
                    bitmap = 1L;
                } else {
                    bitmap = (bitmap << (int) shift) | 1L;
                }
                highestNonce = nonce;
            } else {
                long diff = highestNonce - nonce;
                if (diff < 64L) {
                    bitmap |= (1L << (int) diff);
                }
            }
        }

        /**
         * Two-phase authenticated accept: rejects immediately if {@code aeadAuthenticated}
         * is {@code false}, ensuring unauthenticated callers cannot advance {@code highestNonce}.
         */
        public synchronized boolean acceptAuthenticated(long nonce, boolean aeadAuthenticated) {
            if (!aeadAuthenticated || !checkCandidate(nonce)) {
                return false;
            }
            commit(nonce);
            return true;
        }

        public synchronized boolean accept(long nonce) {
            if (!checkCandidate(nonce)) {
                return false;
            }
            commit(nonce);
            return true;
        }

        public synchronized long getHighestNonce() {
            return highestNonce;
        }
    }
}
