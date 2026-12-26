package com.screenmirror.protocol;

import java.util.Arrays;
import java.util.List;

/**
 * Zero-round-trip XOR Forward Error Correction (FEC) for single-packet loss recovery.
 *
 * <p>For a group of K data packets, parity is computed across each packet formatted as
 * {@code [uint16_be payloadLen][payloadBytes...zero-padded to groupMaxLen]}. Because the
 * 2-byte length header is XORed alongside the payload, any single lost packet (including a
 * shorter tail fragment of a frame) is recovered with its exact original length.
 */
public final class XorFec {

    private XorFec() {}

    public static final class RecoveredPacket {
        public final int missingIndex;
        public final byte[] payload;

        public RecoveredPacket(int missingIndex, byte[] payload) {
            this.missingIndex = missingIndex;
            this.payload = payload;
        }
    }

    /**
     * Generates a parity payload covering {@code dataPayloads} (1..255 packets).
     */
    public static byte[] encodeParity(List<byte[]> dataPayloads) {
        if (dataPayloads == null || dataPayloads.isEmpty()) {
            throw new IllegalArgumentException("FEC group must contain at least 1 packet");
        }
        if (dataPayloads.size() > 255) {
            throw new IllegalArgumentException("FEC group size exceeds 255");
        }
        int maxLen = 0;
        for (byte[] p : dataPayloads) {
            if (p == null) {
                throw new IllegalArgumentException("FEC input packet cannot be null");
            }
            if (p.length > WirePacket.MAX_PAYLOAD_BYTES) {
                throw new IllegalArgumentException("packet exceeds MAX_PAYLOAD_BYTES: " + p.length);
            }
            if (p.length > maxLen) {
                maxLen = p.length;
            }
        }

        byte[] parity = new byte[2 + maxLen];
        for (byte[] p : dataPayloads) {
            int len = p.length;
            parity[0] ^= (byte) ((len >>> 8) & 0xFF);
            parity[1] ^= (byte) (len & 0xFF);
            for (int i = 0; i < len; i++) {
                parity[2 + i] ^= p[i];
            }
        }
        return parity;
    }

    /**
     * Recovers a single missing data packet in an FEC group using the received data packets
     * and parity packet.
     *
     * @param groupPayloads array of length K where exactly one slot is {@code null}
     * @param parityPayload parity bytes produced by {@link #encodeParity(List)}
     * @return recovered packet with exact original length, or {@code null} if recovery is impossible
     */
    public static RecoveredPacket recoverSingle(byte[][] groupPayloads, byte[] parityPayload) {
        if (groupPayloads == null || groupPayloads.length == 0 || groupPayloads.length > 255
                || parityPayload == null || parityPayload.length < 2
                || parityPayload.length > WirePacket.MAX_PAYLOAD_BYTES + WirePacket.FEC_LENGTH_PREFIX) {
            return null;
        }
        int missingIdx = -1;
        for (int i = 0; i < groupPayloads.length; i++) {
            byte[] slot = groupPayloads[i];
            if (slot == null) {
                if (missingIdx != -1) {
                    return null; // >1 packet missing in this FEC group; unrecoverable by XOR FEC
                }
                missingIdx = i;
            } else if (slot.length > WirePacket.MAX_PAYLOAD_BYTES) {
                return null;
            }
        }
        if (missingIdx == -1) {
            return null; // Nothing missing
        }

        byte[] acc = Arrays.copyOf(parityPayload, parityPayload.length);
        for (int i = 0; i < groupPayloads.length; i++) {
            if (i == missingIdx) {
                continue;
            }
            byte[] p = groupPayloads[i];
            int len = p.length;
            if (2 + len > acc.length) {
                return null; // Malformed parity length vs data length
            }
            acc[0] ^= (byte) ((len >>> 8) & 0xFF);
            acc[1] ^= (byte) (len & 0xFF);
            for (int j = 0; j < len; j++) {
                acc[2 + j] ^= p[j];
            }
        }

        int recoveredLen = ((acc[0] & 0xFF) << 8) | (acc[1] & 0xFF);
        if (recoveredLen < 0 || 2 + recoveredLen > acc.length || recoveredLen > WirePacket.MAX_PAYLOAD_BYTES) {
            return null; // Corrupt parity or packet mismatch
        }
        byte[] recoveredPayload = Arrays.copyOfRange(acc, 2, 2 + recoveredLen);
        return new RecoveredPacket(missingIdx, recoveredPayload);
    }
}
