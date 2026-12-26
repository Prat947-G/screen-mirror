package com.screenmirror.protocol;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * MTU-safe binary wire packet codec for ultra-low-latency screen mirroring.
 *
 * <p>Outer UDP datagram budget is capped at {@link #MAX_UDP_DATAGRAM} (1280 bytes, safe for
 * IPv6 minimum MTU and Wi-Fi without fragmentation). Reserving 24 bytes for AEAD
 * (8-byte monotonic nonce + 16-byte Poly1305 tag) leaves {@link #MAX_INNER_PACKET} (1256 bytes)
 * for the 28-byte header + up to {@link #MAX_PAYLOAD_BYTES} (1226 bytes) of media payload
 * (leaving 2 bytes headroom for exact-length XOR-FEC parity framing).
 *
 * <pre>
 * 0                   1                   2                   3
 * 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |    version    |     type      |     flags     | fecGroupSize  |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                            seqNum                             |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                            frameId                            |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |           fragIndex           |           fragCount           |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                        timestampUs (hi)                       |
 * +                               +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |                        timestampUs (lo)                       |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * |          fecGroupId           |          payloadLen           |
 * +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 * </pre>
 */
public final class WirePacket {

    public static final int PROTOCOL_VERSION = 1;
    public static final int MAX_UDP_DATAGRAM = 1280;
    public static final int AEAD_OVERHEAD = 24; // 8-byte nonce counter + 16-byte Poly1305 tag
    public static final int MAX_INNER_PACKET = MAX_UDP_DATAGRAM - AEAD_OVERHEAD; // 1256
    public static final int HEADER_SIZE = 28;
    public static final int FEC_LENGTH_PREFIX = 2;
    public static final int MAX_PAYLOAD_BYTES = MAX_INNER_PACKET - HEADER_SIZE - FEC_LENGTH_PREFIX; // 1226
    public static final int MAX_FRAGMENTS_PER_FRAME = 1024;

    // Packet types
    public static final int TYPE_VIDEO = 0x01;
    public static final int TYPE_AUDIO = 0x02;
    public static final int TYPE_FEC_PARITY = 0x03;
    public static final int TYPE_ACK_NACK = 0x04;
    public static final int TYPE_PLI_FIR = 0x05;
    public static final int TYPE_PING = 0x06;
    public static final int TYPE_PONG = 0x07;
    public static final int TYPE_AUTH_HELLO = 0x08;
    public static final int TYPE_AUTH_CHALLENGE = 0x09;
    public static final int TYPE_AUTH_OK = 0x0A;
    public static final int TYPE_AUTH_LOCKED = 0x13;
    public static final int TYPE_INPUT_EVENT = 0x14;
    public static final int TYPE_CONTROL_VOLUME = 0x15;

    public static final int INPUT_EVENT_PAYLOAD_SIZE = 12;
    public static final int INPUT_ACTION_HIDE = 0;
    public static final int INPUT_ACTION_MOVE = 1;
    public static final int INPUT_ACTION_TAP = 2;

    // NAL / frame flags
    public static final int FLAG_KEYFRAME = 0x01;
    public static final int FLAG_CONFIG_SPS_PPS = 0x02;
    public static final int FLAG_END_OF_FRAME = 0x04;
    public static final int FLAG_ENCRYPTED = 0x08;
    public static final int FLAG_AUDIO_OPUS = 0x10;
    public static final int FLAG_CODEC_HEVC = 0x20;

    public final int version;
    public final int type;
    public final int flags;
    public final int fecGroupSize;
    public final long seqNum;       // uint32
    public final long frameId;      // uint32
    public final int fragIndex;     // uint16
    public final int fragCount;     // uint16
    public final long timestampUs;  // int64
    public final int fecGroupId;    // uint16
    public final byte[] payload;

    public WirePacket(
            int type,
            int flags,
            int fecGroupSize,
            long seqNum,
            long frameId,
            int fragIndex,
            int fragCount,
            long timestampUs,
            int fecGroupId,
            byte[] payload) {
        this(PROTOCOL_VERSION, type, flags, fecGroupSize, seqNum, frameId,
                fragIndex, fragCount, timestampUs, fecGroupId, payload);
    }

    public WirePacket(
            int version,
            int type,
            int flags,
            int fecGroupSize,
            long seqNum,
            long frameId,
            int fragIndex,
            int fragCount,
            long timestampUs,
            int fecGroupId,
            byte[] payload) {
        if (payload == null) {
            throw new IllegalArgumentException("payload must not be null");
        }
        // FEC parity carries a 2-byte length prefix over MAX_PAYLOAD_BYTES, so allow up to MAX_PAYLOAD_BYTES + 2 for parity
        int maxLen = (type == TYPE_FEC_PARITY) ? (MAX_PAYLOAD_BYTES + 2) : MAX_PAYLOAD_BYTES;
        if (payload.length > maxLen) {
            throw new IllegalArgumentException("payload exceeds MTU budget: " + payload.length + " > " + maxLen);
        }
        if ((type & 0xFF) == TYPE_INPUT_EVENT
                && (payload.length != INPUT_EVENT_PAYLOAD_SIZE
                        || (payload[0] & 0xFF) > INPUT_ACTION_TAP)) {
            throw new IllegalArgumentException("invalid TYPE_INPUT_EVENT payload");
        }
        if ((type & 0xFF) == TYPE_CONTROL_VOLUME
                && (payload.length != 1 || (payload[0] & 0xFF) > 100)) {
            throw new IllegalArgumentException("invalid TYPE_CONTROL_VOLUME payload");
        }
        if (fragIndex < 0 || fragIndex > 0xFFFF || fragCount < 0 || fragCount > 0xFFFF) {
            throw new IllegalArgumentException("invalid fragment index/count");
        }
        this.version = version & 0xFF;
        this.type = type & 0xFF;
        this.flags = flags & 0xFF;
        this.fecGroupSize = fecGroupSize & 0xFF;
        this.seqNum = seqNum & 0xFFFFFFFFL;
        this.frameId = frameId & 0xFFFFFFFFL;
        this.fragIndex = fragIndex;
        this.fragCount = fragCount;
        this.timestampUs = timestampUs;
        this.fecGroupId = fecGroupId & 0xFFFF;
        this.payload = payload;
    }

    public boolean isKeyframe() {
        return (flags & FLAG_KEYFRAME) != 0;
    }

    public boolean isConfig() {
        return (flags & FLAG_CONFIG_SPS_PPS) != 0;
    }

    public boolean isEndOfFrame() {
        return (flags & FLAG_END_OF_FRAME) != 0;
    }

    public int encodedLength() {
        return HEADER_SIZE + payload.length;
    }

    public byte[] encode() {
        byte[] out = new byte[HEADER_SIZE + payload.length];
        ByteBuffer buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN);
        buf.put((byte) version);
        buf.put((byte) type);
        buf.put((byte) flags);
        buf.put((byte) fecGroupSize);
        buf.putInt((int) seqNum);
        buf.putInt((int) frameId);
        buf.putShort((short) fragIndex);
        buf.putShort((short) fragCount);
        buf.putLong(timestampUs);
        buf.putShort((short) fecGroupId);
        buf.putShort((short) payload.length);
        buf.put(payload);
        return out;
    }

    public static WirePacket decode(byte[] data, int offset, int length) {
        if (data == null || offset < 0 || length < HEADER_SIZE
                || length > data.length || offset > data.length - length) {
            throw new IllegalArgumentException("packet truncated or out of bounds");
        }
        if (length > MAX_UDP_DATAGRAM) {
            throw new IllegalArgumentException("packet exceeds max UDP datagram size: " + length);
        }
        ByteBuffer buf = ByteBuffer.wrap(data, offset, length).order(ByteOrder.BIG_ENDIAN);
        int version = buf.get() & 0xFF;
        if (version != PROTOCOL_VERSION) {
            throw new IllegalArgumentException("unsupported protocol version: " + version);
        }
        int type = buf.get() & 0xFF;
        int flags = buf.get() & 0xFF;
        int fecGroupSize = buf.get() & 0xFF;
        long seqNum = buf.getInt() & 0xFFFFFFFFL;
        long frameId = buf.getInt() & 0xFFFFFFFFL;
        int fragIndex = buf.getShort() & 0xFFFF;
        int fragCount = buf.getShort() & 0xFFFF;
        long timestampUs = buf.getLong();
        int fecGroupId = buf.getShort() & 0xFFFF;
        int payloadLen = buf.getShort() & 0xFFFF;

        if (HEADER_SIZE + payloadLen != length) {
            throw new IllegalArgumentException(
                    "payloadLen mismatch: header says " + payloadLen + ", actual " + (length - HEADER_SIZE));
        }
        if (type == TYPE_VIDEO
                && (fragCount == 0 || fragCount > MAX_FRAGMENTS_PER_FRAME || fragIndex >= fragCount)) {
            throw new IllegalArgumentException("invalid video fragment indices: " + fragIndex + "/" + fragCount);
        }
        if (type == TYPE_AUTH_LOCKED && payloadLen != 2 && payloadLen != 4) {
            throw new IllegalArgumentException("invalid TYPE_AUTH_LOCKED payload length: " + payloadLen);
        }
        if (type == TYPE_INPUT_EVENT && payloadLen != INPUT_EVENT_PAYLOAD_SIZE) {
            throw new IllegalArgumentException("invalid TYPE_INPUT_EVENT payload length: " + payloadLen);
        }
        if (type == TYPE_CONTROL_VOLUME && payloadLen != 1) {
            throw new IllegalArgumentException("invalid TYPE_CONTROL_VOLUME payload length: " + payloadLen);
        }

        byte[] payload = new byte[payloadLen];
        buf.get(payload);
        return new WirePacket(
                version, type, flags, fecGroupSize, seqNum, frameId,
                fragIndex, fragCount, timestampUs, fecGroupId, payload);
    }

    /**
     * Fragments an encoded frame into MTU-safe {@link WirePacket} instances.
     */
    public static List<WirePacket> fragmentFrame(
            int type,
            int baseFlags,
            int fecGroupSize,
            long startSeqNum,
            long frameId,
            long timestampUs,
            int fecGroupId,
            byte[] frameBytes) {
        if (frameBytes == null || frameBytes.length == 0) {
            throw new IllegalArgumentException("frameBytes must not be empty");
        }
        int fragCount = (frameBytes.length + MAX_PAYLOAD_BYTES - 1) / MAX_PAYLOAD_BYTES;
        if (fragCount < 1 || fragCount > MAX_FRAGMENTS_PER_FRAME) {
            throw new IllegalArgumentException("frame too large: " + frameBytes.length);
        }
        List<WirePacket> packets = new ArrayList<>(fragCount);
        for (int i = 0; i < fragCount; i++) {
            int start = i * MAX_PAYLOAD_BYTES;
            int end = Math.min(frameBytes.length, start + MAX_PAYLOAD_BYTES);
            byte[] slice = Arrays.copyOfRange(frameBytes, start, end);
            int pktFlags = baseFlags | ((i == fragCount - 1) ? FLAG_END_OF_FRAME : 0);
            packets.add(new WirePacket(
                    type,
                    pktFlags,
                    fecGroupSize,
                    startSeqNum + i,
                    frameId,
                    i,
                    fragCount,
                    timestampUs,
                    fecGroupId,
                    slice));
        }
        return packets;
    }

    /**
     * Encodes remaining lockout duration (in seconds, clamped to uint32) for {@link #TYPE_AUTH_LOCKED}.
     */
    public static byte[] encodeAuthLockedPayload(long remainingSeconds) {
        long clamped = Math.max(0L, Math.min(0xFFFFFFFFL, remainingSeconds));
        return ByteBuffer.allocate(4)
                .order(ByteOrder.BIG_ENDIAN)
                .putInt((int) clamped)
                .array();
    }

    /**
     * Decodes remaining lockout seconds (uint16 or uint32 big-endian) from a {@link #TYPE_AUTH_LOCKED} payload.
     */
    public static long decodeAuthLockedSeconds(byte[] payload) {
        if (payload == null) {
            throw new IllegalArgumentException("TYPE_AUTH_LOCKED payload must not be null");
        }
        if (payload.length == 2) {
            return ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN).getShort() & 0xFFFFL;
        }
        if (payload.length == 4) {
            return ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN).getInt() & 0xFFFFFFFFL;
        }
        throw new IllegalArgumentException("invalid TYPE_AUTH_LOCKED payload length: " + payload.length);
    }

    /**
     * Decoded laser-pointer / presentation input event from {@link #TYPE_INPUT_EVENT}.
     */
    public static final class InputEvent {
        public final int action;
        public final int normX;
        public final int normY;
        public final long timestampMs;

        public InputEvent(int action, int normX, int normY, long timestampMs) {
            this.action = action;
            this.normX = normX;
            this.normY = normY;
            this.timestampMs = timestampMs;
        }
    }

    /**
     * Encodes a fixed 12-byte {@link #TYPE_INPUT_EVENT} payload:
     * {@code action (uint8) | normX (uint16) | normY (uint16) | timestampMs (uint32) | reserved (3B)}.
     */
    public static byte[] encodeInputEventPayload(int action, int normX, int normY) {
        return encodeInputEventPayload(action, normX, normY, (System.nanoTime() / 1_000_000L) & 0xFFFFFFFFL);
    }

    public static byte[] encodeInputEventPayload(int action, int normX, int normY, long timestampMs) {
        if (action < INPUT_ACTION_HIDE || action > INPUT_ACTION_TAP) {
            throw new IllegalArgumentException("invalid input action: " + action);
        }
        if (normX < 0 || normX > 0xFFFF || normY < 0 || normY > 0xFFFF) {
            throw new IllegalArgumentException("normalized coordinates must be in [0, 65535]");
        }
        byte[] out = new byte[INPUT_EVENT_PAYLOAD_SIZE];
        ByteBuffer buf = ByteBuffer.wrap(out).order(ByteOrder.BIG_ENDIAN);
        buf.put((byte) action);
        buf.putShort((short) normX);
        buf.putShort((short) normY);
        buf.putInt((int) (timestampMs & 0xFFFFFFFFL));
        buf.put((byte) 0);
        buf.put((byte) 0);
        buf.put((byte) 0);
        return out;
    }

    public static InputEvent decodeInputEventPayload(byte[] payload) {
        if (payload == null || payload.length != INPUT_EVENT_PAYLOAD_SIZE) {
            throw new IllegalArgumentException("TYPE_INPUT_EVENT payload must be 12 bytes");
        }
        ByteBuffer buf = ByteBuffer.wrap(payload).order(ByteOrder.BIG_ENDIAN);
        int action = buf.get() & 0xFF;
        if (action < INPUT_ACTION_HIDE || action > INPUT_ACTION_TAP) {
            throw new IllegalArgumentException("invalid input action: " + action);
        }
        int normX = buf.getShort() & 0xFFFF;
        int normY = buf.getShort() & 0xFFFF;
        long timestampMs = buf.getInt() & 0xFFFFFFFFL;
        return new InputEvent(action, normX, normY, timestampMs);
    }

    /**
     * Encodes a 1-byte volume percentage in {@code [0, 100]} for {@link #TYPE_CONTROL_VOLUME}.
     */
    public static byte[] encodeControlVolumePayload(int volumePct) {
        if (volumePct < 0 || volumePct > 100) {
            throw new IllegalArgumentException("volumePct must be in [0, 100]: " + volumePct);
        }
        return new byte[] { (byte) volumePct };
    }

    /**
     * Decodes a 1-byte volume percentage in {@code [0, 100]} from a {@link #TYPE_CONTROL_VOLUME} payload.
     */
    public static int decodeControlVolumePayload(byte[] payload) {
        if (payload == null || payload.length != 1) {
            throw new IllegalArgumentException("TYPE_CONTROL_VOLUME payload must be 1 byte");
        }
        int vol = payload[0] & 0xFF;
        if (vol > 100) {
            throw new IllegalArgumentException("volumePct out of range: " + vol);
        }
        return vol;
    }
}
