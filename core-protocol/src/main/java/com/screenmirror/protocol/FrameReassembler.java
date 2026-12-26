package com.screenmirror.protocol;

import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Low-latency video frame reassembler with multi-group XOR-FEC single-loss repair and strict
 * frame-boundary corruption protection.
 *
 * <p>On cheap Smart TVs, feeding an incomplete P-frame into {@code MediaCodec} causes macroblock
 * smearing or decoder stalls. When unrecoverable packet loss occurs, this reassembler drops the
 * damaged frame, enters {@code awaitingKeyframe} mode until the next complete IDR keyframe,
 * and throttles PLI/FIR requests with a configurable cooldown (default 350 ms) to prevent PLI storms.
 */
public final class FrameReassembler {

    public static final long DEFAULT_PLI_COOLDOWN_MS = 350L;
    public static final int DEFAULT_MAX_IN_FLIGHT_FRAMES = 4;

    public static final class AssembledFrame {
        public final long frameId;
        public final long timestampUs;
        public final int flags;
        public final byte[] data;
        public final boolean recoveredViaFec;

        public AssembledFrame(long frameId, long timestampUs, int flags, byte[] data, boolean recoveredViaFec) {
            this.frameId = frameId;
            this.timestampUs = timestampUs;
            this.flags = flags;
            this.data = data;
            this.recoveredViaFec = recoveredViaFec;
        }
    }

    public static final class IngestResult {
        public final AssembledFrame frame; // nullable
        public final boolean requestPli;

        public IngestResult(AssembledFrame frame, boolean requestPli) {
            this.frame = frame;
            this.requestPli = requestPli;
        }
    }

    private static final class FrameSlot {
        final long frameId;
        final long timestampUs;
        final int fragCount;
        final int fecGroupSize;
        final Map<Integer, byte[]> fragments = new HashMap<>(8);
        final Map<Integer, Integer> fragGroupIds = new HashMap<>(8);
        final Map<Integer, byte[]> parityByGroup = new HashMap<>(2);
        int baseFlags;
        boolean recoveredViaFec;

        FrameSlot(WirePacket first) {
            this.frameId = first.frameId;
            this.timestampUs = first.timestampUs;
            this.fragCount = first.fragCount;
            this.fecGroupSize = first.fecGroupSize;
            this.baseFlags = first.flags;
        }

        boolean isComplete() {
            return fragments.size() == fragCount;
        }

        byte[] assemble() {
            int totalBytes = 0;
            for (int i = 0; i < fragCount; i++) {
                byte[] frag = fragments.get(i);
                if (frag == null) {
                    throw new IllegalStateException("Missing fragment during assemble: " + i);
                }
                totalBytes += frag.length;
            }
            byte[] out = new byte[totalBytes];
            int pos = 0;
            for (int i = 0; i < fragCount; i++) {
                byte[] frag = fragments.get(i);
                System.arraycopy(frag, 0, out, pos, frag.length);
                pos += frag.length;
            }
            return out;
        }
    }

    private final long pliCooldownMs;
    private final int maxInFlightFrames;
    private final int maxPendingParityFrames;
    private final LinkedHashMap<Long, FrameSlot> inFlight = new LinkedHashMap<>();
    private final LinkedHashMap<Long, Map<Integer, byte[]>> pendingParity = new LinkedHashMap<>();

    private boolean hasLastEmitted = false;
    private long lastEmittedFrameId = 0L;
    private long lastPliSentMs = -1L;
    private boolean awaitingKeyframe = false;

    private long fecRepairs = 0L;
    private long droppedFrames = 0L;
    private long pliRequestsEmitted = 0L;

    public FrameReassembler() {
        this(DEFAULT_PLI_COOLDOWN_MS, DEFAULT_MAX_IN_FLIGHT_FRAMES);
    }

    public FrameReassembler(long pliCooldownMs, int maxInFlightFrames) {
        if (pliCooldownMs < 0 || maxInFlightFrames < 2) {
            throw new IllegalArgumentException("invalid reassembler parameters");
        }
        this.pliCooldownMs = pliCooldownMs;
        this.maxInFlightFrames = maxInFlightFrames;
        this.maxPendingParityFrames = maxInFlightFrames * 4;
    }

    /**
     * Modular uint32 frameId comparison supporting 0xFFFFFFFF -&gt; 0 wraparound.
     */
    private static int compareFrameId(long a, long b) {
        int diff = (int) ((a & 0xFFFFFFFFL) - (b & 0xFFFFFFFFL));
        return Integer.compare(diff, 0);
    }

    public IngestResult onPacket(WirePacket pkt, long nowMs) {
        if (pkt == null) {
            return new IngestResult(null, false);
        }
        if (pkt.type == WirePacket.TYPE_FEC_PARITY) {
            return onFecParity(pkt, nowMs);
        }
        if (pkt.type != WirePacket.TYPE_VIDEO) {
            return new IngestResult(null, false);
        }
        if (pkt.fragCount < 1 || pkt.fragCount > WirePacket.MAX_FRAGMENTS_PER_FRAME
                || pkt.fragIndex < 0 || pkt.fragIndex >= pkt.fragCount) {
            return new IngestResult(null, false);
        }
        if (hasLastEmitted && compareFrameId(pkt.frameId, lastEmittedFrameId) <= 0) {
            return new IngestResult(null, false); // Late packet for already-completed/passed frame
        }

        FrameSlot slot = inFlight.get(pkt.frameId);
        boolean requestPli = false;

        if (slot == null) {
            // Evict lowest-frameId incomplete frame if ring cap exceeded
            if (inFlight.size() >= maxInFlightFrames) {
                requestPli |= evictOldestIncomplete(nowMs);
            }
            slot = new FrameSlot(pkt);
            Map<Integer, byte[]> earlyParity = pendingParity.remove(pkt.frameId);
            if (earlyParity != null) {
                slot.parityByGroup.putAll(earlyParity);
            }
            inFlight.put(pkt.frameId, slot);
        }

        if (pkt.fragCount != slot.fragCount || pkt.fragIndex >= slot.fragCount) {
            return new IngestResult(null, requestPli);
        }
        if (!slot.fragments.containsKey(pkt.fragIndex)) {
            slot.fragments.put(pkt.fragIndex, pkt.payload);
            slot.fragGroupIds.put(pkt.fragIndex, pkt.fecGroupId);
            slot.baseFlags |= pkt.flags;
        }

        if (!slot.isComplete() && !slot.parityByGroup.isEmpty() && tryRecoverSlot(slot)) {
            slot.recoveredViaFec = true;
        }

        if (slot.isComplete()) {
            requestPli |= dropOlderIncompleteFrames(slot.frameId, nowMs);
            inFlight.remove(slot.frameId);
            return emitCompletedSlot(slot, requestPli, nowMs);
        }
        return new IngestResult(null, requestPli);
    }

    private IngestResult onFecParity(WirePacket parityPkt, long nowMs) {
        if (parityPkt.payload.length < 2
                || parityPkt.payload.length > WirePacket.MAX_PAYLOAD_BYTES + WirePacket.FEC_LENGTH_PREFIX) {
            return new IngestResult(null, false);
        }
        if (hasLastEmitted && compareFrameId(parityPkt.frameId, lastEmittedFrameId) <= 0) {
            return new IngestResult(null, false);
        }

        FrameSlot slot = inFlight.get(parityPkt.frameId);
        if (slot == null) {
            // Buffer out-of-order parity arriving before data fragments (bounded)
            if (!pendingParity.containsKey(parityPkt.frameId) && pendingParity.size() >= maxPendingParityFrames) {
                evictLowestPendingParity();
            }
            Map<Integer, byte[]> groupMap = pendingParity.computeIfAbsent(
                    parityPkt.frameId, k -> new HashMap<>(2));
            if (groupMap.size() < WirePacket.MAX_FRAGMENTS_PER_FRAME) {
                groupMap.putIfAbsent(parityPkt.fecGroupId, parityPkt.payload);
            }
            return new IngestResult(null, false);
        }

        if (slot.parityByGroup.size() < WirePacket.MAX_FRAGMENTS_PER_FRAME) {
            slot.parityByGroup.putIfAbsent(parityPkt.fecGroupId, parityPkt.payload);
        }
        if (!slot.isComplete() && tryRecoverSlot(slot)) {
            slot.recoveredViaFec = true;
        }
        if (slot.isComplete()) {
            boolean requestPli = dropOlderIncompleteFrames(slot.frameId, nowMs);
            inFlight.remove(slot.frameId);
            return emitCompletedSlot(slot, requestPli, nowMs);
        }
        return new IngestResult(null, false);
    }

    private boolean tryRecoverSlot(FrameSlot slot) {
        if (slot.fecGroupSize <= 0 || slot.fecGroupSize > 255) {
            return false;
        }
        boolean anyRecovered = false;
        int numChunks = (slot.fragCount + slot.fecGroupSize - 1) / slot.fecGroupSize;

        for (int chunk = 0; chunk < numChunks; chunk++) {
            int start = chunk * slot.fecGroupSize;
            int end = Math.min(slot.fragCount, start + slot.fecGroupSize);
            int chunkLen = end - start;

            int missingCount = 0;
            Integer matchedGroupId = null;
            boolean groupConsistent = true;
            for (int idx = start; idx < end; idx++) {
                if (!slot.fragments.containsKey(idx)) {
                    missingCount++;
                } else {
                    Integer gid = slot.fragGroupIds.get(idx);
                    if (matchedGroupId == null) {
                        matchedGroupId = gid;
                    } else if (!matchedGroupId.equals(gid)) {
                        groupConsistent = false;
                        break;
                    }
                }
            }

            if (!groupConsistent || missingCount != 1) {
                continue;
            }
            if (matchedGroupId == null && chunkLen == 1) {
                matchedGroupId = resolveSingleFragmentGroupId(slot, chunk);
            }
            if (matchedGroupId == null) {
                continue;
            }
            byte[] parityPayload = slot.parityByGroup.get(matchedGroupId);
            if (parityPayload == null) {
                continue;
            }

            byte[][] groupPayloads = new byte[chunkLen][];
            for (int j = 0; j < chunkLen; j++) {
                groupPayloads[j] = slot.fragments.get(start + j);
            }
            XorFec.RecoveredPacket recovered = XorFec.recoverSingle(groupPayloads, parityPayload);
            if (recovered != null) {
                int targetFragIdx = start + recovered.missingIndex;
                if (!slot.fragments.containsKey(targetFragIdx)) {
                    slot.fragments.put(targetFragIdx, recovered.payload);
                    slot.fragGroupIds.put(targetFragIdx, matchedGroupId);
                    fecRepairs++;
                    anyRecovered = true;
                }
            }
        }
        return anyRecovered;
    }

    private Integer resolveSingleFragmentGroupId(FrameSlot slot, int targetChunk) {
        if (slot.parityByGroup.isEmpty()) {
            return null;
        }
        // 1. Sequential per-chunk fecGroupId (matching NativeTransport fec_group_counter)
        for (Map.Entry<Integer, Integer> entry : slot.fragGroupIds.entrySet()) {
            int otherChunk = entry.getKey() / slot.fecGroupSize;
            int candidate = (entry.getValue() + (targetChunk - otherChunk)) & 0xFFFF;
            if (slot.parityByGroup.containsKey(candidate)
                    && !isGroupUsedByOtherChunk(slot, candidate, targetChunk)) {
                return candidate;
            }
        }
        // 2. Zero-based chunkIdx (fragIdx / fecGroupSize)
        int chunkIdxGid = targetChunk & 0xFFFF;
        if (slot.parityByGroup.containsKey(chunkIdxGid)
                && !isGroupUsedByOtherChunk(slot, chunkIdxGid, targetChunk)) {
            return chunkIdxGid;
        }
        return null;
    }

    private boolean isGroupUsedByOtherChunk(FrameSlot slot, int groupId, int targetChunk) {
        for (Map.Entry<Integer, Integer> entry : slot.fragGroupIds.entrySet()) {
            if (entry.getValue() == groupId && (entry.getKey() / slot.fecGroupSize) != targetChunk) {
                return true;
            }
        }
        return false;
    }

    private IngestResult emitCompletedSlot(FrameSlot slot, boolean priorLossPli, long nowMs) {
        boolean isKeyframe = (slot.baseFlags & WirePacket.FLAG_KEYFRAME) != 0;
        boolean isConfig = (slot.baseFlags & WirePacket.FLAG_CONFIG_SPS_PPS) != 0;

        if (awaitingKeyframe && !isKeyframe && !isConfig) {
            // Strict frame-boundary guard: discard P-frames until next clean IDR keyframe
            droppedFrames++;
            advanceLastEmitted(slot.frameId);
            boolean pli = priorLossPli || maybeEmitPli(nowMs);
            return new IngestResult(null, pli);
        }

        if (isKeyframe) {
            awaitingKeyframe = false;
        }
        advanceLastEmitted(slot.frameId);
        AssembledFrame frame = new AssembledFrame(
                slot.frameId,
                slot.timestampUs,
                slot.baseFlags,
                slot.assemble(),
                slot.recoveredViaFec);
        return new IngestResult(frame, priorLossPli);
    }

    private void advanceLastEmitted(long frameId) {
        if (!hasLastEmitted || compareFrameId(frameId, lastEmittedFrameId) > 0) {
            lastEmittedFrameId = frameId;
            hasLastEmitted = true;
        }
        pruneStalePendingParity(lastEmittedFrameId);
    }

    private boolean dropOlderIncompleteFrames(long completedFrameId, long nowMs) {
        boolean pli = false;
        Iterator<Map.Entry<Long, FrameSlot>> it = inFlight.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<Long, FrameSlot> entry = it.next();
            if (compareFrameId(entry.getKey(), completedFrameId) < 0) {
                it.remove();
                pendingParity.remove(entry.getKey());
                droppedFrames++;
                awaitingKeyframe = true;
                pli |= maybeEmitPli(nowMs);
            }
        }
        return pli;
    }

    private boolean evictOldestIncomplete(long nowMs) {
        Long lowestId = null;
        for (Long id : inFlight.keySet()) {
            if (lowestId == null || compareFrameId(id, lowestId) < 0) {
                lowestId = id;
            }
        }
        if (lowestId == null) {
            return false;
        }
        inFlight.remove(lowestId);
        pendingParity.remove(lowestId);
        droppedFrames++;
        awaitingKeyframe = true;
        return maybeEmitPli(nowMs);
    }

    private void evictLowestPendingParity() {
        Long lowestId = null;
        for (Long id : pendingParity.keySet()) {
            if (lowestId == null || compareFrameId(id, lowestId) < 0) {
                lowestId = id;
            }
        }
        if (lowestId != null) {
            pendingParity.remove(lowestId);
        }
    }

    private void pruneStalePendingParity(long thresholdFrameId) {
        Iterator<Long> it = pendingParity.keySet().iterator();
        while (it.hasNext()) {
            if (compareFrameId(it.next(), thresholdFrameId) <= 0) {
                it.remove();
            }
        }
    }

    private boolean maybeEmitPli(long nowMs) {
        if (lastPliSentMs < 0 || (nowMs - lastPliSentMs) >= pliCooldownMs) {
            lastPliSentMs = nowMs;
            pliRequestsEmitted++;
            return true;
        }
        return false;
    }

    public void reset() {
        inFlight.clear();
        pendingParity.clear();
        hasLastEmitted = false;
        lastEmittedFrameId = 0L;
        lastPliSentMs = -1L;
        awaitingKeyframe = false;
    }

    public int getInFlightCount() {
        return inFlight.size();
    }

    public boolean isAwaitingKeyframe() {
        return awaitingKeyframe;
    }

    public long getFecRepairs() {
        return fecRepairs;
    }

    public long getDroppedFrames() {
        return droppedFrames;
    }

    public long getPliRequestsEmitted() {
        return pliRequestsEmitted;
    }
}
