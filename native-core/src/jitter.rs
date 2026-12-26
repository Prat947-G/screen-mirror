use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::crypto::MAX_UDP_DATAGRAM;
use crate::fec;

pub const PROTOCOL_VERSION: u8 = 1;
pub const HEADER_SIZE: usize = 28;
pub const MAX_FRAGMENTS_PER_FRAME: u16 = 1024;
pub const PLI_COOLDOWN_MS: u64 = 350;
pub const MAX_IN_FLIGHT_FRAMES: usize = 4;
const MAX_PENDING_PARITY_FRAMES: usize = MAX_IN_FLIGHT_FRAMES * 4;

pub const TYPE_VIDEO: u8 = 0x01;
pub const TYPE_AUDIO: u8 = 0x02;
pub const TYPE_FEC_PARITY: u8 = 0x03;
pub const TYPE_ACK_NACK: u8 = 0x04;
pub const TYPE_PLI_FIR: u8 = 0x05;
pub const TYPE_PING: u8 = 0x06;
pub const TYPE_PONG: u8 = 0x07;
pub const TYPE_INPUT_EVENT: u8 = 0x14;
pub const TYPE_CONTROL_VOLUME: u8 = 0x15;

pub const INPUT_EVENT_PAYLOAD_SIZE: usize = 12;
pub const INPUT_ACTION_HIDE: u8 = 0;
pub const INPUT_ACTION_MOVE: u8 = 1;
pub const INPUT_ACTION_TAP: u8 = 2;

pub const FLAG_KEYFRAME: u8 = 0x01;
pub const FLAG_CONFIG_SPS_PPS: u8 = 0x02;
pub const FLAG_END_OF_FRAME: u8 = 0x04;
pub const FLAG_AUDIO_OPUS: u8 = 0x10;
pub const FLAG_CODEC_HEVC: u8 = 0x20;

#[derive(Clone)]
pub struct WireHeader {
    pub version: u8,
    pub pkt_type: u8,
    pub flags: u8,
    pub fec_group_size: u8,
    pub seq_num: u32,
    pub frame_id: u32,
    pub frag_index: u16,
    pub frag_count: u16,
    pub timestamp_us: i64,
    pub fec_group_id: u16,
    pub payload_len: u16,
}

impl WireHeader {
    pub fn decode(buf: &[u8]) -> Option<(Self, &[u8])> {
        if buf.len() < HEADER_SIZE || buf.len() > MAX_UDP_DATAGRAM {
            return None;
        }
        let version = buf[0];
        if version != PROTOCOL_VERSION {
            return None;
        }
        let pkt_type = buf[1];
        let flags = buf[2];
        let fec_group_size = buf[3];
        let seq_num = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let frame_id = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let frag_index = u16::from_be_bytes([buf[12], buf[13]]);
        let frag_count = u16::from_be_bytes([buf[14], buf[15]]);
        let timestamp_us = i64::from_be_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        let fec_group_id = u16::from_be_bytes([buf[24], buf[25]]);
        let payload_len = u16::from_be_bytes([buf[26], buf[27]]);

        if HEADER_SIZE + (payload_len as usize) != buf.len() {
            return None;
        }
        if pkt_type == TYPE_VIDEO
            && (frag_count == 0
                || frag_count > MAX_FRAGMENTS_PER_FRAME
                || frag_index >= frag_count)
        {
            return None;
        }
        if pkt_type == TYPE_FEC_PARITY
            && ((payload_len as usize) < 2 || (payload_len as usize) > fec::MAX_PARITY_BYTES)
        {
            return None;
        }
        if pkt_type == TYPE_INPUT_EVENT
            && ((payload_len as usize) != INPUT_EVENT_PAYLOAD_SIZE
                || buf[HEADER_SIZE] > INPUT_ACTION_TAP)
        {
            return None;
        }
        if pkt_type == TYPE_CONTROL_VOLUME && (payload_len != 1 || buf[HEADER_SIZE] > 100) {
            return None;
        }
        Some((
            Self {
                version,
                pkt_type,
                flags,
                fec_group_size,
                seq_num,
                frame_id,
                frag_index,
                frag_count,
                timestamp_us,
                fec_group_id,
                payload_len,
            },
            &buf[HEADER_SIZE..],
        ))
    }

    pub fn encode(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; HEADER_SIZE + payload.len()];
        let _ = self.encode_into(payload, &mut out);
        out
    }

    pub fn encode_into(&self, payload: &[u8], dst: &mut [u8]) -> Option<usize> {
        let total = HEADER_SIZE + payload.len();
        if dst.len() < total || payload.len() > u16::MAX as usize {
            return None;
        }
        dst[0] = self.version;
        dst[1] = self.pkt_type;
        dst[2] = self.flags;
        dst[3] = self.fec_group_size;
        dst[4..8].copy_from_slice(&self.seq_num.to_be_bytes());
        dst[8..12].copy_from_slice(&self.frame_id.to_be_bytes());
        dst[12..14].copy_from_slice(&self.frag_index.to_be_bytes());
        dst[14..16].copy_from_slice(&self.frag_count.to_be_bytes());
        dst[16..24].copy_from_slice(&self.timestamp_us.to_be_bytes());
        dst[24..26].copy_from_slice(&self.fec_group_id.to_be_bytes());
        dst[26..28].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        dst[HEADER_SIZE..total].copy_from_slice(payload);
        Some(total)
    }
}

pub fn encode_input_event(action: u8, norm_x: u16, norm_y: u16, timestamp_ms: u32) -> Option<[u8; INPUT_EVENT_PAYLOAD_SIZE]> {
    if action > INPUT_ACTION_TAP {
        return None;
    }
    let mut out = [0u8; INPUT_EVENT_PAYLOAD_SIZE];
    out[0] = action;
    out[1..3].copy_from_slice(&norm_x.to_be_bytes());
    out[3..5].copy_from_slice(&norm_y.to_be_bytes());
    out[5..9].copy_from_slice(&timestamp_ms.to_be_bytes());
    Some(out)
}

pub fn decode_input_event(payload: &[u8]) -> Option<(u8, u16, u16)> {
    if payload.len() != INPUT_EVENT_PAYLOAD_SIZE {
        return None;
    }
    let action = payload[0];
    if action > INPUT_ACTION_TAP {
        return None;
    }
    let norm_x = u16::from_be_bytes([payload[1], payload[2]]);
    let norm_y = u16::from_be_bytes([payload[3], payload[4]]);
    Some((action, norm_x, norm_y))
}

pub struct AssembledFrame {
    pub frame_id: u32,
    pub timestamp_us: i64,
    pub flags: u8,
    pub data: Vec<u8>,
    pub recovered_via_fec: bool,
}

#[inline]
fn cmp_frame_id(a: u32, b: u32) -> Ordering {
    (a.wrapping_sub(b) as i32).cmp(&0)
}

struct FrameSlot {
    timestamp_us: i64,
    frag_count: u16,
    fec_group_size: u8,
    flags: u8,
    fragments: BTreeMap<u16, Vec<u8>>,
    frag_group_ids: BTreeMap<u16, u16>,
    parity_by_group: BTreeMap<u16, Vec<u8>>,
    recovered_via_fec: bool,
}

impl FrameSlot {
    fn new(h: &WireHeader) -> Self {
        Self {
            timestamp_us: h.timestamp_us,
            frag_count: h.frag_count,
            fec_group_size: h.fec_group_size,
            flags: h.flags,
            fragments: BTreeMap::new(),
            frag_group_ids: BTreeMap::new(),
            parity_by_group: BTreeMap::new(),
            recovered_via_fec: false,
        }
    }

    fn is_complete(&self) -> bool {
        self.fragments.len() == (self.frag_count as usize)
    }

    fn try_recover(&mut self) -> u64 {
        if self.is_complete() || self.fec_group_size == 0 || self.parity_by_group.is_empty() {
            return 0;
        }
        let group_size = self.fec_group_size as usize;
        let total_frags = self.frag_count as usize;
        let num_chunks = total_frags.div_ceil(group_size);
        let mut repairs = 0u64;

        for chunk in 0..num_chunks {
            let start = chunk * group_size;
            let end = total_frags.min(start + group_size);

            let mut missing_count = 0usize;
            let mut matched_gid: Option<u16> = None;
            let mut consistent = true;

            for idx in start..end {
                let idx_u16 = idx as u16;
                if let Some(&gid) = self.frag_group_ids.get(&idx_u16) {
                    match matched_gid {
                        None => matched_gid = Some(gid),
                        Some(prev) if prev != gid => {
                            consistent = false;
                            break;
                        }
                        _ => {}
                    }
                } else {
                    missing_count += 1;
                }
            }

            if !consistent || missing_count != 1 {
                continue;
            }
            let chunk_len = end - start;
            let resolved_gid = match matched_gid {
                Some(gid) => Some(gid),
                None if chunk_len == 1 => self.resolve_single_fragment_group_id(chunk, group_size),
                None => None,
            };
            let Some(gid) = resolved_gid else {
                continue;
            };
            let Some(parity) = self.parity_by_group.get(&gid) else {
                continue;
            };

            let mut slots: Vec<Option<&[u8]>> = Vec::with_capacity(end - start);
            for idx in start..end {
                let idx_u16 = idx as u16;
                slots.push(self.fragments.get(&idx_u16).map(|v| v.as_slice()));
            }
            if let Some((rel_idx, payload)) = fec::recover_single(&slots, parity) {
                let target_idx = (start + rel_idx) as u16;
                if let std::collections::btree_map::Entry::Vacant(e) = self.fragments.entry(target_idx) {
                    e.insert(payload);
                    self.frag_group_ids.insert(target_idx, gid);
                    self.recovered_via_fec = true;
                    repairs += 1;
                }
            }
        }
        repairs
    }

    fn resolve_single_fragment_group_id(&self, target_chunk: usize, group_size: usize) -> Option<u16> {
        if self.parity_by_group.is_empty() || group_size == 0 {
            return None;
        }
        for (&frag_idx, &gid) in &self.frag_group_ids {
            let other_chunk = (frag_idx as usize) / group_size;
            let delta = (target_chunk as isize) - (other_chunk as isize);
            let candidate = ((gid as isize) + delta).rem_euclid(65536) as u16;
            if self.parity_by_group.contains_key(&candidate)
                && !self.is_group_used_by_other_chunk(candidate, target_chunk, group_size)
            {
                return Some(candidate);
            }
        }
        let chunk_gid = (target_chunk & 0xFFFF) as u16;
        if self.parity_by_group.contains_key(&chunk_gid)
            && !self.is_group_used_by_other_chunk(chunk_gid, target_chunk, group_size)
        {
            return Some(chunk_gid);
        }
        None
    }

    fn is_group_used_by_other_chunk(&self, gid: u16, target_chunk: usize, group_size: usize) -> bool {
        self.frag_group_ids
            .iter()
            .any(|(&frag_idx, &frag_gid)| frag_gid == gid && ((frag_idx as usize) / group_size) != target_chunk)
    }

    fn assemble(mut self) -> Vec<u8> {
        let total: usize = self.fragments.values().map(|v| v.len()).sum();
        let mut out = Vec::with_capacity(total);
        for idx in 0..self.frag_count {
            if let Some(frag) = self.fragments.remove(&idx) {
                out.extend_from_slice(&frag);
            }
        }
        out
    }
}

/// 0-1 frame cap jitter buffer with strict frame-boundary guard, multi-group FEC,
/// modular uint32 wraparound, and 350 ms PLI cooldown.
#[derive(Default)]
pub struct RingJitterBuffer {
    in_flight: BTreeMap<u32, FrameSlot>,
    pending_parity: BTreeMap<u32, BTreeMap<u16, Vec<u8>>>,
    last_emitted_frame_id: Option<u32>,
    last_pli_ms: Option<u64>,
    awaiting_keyframe: bool,
    pub fec_repairs: u64,
    pub dropped_frames: u64,
    pub pli_emitted: u64,
}

impl RingJitterBuffer {
    pub fn ingest(&mut self, hdr: &WireHeader, payload: &[u8], now_ms: u64) -> (Option<AssembledFrame>, bool) {
        if hdr.pkt_type == TYPE_FEC_PARITY {
            return self.on_parity(hdr, payload, now_ms);
        }
        if hdr.pkt_type != TYPE_VIDEO {
            return (None, false);
        }
        if hdr.frag_count == 0
            || hdr.frag_count > MAX_FRAGMENTS_PER_FRAME
            || hdr.frag_index >= hdr.frag_count
        {
            return (None, false);
        }
        if let Some(last) = self.last_emitted_frame_id {
            if cmp_frame_id(hdr.frame_id, last) != Ordering::Greater {
                return (None, false);
            }
        }

        let mut request_pli = false;
        if !self.in_flight.contains_key(&hdr.frame_id) {
            if self.in_flight.len() >= MAX_IN_FLIGHT_FRAMES {
                if let Some(lowest_id) = self.lowest_in_flight_id() {
                    self.in_flight.remove(&lowest_id);
                    self.pending_parity.remove(&lowest_id);
                    self.dropped_frames += 1;
                    self.awaiting_keyframe = true;
                    request_pli |= self.maybe_emit_pli(now_ms);
                }
            }
            let mut slot = FrameSlot::new(hdr);
            if let Some(early_parity) = self.pending_parity.remove(&hdr.frame_id) {
                slot.parity_by_group.extend(early_parity);
            }
            self.in_flight.insert(hdr.frame_id, slot);
        }

        let Some(slot) = self.in_flight.get_mut(&hdr.frame_id) else {
            return (None, request_pli);
        };
        if hdr.frag_count != slot.frag_count || hdr.frag_index >= slot.frag_count {
            return (None, request_pli);
        }
        let idx = hdr.frag_index;
        if let std::collections::btree_map::Entry::Vacant(e) = slot.fragments.entry(idx) {
            e.insert(payload.to_vec());
            slot.frag_group_ids.insert(idx, hdr.fec_group_id);
            slot.flags |= hdr.flags;
        }
        self.fec_repairs += slot.try_recover();
        if slot.is_complete() {
            return self.finish_frame(hdr.frame_id, request_pli, now_ms);
        }
        (None, request_pli)
    }

    fn on_parity(&mut self, hdr: &WireHeader, parity: &[u8], now_ms: u64) -> (Option<AssembledFrame>, bool) {
        if parity.len() < 2 || parity.len() > fec::MAX_PARITY_BYTES {
            return (None, false);
        }
        if let Some(last) = self.last_emitted_frame_id {
            if cmp_frame_id(hdr.frame_id, last) != Ordering::Greater {
                return (None, false);
            }
        }
        let Some(slot) = self.in_flight.get_mut(&hdr.frame_id) else {
            if !self.pending_parity.contains_key(&hdr.frame_id)
                && self.pending_parity.len() >= MAX_PENDING_PARITY_FRAMES
            {
                if let Some(lowest_pending) = self.lowest_pending_parity_id() {
                    self.pending_parity.remove(&lowest_pending);
                }
            }
            let group_map = self.pending_parity.entry(hdr.frame_id).or_default();
            if group_map.len() < MAX_FRAGMENTS_PER_FRAME as usize {
                group_map.entry(hdr.fec_group_id).or_insert_with(|| parity.to_vec());
            }
            return (None, false);
        };

        if slot.parity_by_group.len() < MAX_FRAGMENTS_PER_FRAME as usize {
            slot.parity_by_group
                .entry(hdr.fec_group_id)
                .or_insert_with(|| parity.to_vec());
        }
        self.fec_repairs += slot.try_recover();
        if slot.is_complete() {
            return self.finish_frame(hdr.frame_id, false, now_ms);
        }
        (None, false)
    }

    fn finish_frame(&mut self, frame_id: u32, prior_pli: bool, now_ms: u64) -> (Option<AssembledFrame>, bool) {
        let mut request_pli = prior_pli;
        let stale_ids: Vec<u32> = self
            .in_flight
            .keys()
            .copied()
            .filter(|&id| cmp_frame_id(id, frame_id) == Ordering::Less)
            .collect();
        for id in stale_ids {
            self.in_flight.remove(&id);
            self.pending_parity.remove(&id);
            self.dropped_frames += 1;
            self.awaiting_keyframe = true;
            request_pli |= self.maybe_emit_pli(now_ms);
        }

        let Some(slot) = self.in_flight.remove(&frame_id) else {
            return (None, request_pli);
        };
        let is_keyframe = (slot.flags & FLAG_KEYFRAME) != 0;
        let is_config = (slot.flags & FLAG_CONFIG_SPS_PPS) != 0;

        if self.awaiting_keyframe && !is_keyframe && !is_config {
            self.dropped_frames += 1;
            self.advance_last_emitted(frame_id);
            request_pli |= self.maybe_emit_pli(now_ms);
            return (None, request_pli);
        }

        if is_keyframe {
            self.awaiting_keyframe = false;
        }
        self.advance_last_emitted(frame_id);
        let frame = AssembledFrame {
            frame_id,
            timestamp_us: slot.timestamp_us,
            flags: slot.flags,
            recovered_via_fec: slot.recovered_via_fec,
            data: slot.assemble(),
        };
        (Some(frame), request_pli)
    }

    fn advance_last_emitted(&mut self, frame_id: u32) {
        let should_update = match self.last_emitted_frame_id {
            None => true,
            Some(prev) => cmp_frame_id(frame_id, prev) == Ordering::Greater,
        };
        if should_update {
            self.last_emitted_frame_id = Some(frame_id);
        }
        if let Some(threshold) = self.last_emitted_frame_id {
            let stale_parity: Vec<u32> = self
                .pending_parity
                .keys()
                .copied()
                .filter(|&id| cmp_frame_id(id, threshold) != Ordering::Greater)
                .collect();
            for id in stale_parity {
                self.pending_parity.remove(&id);
            }
        }
    }

    fn lowest_in_flight_id(&self) -> Option<u32> {
        self.in_flight
            .keys()
            .copied()
            .min_by(|&a, &b| cmp_frame_id(a, b))
    }

    fn lowest_pending_parity_id(&self) -> Option<u32> {
        self.pending_parity
            .keys()
            .copied()
            .min_by(|&a, &b| cmp_frame_id(a, b))
    }

    fn maybe_emit_pli(&mut self, now_ms: u64) -> bool {
        let allowed = match self.last_pli_ms {
            None => true,
            Some(prev) => now_ms.saturating_sub(prev) >= PLI_COOLDOWN_MS,
        };
        if allowed {
            self.last_pli_ms = Some(now_ms);
            self.pli_emitted += 1;
        }
        allowed
    }
}
