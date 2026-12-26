pub const MAX_PAYLOAD_BYTES: usize = 1226;
pub const MAX_GROUP_SIZE: usize = 255;
pub const MAX_PARITY_BYTES: usize = MAX_PAYLOAD_BYTES + 2;

/// Encodes XOR parity across `group` packets (1..255) with a 2-byte big-endian length prefix
/// so shorter tail fragments recover with their exact byte length.
pub fn encode_parity(group: &[&[u8]]) -> Option<Vec<u8>> {
    if group.is_empty() || group.len() > MAX_GROUP_SIZE {
        return None;
    }
    let max_len = group.iter().map(|p| p.len()).max().unwrap_or(0);
    if max_len > MAX_PAYLOAD_BYTES {
        return None;
    }

    let mut parity = vec![0u8; 2 + max_len];
    for pkt in group {
        let len = pkt.len() as u16;
        let len_be = len.to_be_bytes();
        parity[0] ^= len_be[0];
        parity[1] ^= len_be[1];
        for (i, &b) in pkt.iter().enumerate() {
            parity[2 + i] ^= b;
        }
    }
    Some(parity)
}

/// Recovers a single missing packet from `slots` (1..255 slots, exactly one `None`) using `parity`.
pub fn recover_single(slots: &[Option<&[u8]>], parity: &[u8]) -> Option<(usize, Vec<u8>)> {
    if slots.is_empty()
        || slots.len() > MAX_GROUP_SIZE
        || parity.len() < 2
        || parity.len() > MAX_PARITY_BYTES
    {
        return None;
    }
    let mut missing_idx: Option<usize> = None;
    for (idx, slot) in slots.iter().enumerate() {
        match slot {
            None => {
                if missing_idx.is_some() {
                    return None; // >1 packet missing in group
                }
                missing_idx = Some(idx);
            }
            Some(pkt) => {
                if pkt.len() > MAX_PAYLOAD_BYTES {
                    return None;
                }
            }
        }
    }
    let target_idx = missing_idx?;

    let mut acc = parity.to_vec();
    for (idx, slot) in slots.iter().enumerate() {
        if idx == target_idx {
            continue;
        }
        let pkt = (*slot)?;
        if 2 + pkt.len() > acc.len() {
            return None;
        }
        let len_be = (pkt.len() as u16).to_be_bytes();
        acc[0] ^= len_be[0];
        acc[1] ^= len_be[1];
        for (i, &b) in pkt.iter().enumerate() {
            acc[2 + i] ^= b;
        }
    }

    let recovered_len = u16::from_be_bytes([acc[0], acc[1]]) as usize;
    if 2 + recovered_len > acc.len() || recovered_len > MAX_PAYLOAD_BYTES {
        return None;
    }
    Some((target_idx, acc[2..2 + recovered_len].to_vec()))
}
