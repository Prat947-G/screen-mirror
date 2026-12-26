use std::ptr::write_volatile;
use std::sync::atomic::{compiler_fence, Ordering};

use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};

pub const AEAD_NONCE_PREFIX_BYTES: usize = 8;
pub const AEAD_TAG_BYTES: usize = 16;
pub const AEAD_OVERHEAD: usize = AEAD_NONCE_PREFIX_BYTES + AEAD_TAG_BYTES;
pub const MAX_UDP_DATAGRAM: usize = 1280;

#[inline]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// 64-packet sliding anti-replay window (RFC 6479 style).
#[derive(Default)]
pub struct ReplayWindow {
    highest: u64,
    bitmap: u64,
}

impl ReplayWindow {
    pub fn check_candidate(&self, nonce: u64) -> bool {
        if nonce == 0 {
            return false;
        }
        if nonce > self.highest {
            return true;
        }
        let diff = self.highest - nonce;
        if diff >= 64 {
            return false;
        }
        (self.bitmap & (1u64 << diff)) == 0
    }

    pub fn commit(&mut self, nonce: u64) {
        if nonce == 0 {
            return;
        }
        if nonce > self.highest {
            let shift = nonce - self.highest;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = nonce;
        } else {
            let diff = self.highest - nonce;
            if diff < 64 {
                self.bitmap |= 1u64 << diff;
            }
        }
    }
}

/// Bidirectional AEAD session with separate TX and RX 256-bit keys and
/// 4-byte `[dir_1B | epoch_3B]` nonce prefixes so `(key, nonce)` is never reused
/// across directions or restarts.
pub struct AeadSession {
    tx_cipher: ChaCha20Poly1305,
    rx_cipher: ChaCha20Poly1305,
    tx_prefix: [u8; 4],
    rx_prefix: [u8; 4],
    tx_counter: u64,
    rx_replay: ReplayWindow,
}

impl Drop for AeadSession {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.tx_prefix);
        zeroize_bytes(&mut self.rx_prefix);
        self.tx_counter = 0;
    }
}

impl AeadSession {
    pub fn new(
        tx_key: &[u8; 32],
        rx_key: &[u8; 32],
        tx_prefix: [u8; 4],
        rx_prefix: [u8; 4],
    ) -> Self {
        Self {
            tx_cipher: ChaCha20Poly1305::new(tx_key.into()),
            rx_cipher: ChaCha20Poly1305::new(rx_key.into()),
            tx_prefix,
            rx_prefix,
            tx_counter: 0,
            rx_replay: ReplayWindow::default(),
        }
    }

    #[inline]
    fn expand_nonce(prefix: &[u8; 4], counter: u64) -> Nonce {
        let mut n = [0u8; 12];
        n[0..4].copy_from_slice(prefix);
        n[4..12].copy_from_slice(&counter.to_be_bytes());
        *Nonce::from_slice(&n)
    }

    #[inline]
    fn build_aad(prefix: &[u8; 4], counter_bytes: &[u8; 8]) -> [u8; 12] {
        let mut aad = [0u8; 12];
        aad[0..4].copy_from_slice(prefix);
        aad[4..12].copy_from_slice(counter_bytes);
        aad
    }

    /// Seals plaintext into `[8-byte counter][ciphertext + 16-byte tag]` bounded by 1280 bytes.
    pub fn seal(&mut self, plaintext: &[u8]) -> Option<Vec<u8>> {
        if plaintext.len() + AEAD_OVERHEAD > MAX_UDP_DATAGRAM {
            return None;
        }
        self.tx_counter = self.tx_counter.checked_add(1)?;
        let counter_bytes = self.tx_counter.to_be_bytes();
        let nonce = Self::expand_nonce(&self.tx_prefix, self.tx_counter);
        let aad = Self::build_aad(&self.tx_prefix, &counter_bytes);

        let ciphertext = self
            .tx_cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .ok()?;

        let mut out = Vec::with_capacity(AEAD_NONCE_PREFIX_BYTES + ciphertext.len());
        out.extend_from_slice(&counter_bytes);
        out.extend_from_slice(&ciphertext);
        Some(out)
    }

    /// Seals plaintext already written at `buf[AEAD_NONCE_PREFIX_BYTES .. AEAD_NONCE_PREFIX_BYTES + plaintext_len]`
    /// in-place without allocating, returning the total datagram byte length.
    pub fn seal_in_place(
        &mut self,
        buf: &mut [u8; MAX_UDP_DATAGRAM],
        plaintext_len: usize,
    ) -> Option<usize> {
        if plaintext_len + AEAD_OVERHEAD > MAX_UDP_DATAGRAM {
            return None;
        }
        self.tx_counter = self.tx_counter.checked_add(1)?;
        let counter_bytes = self.tx_counter.to_be_bytes();
        let nonce = Self::expand_nonce(&self.tx_prefix, self.tx_counter);
        let aad = Self::build_aad(&self.tx_prefix, &counter_bytes);

        let pt_end = AEAD_NONCE_PREFIX_BYTES + plaintext_len;
        let tag = self
            .tx_cipher
            .encrypt_in_place_detached(&nonce, &aad, &mut buf[AEAD_NONCE_PREFIX_BYTES..pt_end])
            .ok()?;

        buf[..AEAD_NONCE_PREFIX_BYTES].copy_from_slice(&counter_bytes);
        buf[pt_end..pt_end + AEAD_TAG_BYTES].copy_from_slice(&tag[..]);
        Some(pt_end + AEAD_TAG_BYTES)
    }

    /// Opens an authenticated datagram and updates the anti-replay window ONLY after AEAD succeeds.
    pub fn open(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        if datagram.len() <= AEAD_OVERHEAD || datagram.len() > MAX_UDP_DATAGRAM {
            return None;
        }
        let mut counter_bytes = [0u8; 8];
        counter_bytes.copy_from_slice(&datagram[..8]);
        let counter = u64::from_be_bytes(counter_bytes);

        if !self.rx_replay.check_candidate(counter) {
            return None;
        }

        let nonce = Self::expand_nonce(&self.rx_prefix, counter);
        let aad = Self::build_aad(&self.rx_prefix, &counter_bytes);
        let plaintext = self
            .rx_cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &datagram[8..],
                    aad: &aad,
                },
            )
            .ok()?;

        self.rx_replay.commit(counter);
        Some(plaintext)
    }
}
