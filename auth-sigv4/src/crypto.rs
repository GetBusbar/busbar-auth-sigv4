// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The seam between the SigV4 recipe and the host: every digest and HMAC a signature needs goes
//! through the host's crypto (`HostExt::digest_into`, `HostExt::hmac_into`, IF §5.1), and every log line
//! through `Host::log`. The recipe is written over [`Env`] so its unit tests can run over a
//! reference implementation (`ring`) with no host.
//!
//! Key material is held in values that wipe themselves on drop: a stack array ([`Key32`]) or a
//! heap buffer ([`busbar_plugin_sdk::secure::SecureVec`]). An HMAC is written once, in place, into the
//! caller's [`Key32`] (DIGEST-INTO, INTERFACE-MOVE row 22): no function returns key material by value, so no
//! moved copy of a key is left behind unwiped.

use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt};

/// A 32-byte HMAC result (a day key, a signature's raw bytes), wiped on drop. Filled in place by
/// [`Env::hmac_sha256`]; never returned by value.
pub(crate) struct Key32([u8; 32]);

impl Key32 {
    /// No key yet (all zero): the holder a caller hands to [`Env::hmac_sha256`] to be filled.
    pub(crate) const fn empty() -> Self {
        Self([0; 32])
    }

    /// Copies `other` into this key in place (both are wiped on drop).
    pub(crate) fn copy_from(&mut self, other: &Self) {
        self.0.copy_from_slice(&other.0);
    }

    /// The bytes.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Fills this key from `bytes` in place. Anything but 32 bytes is a host bug (`Rng`, as the SDK reads it)
    /// and leaves the key zeroed.
    fn fill_from(&mut self, bytes: &[u8]) -> Result<(), CryptoErr> {
        if bytes.len() != self.0.len() {
            self.0.fill(0);
            return Err(CryptoErr::Rng);
        }
        self.0.copy_from_slice(bytes);
        Ok(())
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        // `black_box` keeps the stores from being elided as dead.
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
    }
}

/// What the recipe needs from its host: SHA-256, HMAC-SHA-256 and a log line.
pub(crate) trait Env {
    /// SHA-256 of `data` (public data: a request or payload hash, never key material).
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr>;
    /// SHA-256 of secret `data` (a secret's fingerprint), written in place into `out` as an HMAC
    /// is: never returned by value, so no moved copy is left behind. On Err `out` is zeroed.
    fn sha256_into(&self, data: &[u8], out: &mut Key32) -> Result<(), CryptoErr>;
    /// HMAC-SHA-256 of `data` under `key`, written in place into `out`. On Err `out` is zeroed.
    fn hmac_sha256(&self, key: &[u8], data: &[u8], out: &mut Key32) -> Result<(), CryptoErr>;
    /// One log line at `level` (`host::level`).
    fn note(&self, level: u32, msg: &str);
}

impl<H: HostExt> Env for H {
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr> {
        let mut d = Digest::empty();
        HostExt::digest_into(self, Hash::Sha256, data, &mut d)?;
        <[u8; 32]>::try_from(d.as_slice()).map_err(|_| CryptoErr::Rng)
    }

    fn sha256_into(&self, data: &[u8], out: &mut Key32) -> Result<(), CryptoErr> {
        out.0.fill(0);
        // The host writes the digest into `d`, which is wiped on drop on every path, `?` included.
        let mut d = Digest::empty();
        HostExt::digest_into(self, Hash::Sha256, data, &mut d)?;
        out.fill_from(d.as_slice())
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8], out: &mut Key32) -> Result<(), CryptoErr> {
        out.0.fill(0);
        // The host writes the MAC into `d`, which is wiped on drop on every path, `?` included.
        let mut d = Digest::empty();
        HostExt::hmac_into(self, Hash::Sha256, key, data, &mut d)?;
        out.fill_from(d.as_slice())
    }

    fn note(&self, level: u32, msg: &str) {
        HostExt::log(self, level, msg);
    }
}

/// The reference implementation the unit tests run the recipe over: pure-std FIPS 180-4 SHA-256 and
/// RFC 2104 HMAC-SHA-256 (tests only, zero crypto crate dependency), and a log that keeps its lines.
#[cfg(test)]
pub(crate) mod reference {
    use std::cell::RefCell;

    use super::{CryptoErr, Env, Key32};

    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0_u32; 64];
        for (word, &chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (k, wi) in K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(add);
        }
    }

    pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
        let mut state: [u32; 8] = [
            0x6a09_e667,
            0xbb67_ae85,
            0x3c6e_f372,
            0xa54f_f53a,
            0x510e_527f,
            0x9b05_688c,
            0x1f83_d9ab,
            0x5be0_cd19,
        ];
        let mut block = [0_u8; 64];
        let mut filled = 0_usize;
        for &byte in data {
            block[filled] = byte;
            filled += 1;
            if filled == 64 {
                compress(&mut state, &block);
                filled = 0;
            }
        }
        let bits = (data.len() as u64).wrapping_mul(8);
        block[filled] = 0x80;
        filled += 1;
        if filled > 56 {
            block[filled..].fill(0);
            compress(&mut state, &block);
            filled = 0;
        }
        block[filled..56].fill(0);
        block[56..].copy_from_slice(&bits.to_be_bytes());
        compress(&mut state, &block);
        let mut out = [0_u8; 32];
        for (word, chunk) in state.iter().zip(out.as_chunks_mut::<4>().0) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        let mut k = [0_u8; 64];
        if key.len() > 64 {
            k[..32].copy_from_slice(&sha256(key));
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut inner = Vec::with_capacity(64 + data.len());
        for byte in k {
            inner.push(byte ^ 0x36);
        }
        inner.extend_from_slice(data);
        let inner_digest = sha256(&inner);
        let mut outer = [0_u8; 96];
        for (dst, byte) in outer[..64].iter_mut().zip(k) {
            *dst = byte ^ 0x5c;
        }
        outer[64..].copy_from_slice(&inner_digest);
        sha256(&outer)
    }

    std::thread_local! {
        /// (level, text), in order, of the lines logged on this thread.
        static LINES: RefCell<Vec<(u32, String)>> = const { RefCell::new(Vec::new()) };
    }

    /// The lines logged on this thread since the last call, emptied.
    pub(crate) fn take_lines() -> Vec<(u32, String)> {
        LINES.with(|lines| std::mem::take(&mut *lines.borrow_mut()))
    }

    /// Pure-std reference crypto; every log line is kept in this thread's [`take_lines`].
    #[derive(Default)]
    pub(crate) struct Reference;

    impl Env for Reference {
        fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr> {
            Ok(sha256(data))
        }

        fn sha256_into(&self, data: &[u8], out: &mut Key32) -> Result<(), CryptoErr> {
            out.fill_from(&sha256(data))
        }

        fn hmac_sha256(&self, key: &[u8], data: &[u8], out: &mut Key32) -> Result<(), CryptoErr> {
            out.fill_from(&hmac_sha256(key, data))
        }

        fn note(&self, level: u32, msg: &str) {
            LINES.with(|lines| lines.borrow_mut().push((level, msg.to_string())));
        }
    }
}
