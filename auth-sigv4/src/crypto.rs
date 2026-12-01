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

/// The reference implementation the unit tests run the recipe over: `ring`, and a log that keeps
/// its lines.
#[cfg(test)]
pub(crate) mod reference {
    use std::cell::RefCell;

    use super::{CryptoErr, Env, Key32};

    std::thread_local! {
        /// (level, text), in order, of the lines logged on this thread.
        static LINES: RefCell<Vec<(u32, String)>> = const { RefCell::new(Vec::new()) };
    }

    /// The lines logged on this thread since the last call, emptied.
    pub(crate) fn take_lines() -> Vec<(u32, String)> {
        LINES.with(|lines| std::mem::take(&mut *lines.borrow_mut()))
    }

    /// `ring`-backed crypto; every log line is kept in this thread's [`take_lines`].
    #[derive(Default)]
    pub(crate) struct Reference;

    impl Env for Reference {
        fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr> {
            let d = ring::digest::digest(&ring::digest::SHA256, data);
            let mut out = [0_u8; 32];
            out.copy_from_slice(d.as_ref());
            Ok(out)
        }

        fn sha256_into(&self, data: &[u8], out: &mut Key32) -> Result<(), CryptoErr> {
            out.fill_from(ring::digest::digest(&ring::digest::SHA256, data).as_ref())
        }

        fn hmac_sha256(&self, key: &[u8], data: &[u8], out: &mut Key32) -> Result<(), CryptoErr> {
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
            let tag = ring::hmac::sign(&key, data);
            out.fill_from(tag.as_ref())
        }

        fn note(&self, level: u32, msg: &str) {
            LINES.with(|lines| lines.borrow_mut().push((level, msg.to_string())));
        }
    }
}
