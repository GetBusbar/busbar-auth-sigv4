// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The seam between the SigV4 recipe and the host: every digest and HMAC a signature needs goes
//! through the host's crypto (`Host::digest`, `Host::hmac`, IF §5.1), and every log line through
//! `Host::log`. The recipe is written over [`Env`] so its unit tests can run over a
//! reference implementation (`ring`) with no host.
//!
//! Key material is held in values that wipe themselves on drop: a stack array ([`Key32`]) or a
//! heap buffer ([`Wiped`]).

use busbar_plugin_abi::host::{CryptoErr, Digest, Hash, Host, HostExt};

/// A 32-byte HMAC result (a day key, a signature's raw bytes), wiped on drop.
pub(crate) struct Key32([u8; 32]);

impl Key32 {
    /// The bytes.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for Key32 {
    fn drop(&mut self) {
        // `black_box` keeps the stores from being elided as dead.
        self.0.fill(0);
        std::hint::black_box(&mut self.0);
    }
}

/// Bytes that may be credential material (a derivation seed, a copied credential, a field that
/// carries a session token), wiped on drop.
pub(crate) struct Wiped(pub(crate) Vec<u8>);

impl Drop for Wiped {
    fn drop(&mut self) {
        let bytes = self.0.as_mut_slice();
        bytes.fill(0);
        std::hint::black_box(bytes);
    }
}

/// What the recipe needs from its host: SHA-256, HMAC-SHA-256 and a log line.
pub(crate) trait Env {
    /// SHA-256 of `data`.
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr>;
    /// HMAC-SHA-256 of `data` under `key`.
    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<Key32, CryptoErr>;
    /// One log line at `level` (`host::level`).
    fn note(&self, level: u32, msg: &str);
}

/// A host digest of exactly 32 bytes; any other length is a host bug (`Rng`, as the SDK reads it).
fn array32(d: &Digest) -> Result<[u8; 32], CryptoErr> {
    <[u8; 32]>::try_from(d.as_slice()).map_err(|_| CryptoErr::Rng)
}

impl Env for Host {
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], CryptoErr> {
        array32(&HostExt::digest(self, Hash::Sha256, data)?)
    }

    fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<Key32, CryptoErr> {
        Ok(Key32(array32(&HostExt::hmac(
            self,
            Hash::Sha256,
            key,
            data,
        )?)?))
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

        fn hmac_sha256(&self, key: &[u8], data: &[u8]) -> Result<Key32, CryptoErr> {
            let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
            let tag = ring::hmac::sign(&key, data);
            let mut out = [0_u8; 32];
            out.copy_from_slice(tag.as_ref());
            Ok(Key32(out))
        }

        fn note(&self, level: u32, msg: &str) {
            LINES.with(|lines| lines.borrow_mut().push((level, msg.to_string())));
        }
    }
}
