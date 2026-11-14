// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Short text built on the stack. The canonical URI and query, the date stamps, the signed-header
//! names and the `Authorization` prefix of one signature are each a few dozen to a few hundred
//! bytes: [`Text`] holds them inline (no heap) and spills only for an unusually long one. Its
//! bytes are wiped on drop (a query can carry a credential).

use std::fmt;
use std::ops::Deref;

use smallvec::{Array, SmallVec};

/// Text with `A`'s bytes held inline; always valid UTF-8.
pub(crate) struct Text<A: Array<Item = u8>> {
    bytes: SmallVec<A>,
}

/// A date stamp (`YYYYMMDD`, `YYYYMMDDTHHMMSSZ`): never spills.
pub(crate) type Stamp = Text<[u8; 32]>;
/// A canonical URI or query, a signed-header list: spills past 256 bytes.
pub(crate) type Page = Text<[u8; 256]>;
/// Header names and values, an `Authorization` prefix: spills past 512 bytes.
pub(crate) type Wide = Text<[u8; 512]>;
/// A date or a payload hash carried in a field: spills past 64 bytes.
pub(crate) type Short = Text<[u8; 64]>;

impl<A: Array<Item = u8>> Text<A> {
    /// Empty text.
    pub(crate) fn new() -> Self {
        Self {
            bytes: SmallVec::new(),
        }
    }

    /// The text.
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.bytes).unwrap_or_default()
    }

    /// Text holding `s`.
    pub(crate) fn of(s: &str) -> Self {
        let mut text = Self::new();
        text.push_str(s);
        text
    }

    /// Append `c`.
    pub(crate) fn push(&mut self, c: char) {
        if c.is_ascii() {
            self.bytes.push(c as u8);
        } else {
            let mut utf8 = [0_u8; 4];
            self.bytes
                .extend_from_slice(c.encode_utf8(&mut utf8).as_bytes());
        }
    }

    /// Append `s`.
    pub(crate) fn push_str(&mut self, s: &str) {
        self.bytes.extend_from_slice(s.as_bytes());
    }

    /// Append `s` lowercased (a plain byte fold when `s` is ASCII).
    pub(crate) fn push_lower(&mut self, s: &str) {
        if s.is_ascii() {
            self.bytes.extend(s.bytes().map(|b| b.to_ascii_lowercase()));
        } else {
            for lower in s.chars().flat_map(char::to_lowercase) {
                self.push(lower);
            }
        }
    }

    /// Append `s` with its ASCII spaces trimmed and every interior run of them collapsed to one.
    pub(crate) fn push_spaced(&mut self, s: &str) {
        let start = self.bytes.len();
        let mut pending = false;
        for byte in s.bytes() {
            if byte == b' ' {
                pending = true;
            } else {
                if pending && self.bytes.len() > start {
                    self.bytes.push(b' ');
                }
                pending = false;
                self.bytes.push(byte);
            }
        }
    }

    /// Keep the first `len` bytes.
    pub(crate) fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
    }
}

impl<A: Array<Item = u8>> Default for Text<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Array<Item = u8>> Deref for Text<A> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<A: Array<Item = u8>> fmt::Write for Text<A> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

impl<A: Array<Item = u8>> Clone for Text<A> {
    fn clone(&self) -> Self {
        let mut copy = Self::new();
        copy.push_str(self);
        copy
    }
}

impl<A: Array<Item = u8>> Drop for Text<A> {
    fn drop(&mut self) {
        // Wipe the text before its storage is released; `black_box` keeps the stores from being
        // elided as dead (the fleet bans `Zeroize::zeroize`; core offers no public slice wipe yet).
        let bytes = self.bytes.as_mut_slice();
        bytes.fill(0);
        std::hint::black_box(bytes);
    }
}

impl<A: Array<Item = u8>> fmt::Display for Text<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self)
    }
}
