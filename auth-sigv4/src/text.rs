// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Short text built on the stack. The canonical URI and query, the date stamps, the signed-header
//! names, the canonical request and the `Authorization` value of one signature are each a few
//! dozen to a few hundred bytes: [`Text`] holds its first `N` bytes inline (no heap) and moves to
//! the SDK's wiping buffer only for an unusually long one. Any of it can carry a credential (a
//! query, a session token, the secret a day key is derived from), so every byte it held is wiped:
//! when the text ends, when a tail is cut, and when it leaves the inline room for the heap.

use std::fmt;
use std::ops::Deref;

use busbar_plugin_sdk::secure::SecureVec;

/// Text whose first `N` bytes are held inline; always valid UTF-8.
pub(crate) struct Text<const N: usize> {
    inline: [u8; N],
    /// The bytes written inline; zero once the text has moved to `spill`.
    used: usize,
    /// The whole text once it outgrew `inline` (it grows by copy-and-wipe and wipes on drop);
    /// allocates nothing before.
    spill: SecureVec,
}

/// A date stamp (`YYYYMMDD`, `YYYYMMDDTHHMMSSZ`): never spills.
pub(crate) type Stamp = Text<32>;
/// A canonical URI or query, a signed-header list, a day key's seed: spills past 256 bytes.
pub(crate) type Page = Text<256>;
/// An `Authorization` value, a string to sign, a log line: spills past 512 bytes.
pub(crate) type Wide = Text<512>;
/// A canonical request: spills past 1 KiB.
pub(crate) type Canon = Text<1024>;

/// Zero `bytes`; `black_box` keeps the stores from being elided as dead (the fleet bans
/// `Zeroize::zeroize`, and core offers no public slice wipe yet).
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    std::hint::black_box(bytes);
}

impl<const N: usize> Text<N> {
    /// Number of bytes that fit without allocating a spill buffer.
    pub(crate) const INLINE_CAPACITY: usize = N;

    /// Empty text.
    pub(crate) fn new() -> Self {
        Self {
            inline: [0; N],
            used: 0,
            spill: SecureVec::new(),
        }
    }

    /// The text's bytes, wherever they are held.
    fn bytes(&self) -> &[u8] {
        if self.spill.is_empty() {
            &self.inline[..self.used]
        } else {
            self.spill.as_slice()
        }
    }

    /// The text.
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(self.bytes()).unwrap_or_default()
    }

    /// The text's length in bytes, read without the UTF-8 check a `str` deref makes.
    pub(crate) fn byte_len(&self) -> usize {
        self.bytes().len()
    }

    /// The offset, from `from`, of the last `byte` at or after `from`: a scan back from the end
    /// that stops at the first match, with no UTF-8 check of the text before it.
    pub(crate) fn rfind_byte(&self, from: usize, byte: u8) -> Option<usize> {
        self.bytes().get(from..)?.iter().rposition(|&b| b == byte)
    }

    /// Append `more`, the bytes of whole characters.
    fn extend(&mut self, more: &[u8]) {
        if self.spill.is_empty() {
            let end = self.used + more.len();
            if let Some(room) = self.inline.get_mut(self.used..end) {
                room.copy_from_slice(more);
                self.used = end;
                return;
            }
            // Outgrown: the text moves to the heap, and no copy of it stays inline.
            self.spill.extend_from_slice(&self.inline[..self.used]);
            wipe(&mut self.inline[..self.used]);
            self.used = 0;
        }
        self.spill.extend_from_slice(more);
    }

    /// Append `c`.
    pub(crate) fn push(&mut self, c: char) {
        self.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
    }

    /// Append `s`.
    pub(crate) fn push_str(&mut self, s: &str) {
        self.extend(s.as_bytes());
    }

    /// Append `s` lowercased (a byte fold in place when `s` is ASCII).
    pub(crate) fn push_lower(&mut self, s: &str) {
        if s.is_ascii() {
            let from = self.bytes().len();
            self.push_str(s);
            let written = if self.spill.is_empty() {
                &mut self.inline[from..self.used]
            } else {
                &mut self.spill[from..]
            };
            written.make_ascii_lowercase();
        } else {
            for lower in s.chars().flat_map(char::to_lowercase) {
                self.push(lower);
            }
        }
    }

    /// Append `s` with its ASCII spaces trimmed and every interior run of them collapsed to one.
    pub(crate) fn push_spaced(&mut self, s: &str) {
        let mut words = s.split(' ').filter(|word| !word.is_empty());
        if let Some(first) = words.next() {
            self.push_str(first);
        }
        for word in words {
            self.push(' ');
            self.push_str(word);
        }
    }

    /// Keep the first `len` bytes; the cut tail is wiped.
    pub(crate) fn truncate(&mut self, len: usize) {
        if self.spill.is_empty() {
            let kept = self.used.min(len);
            wipe(&mut self.inline[kept..self.used]);
            self.used = kept;
        } else {
            self.spill.truncate(len);
        }
    }
}

impl<const N: usize> Deref for Text<N> {
    type Target = str;

    fn deref(&self) -> &str {
        self.as_str()
    }
}

impl<const N: usize> fmt::Write for Text<N> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.push_str(s);
        Ok(())
    }
}

impl<const N: usize> Drop for Text<N> {
    fn drop(&mut self) {
        wipe(&mut self.inline[..self.used]);
    }
}

impl<const N: usize> fmt::Display for Text<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self)
    }
}

#[cfg(test)]
#[path = "tests/text_tests.rs"]
mod tests;
