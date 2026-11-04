// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Inline-first UTF-8 scratch buffer ([`Text`]) that spills to `SecureVec` past `N` bytes.
//! Wipes inline bytes on spill, truncation, and drop because buffers may carry credentials.

use std::fmt;
use std::ops::Deref;

use busbar_plugin_sdk::secure::SecureVec;

pub(crate) struct Text<const N: usize> {
    inline: [u8; N],
    /// Bytes written inline; zero once spilled to `spill`.
    used: usize,
    spill: SecureVec,
}

pub(crate) type Stamp = Text<32>;
pub(crate) type Page = Text<256>;
pub(crate) type Wide = Text<512>;
pub(crate) type Canon = Text<1024>;

/// Zeros `bytes` with `zeroize::optimization_barrier` to prevent dead-store elimination.
fn wipe(bytes: &mut [u8]) {
    bytes.fill(0);
    zeroize::optimization_barrier(&*bytes);
}

impl<const N: usize> Text<N> {
    pub(crate) const INLINE_CAPACITY: usize = N;

    pub(crate) fn new() -> Self {
        Self {
            inline: [0; N],
            used: 0,
            spill: SecureVec::new(),
        }
    }

    /// The bytes held; unlike `str::as_bytes` through `Deref`, this does not re-validate UTF-8.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        if self.spill.is_empty() {
            &self.inline[..self.used]
        } else {
            self.spill.as_slice()
        }
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    pub(crate) fn byte_len(&self) -> usize {
        self.as_bytes().len()
    }

    /// Offset from `from` of the last `byte` at or after `from`, without re-validating UTF-8.
    pub(crate) fn rfind_byte(&self, from: usize, byte: u8) -> Option<usize> {
        self.as_bytes()
            .get(from..)?
            .iter()
            .rposition(|&b| b == byte)
    }

    fn extend(&mut self, more: &[u8]) {
        if self.spill.is_empty() {
            let end = self.used + more.len();
            if let Some(room) = self.inline.get_mut(self.used..end) {
                room.copy_from_slice(more);
                self.used = end;
                return;
            }
            // Wipe inline copy when spilling to heap.
            self.spill.extend_from_slice(&self.inline[..self.used]);
            wipe(&mut self.inline[..self.used]);
            self.used = 0;
        }
        self.spill.extend_from_slice(more);
    }

    pub(crate) fn push(&mut self, c: char) {
        self.extend(c.encode_utf8(&mut [0; 4]).as_bytes());
    }

    pub(crate) fn push_str(&mut self, s: &str) {
        self.extend(s.as_bytes());
    }

    pub(crate) fn push_lower(&mut self, s: &str) {
        if s.is_ascii() {
            let from = self.as_bytes().len();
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

    /// Appends `s` with leading/trailing ASCII spaces and tabs trimmed and interior runs collapsed to one space.
    pub(crate) fn push_spaced(&mut self, s: &str) {
        let mut words = s.split([' ', '\t']).filter(|word| !word.is_empty());
        if let Some(first) = words.next() {
            self.push_str(first);
        }
        for word in words {
            self.push(' ');
            self.push_str(word);
        }
    }

    /// Truncates to `len` bytes and wipes the removed tail.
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
