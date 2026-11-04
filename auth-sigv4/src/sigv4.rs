// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SigV4 URI, query, timestamp canonicalization, and hex digest formatting.

use std::{cmp::Ordering, collections::BTreeSet, fmt::Write as _};

use busbar_plugin_sdk::date;

use crate::text::{Page, Stamp};

pub(crate) const SECS_PER_DAY: u64 = 86_400;
pub(crate) const SECS_PER_HOUR: u64 = 3_600;

/// SigV4 algorithm token used in `Authorization` headers and strings to sign.
pub const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// Terminating credential scope component.
pub const SIGNATURE_TERMINATION: &str = "aws4_request";

/// Lowercase hex SHA-256 of `data` using the test reference implementation.
#[cfg(test)]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = crate::crypto::Env::sha256(&crate::crypto::reference::Reference, data)
        .expect("the reference digests");
    Hex64::of(&digest).as_str().to_owned()
}

pub(crate) struct Hex64([u8; 64]);

impl Hex64 {
    pub(crate) fn of(bytes: &[u8; 32]) -> Self {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0_u8; 64];
        for (pair, &b) in out.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
            *pair = [DIGITS[usize::from(b >> 4)], DIGITS[usize::from(b & 0x0f)]];
        }
        Hex64(out)
    }

    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

fn unreserved(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~')
}

fn encoded(b: u8, keep_slash: bool) -> ([u8; 3], usize) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    if unreserved(b) || (keep_slash && b == b'/') {
        ([b, 0, 0], 1)
    } else {
        (
            [b'%', HEX[usize::from(b >> 4)], HEX[usize::from(b & 0x0f)]],
            3,
        )
    }
}

fn push_encoded(out: &mut Page, b: u8, keep_slash: bool) {
    let (bytes, len) = encoded(b, keep_slash);
    for &byte in &bytes[..len] {
        out.push(char::from(byte));
    }
}

fn push_uri_encoded_path(out: &mut Page, path: &str) {
    // Runs of unreserved/slash bytes always begin and end on ASCII boundaries, so slicing is valid UTF-8.
    let mut kept = 0;
    for (at, &b) in path.as_bytes().iter().enumerate() {
        if !unreserved(b) && b != b'/' {
            out.push_str(path.get(kept..at).unwrap_or_default());
            push_encoded(out, b, true);
            kept = at + 1;
        }
    }
    out.push_str(path.get(kept..).unwrap_or_default());
}

/// Exact AWS S3 signing names with `disableDoubleEncoding` (single-encoded, unnormalized URI).
/// Must stay an exact list, never a prefix (`s3control` uses standard double-encoding).
const SINGLE_ENCODED_SERVICES: [&str; 4] = ["s3", "s3-outposts", "s3-object-lambda", "s3express"];

/// Appends the canonical URI for `service`: single-encoded without normalization for
/// [`SINGLE_ENCODED_SERVICES`], normalized and double-encoded for all other AWS services.
pub(crate) fn push_canonical_uri(out: &mut Page, path: &str, service: &str) {
    if SINGLE_ENCODED_SERVICES.contains(&service) {
        push_path_once(out, path);
    } else {
        push_normalized_encoded_path(out, path);
    }
}

/// Normalizes dot-segments and empty segments per AWS SigV4 while encoding each kept segment
/// in one pass (safe because encoded segments never contain `/`).
fn push_normalized_encoded_path(out: &mut Page, path: &str) {
    let base = out.byte_len();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if let Some(slash) = out.rfind_byte(base, b'/') {
                    out.truncate(base + slash);
                }
            }
            s => {
                out.push('/');
                push_uri_encoded_path(out, s);
            }
        }
    }
    let trailing = path.ends_with('/');
    if out.byte_len() == base || trailing {
        out.push('/');
    }
}

/// Single-encoded S3 canonical URI: decodes `%XX` once and re-encodes (keeping escaped `%2F` escaped).
fn push_path_once(out: &mut Page, path: &str) {
    let b = path.as_bytes();
    // As in `push_uri_encoded_path`, a run of unchanged bytes is ASCII, so slicing it is valid UTF-8.
    let mut kept = 0;
    let mut i = 0;
    while i < b.len() {
        let (byte, width) = match escaped_byte(b, i) {
            Some(byte) => (byte, 3),
            None if unreserved(b[i]) || b[i] == b'/' => {
                i += 1;
                continue;
            }
            None => (b[i], 1),
        };
        out.push_str(path.get(kept..i).unwrap_or_default());
        push_encoded(out, byte, false);
        i += width;
        kept = i;
    }
    out.push_str(path.get(kept..).unwrap_or_default());
}

/// Decodes `%XX` at `b[i]`; a `%` not followed by two hex digits is treated as a literal `%`.
fn escaped_byte(b: &[u8], i: usize) -> Option<u8> {
    let &[b'%', high, low] = b.get(i..i + 3)? else {
        return None;
    };
    let digit = |hex: u8| char::from(hex).to_digit(16);
    u8::try_from(digit(high)? * 16 + digit(low)?).ok()
}

/// Streams canonical SigV4 query bytes: decodes `%XX` once and re-encodes outside RFC 3986 unreserved.
fn canonical_query_bytes(raw: &str) -> impl Iterator<Item = u8> + '_ {
    let b = raw.as_bytes();
    let mut i = 0;
    std::iter::from_fn(move || {
        let first = *b.get(i)?;
        match escaped_byte(b, i) {
            Some(byte) => {
                i += 3;
                Some(byte)
            }
            None => {
                i += 1;
                Some(first)
            }
        }
    })
    .flat_map(|byte| {
        let (bytes, len) = encoded(byte, false);
        bytes.into_iter().take(len)
    })
}

fn push_canonical_query_component(out: &mut Page, raw: &str) {
    for byte in canonical_query_bytes(raw) {
        out.push(char::from(byte));
    }
}

fn compare_query_components(a: &str, b: &str, both_literal: bool) -> Ordering {
    if both_literal {
        a.as_bytes().cmp(b.as_bytes())
    } else {
        canonical_query_bytes(a).cmp(canonical_query_bytes(b))
    }
}

struct QueryPair<'a> {
    name: &'a str,
    value: &'a str,
    name_literal: bool,
    value_literal: bool,
    position: usize,
}

impl Ord for QueryPair<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        compare_query_components(
            self.name,
            other.name,
            self.name_literal && other.name_literal,
        )
        .then_with(|| {
            compare_query_components(
                self.value,
                other.value,
                self.value_literal && other.value_literal,
            )
        })
        .then(self.position.cmp(&other.position))
    }
}

impl PartialOrd for QueryPair<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for QueryPair<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for QueryPair<'_> {}

/// Appends the SigV4 canonical query string (pairs sorted by encoded name then value, preserving duplicates via `position`).
pub(crate) fn push_canonical_query(out: &mut Page, query: Option<&str>) {
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return;
    };
    let mut pairs = BTreeSet::new();
    for (position, pair) in q.split('&').filter(|p| !p.is_empty()).enumerate() {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        pairs.insert(QueryPair {
            name,
            value,
            name_literal: name.bytes().all(unreserved),
            value_literal: value.bytes().all(unreserved),
            position,
        });
    }
    for (i, pair) in pairs.into_iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        if pair.name_literal {
            out.push_str(pair.name);
        } else {
            push_canonical_query_component(out, pair.name);
        }
        out.push('=');
        if pair.value_literal {
            out.push_str(pair.value);
        } else {
            push_canonical_query_component(out, pair.value);
        }
    }
}

/// Formats Unix seconds as UTC `(YYYYMMDDTHHMMSSZ, YYYYMMDD)`.
pub(crate) fn amz_stamps(epoch_secs: u64) -> (Stamp, Stamp) {
    let days = (epoch_secs / SECS_PER_DAY) as i64;
    let sod = epoch_secs % SECS_PER_DAY;
    let (h, mi, s) = (sod / SECS_PER_HOUR, (sod % SECS_PER_HOUR) / 60, sod % 60);

    let (year, month, day) = date::civil_from_days(days);

    let mut amzdate = Stamp::new();
    let mut datestamp = Stamp::new();
    let _ = write!(datestamp, "{year:04}{month:02}{day:02}");
    let _ = write!(amzdate, "{year:04}{month:02}{day:02}T{h:02}{mi:02}{s:02}Z");
    (amzdate, datestamp)
}

#[cfg(test)]
pub(crate) fn uri_encode_path(path: &str) -> String {
    let mut out = Page::new();
    push_uri_encoded_path(&mut out, path);
    out.to_string()
}

#[cfg(test)]
pub(crate) fn canonical_uri(path: &str, service: &str) -> String {
    let mut out = Page::new();
    push_canonical_uri(&mut out, path, service);
    out.to_string()
}

#[cfg(test)]
pub(crate) fn canonical_query(query: Option<&str>) -> String {
    let mut out = Page::new();
    push_canonical_query(&mut out, query);
    out.to_string()
}

#[cfg(test)]
pub(crate) fn format_amz_time(epoch_secs: u64) -> (String, String) {
    let (amzdate, datestamp) = amz_stamps(epoch_secs);
    (amzdate.to_string(), datestamp.to_string())
}

#[cfg(test)]
#[path = "tests/sigv4_tests.rs"]
mod tests;
