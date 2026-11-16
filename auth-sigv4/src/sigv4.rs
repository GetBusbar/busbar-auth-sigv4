// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Public SigV4 path, query and time canonicalization, and the hex form of a digest. The
//! credential derivation and the signatures are `recipe`'s, over the host's crypto.

use std::fmt::Write as _;

use percent_encoding::percent_decode;
use smallvec::SmallVec;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;

use crate::text::{Page, Stamp};

/// The seconds in a day: the one constant the date arithmetic and the day-key schedule share.
pub(crate) const SECS_PER_DAY: u64 = 86_400;
/// The seconds in an hour.
pub(crate) const SECS_PER_HOUR: u64 = 3_600;

/// The SigV4 algorithm token that appears in the `Authorization` header and the string-to-sign.
pub const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// The terminating scope component appended to every Credential scope and fed to the HMAC chain.
pub const SIGNATURE_TERMINATION: &str = "aws4_request";

/// Lowercase hex SHA-256 of `data`, through the reference crypto.
#[cfg(test)]
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = crate::crypto::Env::sha256(&crate::crypto::reference::Reference::default(), data)
        .expect("the reference digests");
    Hex64::of(&digest).as_str().to_owned()
}

/// A lowercase hex of 32 bytes (a SHA-256 or an HMAC-SHA-256), held on the stack.
pub(crate) struct Hex64([u8; 64]);

impl Hex64 {
    /// The 64 lowercase hex digits of `bytes`.
    pub(crate) fn of(bytes: &[u8; 32]) -> Self {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0_u8; 64];
        for (pair, &b) in out.chunks_exact_mut(2).zip(bytes) {
            pair[0] = DIGITS[usize::from(b >> 4)];
            pair[1] = DIGITS[usize::from(b & 0x0f)];
        }
        Hex64(out)
    }

    /// The 64 hex digits.
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

/// `x-amz-date`'s basic ISO-8601 UTC form, `YYYYMMDDTHHMMSSZ`, as the inbound check parses it.
pub(crate) const AMZ_DATE: &[BorrowedFormatItem<'static>] =
    format_description!("[year][month][day]T[hour][minute][second]Z");

/// A byte of the unreserved set (`A-Z a-z 0-9 - _ . ~`), which SigV4 keeps literal.
fn unreserved(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~')
}

/// `b` URI-encoded per SigV4, as the bytes and how many of them count: a byte of the unreserved
/// set (or `/` when `keep_slash`) as itself, every other byte as `%XX` (uppercase hex).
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

/// Append `b` URI-encoded per SigV4: a byte of the unreserved set (`A-Z a-z 0-9 - _ . ~`), or `/`
/// when `keep_slash`, as itself; every other byte as `%XX` (uppercase hex).
fn push_encoded(out: &mut Page, b: u8, keep_slash: bool) {
    let (bytes, len) = encoded(b, keep_slash);
    for &byte in &bytes[..len] {
        out.push(char::from(byte));
    }
}

/// Append SigV4 URI-encoded `path`: every byte outside the unreserved set (`A-Z a-z 0-9 - _ . ~`)
/// and `/` becomes `%XX` (uppercase hex). The inbound check derives the canonical URI with it
/// over the received path.
fn push_uri_encoded_path(out: &mut Page, path: &str) {
    for &b in path.as_bytes() {
        push_encoded(out, b, true);
    }
}

/// The S3 signing names whose canonical URI is the path encoded once, never normalized: the ones
/// the AWS S3 endpoint ruleset signs with `disableDoubleEncoding` (S3 itself, S3 on Outposts, S3
/// Object Lambda and S3 Express One Zone). An exact list, never a prefix: any other name that
/// opens with `s3` (`s3control`, say) is signed as every other service is.
const SINGLE_ENCODED_SERVICES: [&str; 4] = ["s3", "s3-outposts", "s3-object-lambda", "s3express"];

/// Append the CANONICAL URI a request scoped to `service` is signed over, from its path as sent
/// (already percent-encoded once): for an S3 signing name ([`SINGLE_ENCODED_SERVICES`]), the path
/// encoded ONCE — each `%XX` escape decoded and every byte re-encoded over the unreserved set and
/// `/` with uppercase hex (an escaped `/` stays `%2F`, a separator never a key byte), never
/// normalized; for every other service, the path as sent NORMALIZED then encoded once more
/// ([`push_normalized_encoded_path`], AWS's double encoding). The outbound signer and the inbound
/// check both derive it here.
pub(crate) fn push_canonical_uri(out: &mut Page, path: &str, service: &str) {
    if SINGLE_ENCODED_SERVICES.contains(&service) {
        push_path_once(out, path);
    } else {
        push_normalized_encoded_path(out, path);
    }
}

/// Append `path` normalized as AWS normalizes a non-S3 canonical URI, then encoded
/// ([`push_uri_encoded_path`]): empty and `.` segments dropped (so `//` collapses), each `..`
/// removing the segment before it (never above the root), the result rooted at `/` and keeping a
/// trailing `/` when the path ends in one (or in `.` / `..`). An empty path is `/`.
///
/// Each kept segment is written encoded and a `..` truncates back to the last `/` written here: an
/// encoded segment never holds a `/`, so the result is what encoding the normalized path gives.
fn push_normalized_encoded_path(out: &mut Page, path: &str) {
    let base = out.len();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if let Some(slash) = out[base..].rfind('/') {
                    out.truncate(base + slash);
                }
            }
            s => {
                out.push('/');
                push_uri_encoded_path(out, s);
            }
        }
    }
    let last = path.rsplit('/').next().unwrap_or("");
    let trailing = path.contains('/') && matches!(last, "" | "." | "..");
    if out.len() == base || trailing {
        out.push('/');
    }
}

/// Append `path` in its single-encoded canonical form: every `%XX` escape decoded (an escaped `/`
/// kept escaped) and every byte encoded over the unreserved set and `/`. Idempotent over the
/// canonical form.
fn push_path_once(out: &mut Page, path: &str) {
    let b = path.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match escaped_byte(b, i) {
            Some(byte) => {
                push_encoded(out, byte, byte != b'/');
                i += 3;
            }
            None => {
                push_encoded(out, b[i], true);
                i += 1;
            }
        }
    }
}

/// The byte a `%XX` escape at `b[i]` stands for; `None` when `b[i]` opens no escape (a `%` not
/// followed by two hex digits is a literal `%`).
fn escaped_byte(b: &[u8], i: usize) -> Option<u8> {
    let escape = b.get(i..i + 3).filter(|e| e[0] == b'%')?;
    let mut decoded = percent_decode(escape);
    match (decoded.next(), decoded.next()) {
        (Some(byte), None) => Some(byte),
        _ => None,
    }
}

/// The bytes of one query name or value in SigV4's canonical form, one at a time: its `%XX` escapes
/// decoded once (a `%` that does not open two hex digits is a literal `%`), then every byte
/// URI-encoded over the unreserved set with uppercase hex. Idempotent over the canonical form.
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

/// Append one query name or value in canonical form ([`canonical_query_bytes`]).
fn push_canonical_query_component(out: &mut Page, raw: &str) {
    for byte in canonical_query_bytes(raw) {
        out.push(char::from(byte));
    }
}

/// Append the CANONICAL QUERY STRING an outbound request is signed over, from the query as it will
/// be sent (without `?`): each `name=value` pair (a bare name has the empty value) with its name
/// and value in canonical form ([`canonical_query_bytes`]), sorted by name then value, joined with
/// `&`; nothing for none. The server recomputes it from what it receives the same way, so a
/// reserved byte sent raw (`:`, `/`), a lowercase escape or an escaped unreserved byte signs as AWS
/// checks it. The inbound check recomputes a client's canonical query with it too.
///
/// The pairs are sorted as the raw `(name, value)` slices, compared through their canonical bytes,
/// so no canonical copy of any pair is held: equal pairs encode alike, and the order of two of
/// them is immaterial.
pub(crate) fn push_canonical_query(out: &mut Page, query: Option<&str>) {
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return;
    };
    let mut pairs: SmallVec<[(&str, &str); 16]> = SmallVec::new();
    for new in q
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
    {
        // Ordered at insert, by canonical bytes of name then value.
        let at = pairs.partition_point(|a| {
            canonical_query_bytes(a.0)
                .cmp(canonical_query_bytes(new.0))
                .then_with(|| canonical_query_bytes(a.1).cmp(canonical_query_bytes(new.1)))
                != std::cmp::Ordering::Greater
        });
        pairs.insert(at, new);
    }
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        push_canonical_query_component(out, k);
        out.push('=');
        push_canonical_query_component(out, v);
    }
}

/// Convert seconds since the epoch (1970-01-01 UTC) to (amzdate `YYYYMMDDTHHMMSSZ`, datestamp
/// `YYYYMMDD`). Pure UTC, no external date crate (a public-domain civil-from-days algorithm).
pub(crate) fn amz_stamps(epoch_secs: u64) -> (Stamp, Stamp) {
    let days = (epoch_secs / SECS_PER_DAY) as i64;
    let sod = epoch_secs % SECS_PER_DAY;
    let (h, mi, s) = (sod / SECS_PER_HOUR, (sod % SECS_PER_HOUR) / 60, sod % 60);

    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };

    let mut amzdate = Stamp::new();
    let mut datestamp = Stamp::new();
    let _ = write!(datestamp, "{year:04}{month:02}{day:02}");
    let _ = write!(amzdate, "{year:04}{month:02}{day:02}T{h:02}{mi:02}{s:02}Z");
    (amzdate, datestamp)
}

/// [`push_normalized_encoded_path`] over a fresh buffer, as text: the one-pass form the signer runs.
#[cfg(test)]
fn normalize_and_encode(path: &str) -> String {
    let mut out = Page::new();
    push_normalized_encoded_path(&mut out, path);
    out.to_string()
}

/// `path` normalized as AWS normalizes a non-S3 canonical URI (the oracle [`normalize_and_encode`]
/// is pinned against): empty and `.` segments dropped (so
/// `//` collapses), each `..` removing the segment before it (never above the root), the result
/// rooted at `/` and keeping a trailing `/` when the path ends in one (or in `.` / `..`). An empty
/// path is `/`.
#[cfg(test)]
fn normalize_path(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                kept.pop();
            }
            s => kept.push(s),
        }
    }
    let last = path.rsplit('/').next().unwrap_or("");
    let trailing = path.contains('/') && matches!(last, "" | "." | "..");
    let mut out = String::with_capacity(path.len() + 1);
    for s in &kept {
        out.push('/');
        out.push_str(s);
    }
    if out.is_empty() || trailing {
        out.push('/');
    }
    out
}

/// [`push_uri_encoded_path`] over a fresh buffer, as text.
#[cfg(test)]
pub(crate) fn uri_encode_path(path: &str) -> String {
    let mut out = Page::new();
    push_uri_encoded_path(&mut out, path);
    out.to_string()
}

/// [`push_canonical_uri`] over a fresh buffer, as text.
#[cfg(test)]
pub(crate) fn canonical_uri(path: &str, service: &str) -> String {
    let mut out = Page::new();
    push_canonical_uri(&mut out, path, service);
    out.to_string()
}

/// [`push_canonical_query`] over a fresh buffer, as text.
#[cfg(test)]
pub(crate) fn canonical_query(query: Option<&str>) -> String {
    let mut out = Page::new();
    push_canonical_query(&mut out, query);
    out.to_string()
}

/// [`amz_stamps`] as text.
#[cfg(test)]
pub(crate) fn format_amz_time(epoch_secs: u64) -> (String, String) {
    let (amzdate, datestamp) = amz_stamps(epoch_secs);
    (amzdate.to_string(), datestamp.to_string())
}

#[cfg(test)]
#[path = "tests/sigv4_tests.rs"]
mod tests;
