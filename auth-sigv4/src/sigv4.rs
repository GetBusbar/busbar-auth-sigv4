// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Public SigV4 path, query and time canonicalization. Credential derivation and signatures
//! use this plugin's recipes over the SDK's sealed primitives. Test fixtures (`tests/fixtures.rs`) read signatures
//! only through its dev-only wire sink.

use std::fmt::Write as _;

use ring::digest;
use smallvec::SmallVec;

use crate::text::{Page, Stamp};

/// The seconds in a day: the one constant the date arithmetic and the day-key schedule share.
pub(crate) const SECS_PER_DAY: u64 = 86_400;
/// The seconds in an hour.
pub(crate) const SECS_PER_HOUR: u64 = 3_600;

/// The SigV4 algorithm token that appears in the `Authorization` header and the string-to-sign.
pub const SIGV4_ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// The terminating scope component appended to every Credential scope and fed to the HMAC chain.
pub const SIGNATURE_TERMINATION: &str = "aws4_request";

/// Lowercase hex SHA-256 of `data`.
#[cfg(test)]
pub fn sha256_hex(data: &[u8]) -> String {
    sha256_hex64(data).as_str().to_owned()
}

/// A lowercase hex SHA-256, held on the stack.
pub(crate) struct Hex64([u8; 64]);

impl Hex64 {
    /// The 64 hex digits.
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("hex digits are ASCII")
    }
}

/// Lowercase hex SHA-256 of `data`, without a heap copy.
pub(crate) fn sha256_hex64(data: &[u8]) -> Hex64 {
    let mut out = [0_u8; 64];
    hex::encode_to_slice(digest::digest(&digest::SHA256, data), &mut out)
        .expect("a SHA-256 is 64 hex digits");
    Hex64(out)
}

/// The bytes one input byte encodes to under SigV4's URI encoding: a byte of the unreserved set
/// (`A-Z a-z 0-9 - _ . ~`), or `/` when `keep_slash`, as itself; every other byte as `%XX`
/// (uppercase hex). The array and how many of its bytes count.
fn encoded(b: u8, keep_slash: bool) -> ([u8; 3], usize) {
    match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => ([b, 0, 0], 1),
        b'/' if keep_slash => ([b'/', 0, 0], 1),
        _ => {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            ([b'%', HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]], 3)
        }
    }
}

/// Append `b` URI-encoded per SigV4: a byte of the unreserved set (`A-Z a-z 0-9 - _ . ~`), or `/`
/// when `keep_slash`, as itself; every other byte as `%XX` (uppercase hex).
fn push_encoded(out: &mut Page, b: u8, keep_slash: bool) {
    let (bytes, len) = encoded(b, keep_slash);
    for &byte in &bytes[..len] {
        out.push(byte as char);
    }
}

/// Append SigV4 URI-encoded `path`: every byte outside the unreserved set (`A-Z a-z 0-9 - _ . ~`)
/// and `/` becomes `%XX` (uppercase hex). The inbound check derives the canonical URI with it
/// over the received path.
#[cfg(test)]
pub fn uri_encode_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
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
        normalize_and_encode(path)
    }
}

/// Whether SigV4 sends `b` as itself (the unreserved set).
fn unreserved(b: u8) -> bool {
    matches!(b, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~')
}

/// [`uri_encode_path`] of [`normalize_path`] of `path`, in one pass into one exactly reserved
/// allocation: each kept segment is encoded as it is appended, and a `..` truncates the output
/// back to the start of the segment before it (an encoded segment holds no `/`, so that is the
/// output's last `/`).
fn normalize_and_encode(path: &str) -> String {
    let escapes = path
        .bytes()
        .filter(|&b| !unreserved(b) && b != b'/')
        .count();
    let mut out = String::with_capacity(path.len() + 2 * escapes + 1);
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if let Some(at) = out.rfind('/') {
                    out.truncate(at);
                }
            }
            s => {
                out.push('/');
                out.extend(utf8_percent_encode(s, PATH_SET));
            }
        }
    }
    let last = path.rsplit('/').next().unwrap_or("");
    let trailing = path.contains('/') && matches!(last, "" | "." | "..");
    if out.is_empty() || trailing {
        out.push('/');
    }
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

/// One query name or value in SigV4's canonical form: its `%XX` escapes decoded once (a `%` that
/// does not open two hex digits is a literal `%`), then every byte URI-encoded over the unreserved
/// set with uppercase hex. Idempotent over the canonical form. A component made only of unreserved
/// bytes is its own canonical form and is borrowed; any other is built in a wiped buffer.
fn canonical_query_component(raw: &str) -> Component<'_> {
    let b = raw.as_bytes();
    if b.iter().all(|&c| unreserved(c)) {
        return Component::Borrowed(raw);
    }

    let mut out = Zeroizing::new(String::with_capacity(b.len().saturating_mul(3)));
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
    }
    Component::Owned(out)
}

/// A canonical query name or value: the raw text when it is already canonical, else a wiped copy.
enum Component<'a> {
    Borrowed(&'a str),
    Owned(Zeroizing<String>),
}

impl Component<'_> {
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s,
        }
    }
}

/// The CANONICAL QUERY STRING an outbound request is signed over, from the query as it will be
/// sent (without `?`): each `name=value` pair (a bare name has the empty value) with its name and
/// value in canonical form ([`canonical_query_component`]), sorted by name then value, joined with
/// `&`; `""` for none. The server recomputes it from what it receives the same way, so a reserved
/// byte sent raw (`:`, `/`), a lowercase escape or an escaped unreserved byte signs as AWS checks
/// it. The inbound check recomputes a client's canonical query with it too.
pub fn canonical_query(query: Option<&str>) -> String {
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return String::new();
    };
    let mut pairs: Vec<(Component<'_>, Component<'_>)> = q
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (canonical_query_component(k), canonical_query_component(v))
        })
        .collect();
    pairs.sort_by(|a, b| (a.0.as_str(), a.1.as_str()).cmp(&(b.0.as_str(), b.1.as_str())));
    let capacity = pairs
        .iter()
        .map(|(k, v)| k.as_str().len() + v.as_str().len() + 1)
        .sum::<usize>()
        + pairs.len().saturating_sub(1);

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
    pairs.extend(
        q.split('&')
            .filter(|p| !p.is_empty())
            .map(|pair| pair.split_once('=').unwrap_or((pair, ""))),
    );
    pairs.sort_unstable_by(|a, b| {
        canonical_query_bytes(a.0)
            .cmp(canonical_query_bytes(b.0))
            .then_with(|| canonical_query_bytes(a.1).cmp(canonical_query_bytes(b.1)))
    });
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(k.as_str());
        out.push('=');
        out.push_str(v.as_str());
    }
}

/// A request time as SigV4 writes it, on the stack: `YYYYMMDDTHHMMSSZ` and its `YYYYMMDD` date
/// (a year past 9999 is written in full, as `{year:04}` writes it).
pub(crate) struct AmzTime {
    buf: [u8; 32],
    len: u8,
    date_len: u8,
}

impl AmzTime {
    /// The `x-amz-date` value.
    pub(crate) fn amzdate(&self) -> &str {
        std::str::from_utf8(&self.buf[..usize::from(self.len)]).expect("ASCII digits")
    }

    /// The credential scope's date.
    pub(crate) fn datestamp(&self) -> &str {
        std::str::from_utf8(&self.buf[..usize::from(self.date_len)]).expect("ASCII digits")
    }

    fn push(&mut self, byte: u8) {
        self.buf[usize::from(self.len)] = byte;
        self.len += 1;
    }

    /// `n` in decimal, zero-padded to `width` digits (wider when it needs more).
    fn push_padded(&mut self, n: u64, width: usize) {
        let mut digits = [0_u8; 20];
        let mut at = digits.len();
        let mut n = n;
        loop {
            at -= 1;
            digits[at] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        for _ in (digits.len() - at)..width {
            self.push(b'0');
        }
        for &d in &digits[at..] {
            self.push(d);
        }
    }
}

/// [`format_amz_time`] without a heap allocation.
pub(crate) fn amz_time(epoch_secs: u64) -> AmzTime {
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

    let mut t = AmzTime {
        buf: [0; 32],
        len: 0,
        date_len: 0,
    };
    // `epoch_secs` is unsigned, so the year is at least 1970.
    t.push_padded(year.unsigned_abs(), 4);
    t.push_padded(month.unsigned_abs(), 2);
    t.push_padded(day.unsigned_abs(), 2);
    t.date_len = t.len;
    t.push(b'T');
    t.push_padded(h, 2);
    t.push_padded(mi, 2);
    t.push_padded(s, 2);
    t.push(b'Z');
    t
}

/// Convert seconds since the epoch (1970-01-01 UTC) to (amzdate `YYYYMMDDTHHMMSSZ`, datestamp
/// `YYYYMMDD`). Pure UTC, no external date crate (a public-domain civil-from-days algorithm).
#[cfg(test)]
pub fn format_amz_time(epoch_secs: u64) -> (String, String) {
    let t = amz_time(epoch_secs);
    (t.amzdate().to_owned(), t.datestamp().to_owned())
}

#[cfg(test)]
#[path = "tests/sigv4_tests.rs"]
mod tests;
