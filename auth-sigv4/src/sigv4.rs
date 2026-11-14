// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Public SigV4 path, query and time canonicalization. Credential derivation and signatures
//! use this plugin's recipes over the SDK's sealed primitives. Test fixtures (`tests/fixtures.rs`) read signatures
//! only through its dev-only wire sink.

use std::collections::BTreeMap;

use ring::digest;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use zeroize::Zeroizing;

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

/// The SigV4 unreserved set's complement for a query component: every byte but
/// `A-Z a-z 0-9 - _ . ~` is `%XX` (uppercase hex).
const QUERY_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
/// [`QUERY_SET`] with `/` kept: a path's separators stay as they are.
const PATH_SET: &AsciiSet = &QUERY_SET.remove(b'/');

/// `x-amz-date`'s basic ISO-8601 UTC form, `YYYYMMDDTHHMMSSZ`, as the inbound check parses it.
pub(crate) const AMZ_DATE: &[BorrowedFormatItem<'static>] =
    format_description!("[year][month][day]T[hour][minute][second]Z");

/// Append `b` URI-encoded per SigV4: a byte of the unreserved set (`A-Z a-z 0-9 - _ . ~`), or `/`
/// when `keep_slash`, as itself; every other byte as `%XX` (uppercase hex).
fn push_encoded(out: &mut String, b: u8, keep_slash: bool) {
    let set = if keep_slash { PATH_SET } else { QUERY_SET };
    out.extend(percent_encode(&[b], set));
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
    out.extend(utf8_percent_encode(path, PATH_SET));
    out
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
                out.extend(utf8_percent_encode(s, PATH_SET));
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
        out.push(byte as char);
    }
}

/// Components order and compare as their text.
impl Ord for Component<'_> {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.as_str().cmp(other.as_str())
    }
}

impl PartialOrd for Component<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Component<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for Component<'_> {}

/// The CANONICAL QUERY STRING an outbound request is signed over, from the query as it will be
/// sent (without `?`): each `name=value` pair (a bare name has the empty value) with its name and
/// value in canonical form ([`canonical_query_component`]), sorted by name then value, joined with
/// `&`; `""` for none. The server recomputes it from what it receives the same way, so a reserved
/// byte sent raw (`:`, `/`), a lowercase escape or an escaped unreserved byte signs as AWS checks
/// it. The inbound check recomputes a client's canonical query with it too.
pub fn canonical_query(query: Option<&str>) -> String {
    let Some(q) = query.filter(|q| !q.is_empty()) else {
        return;
    };
    // Kept in (name, value) order as they are read: a pair sent more than once is one key and the
    // times it was sent (its copies are the same text, so where each stood is never seen).
    let mut pairs: BTreeMap<(Component<'_>, Component<'_>), usize> = BTreeMap::new();
    for pair in q.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        *pairs
            .entry((canonical_query_component(k), canonical_query_component(v)))
            .or_insert(0) += 1;
    }
    let count: usize = pairs.values().sum();
    let capacity = pairs
        .iter()
        .map(|((k, v), times)| times * (k.as_str().len() + v.as_str().len() + 1))
        .sum::<usize>()
        + count.saturating_sub(1);

    let mut out = String::with_capacity(capacity);
    let mut first = true;
    for ((k, v), &times) in &pairs {
        for _ in 0..times {
            if !first {
                out.push('&');
            }
            first = false;
            out.push_str(k.as_str());
            out.push('=');
            out.push_str(v.as_str());
        }
    }
    out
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
