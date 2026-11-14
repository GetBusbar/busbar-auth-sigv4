// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Public SigV4 path, query and time canonicalization. Credential derivation and signatures
//! use this plugin's recipes over the SDK's sealed primitives. Test fixtures (`tests/fixtures.rs`) read signatures
//! only through its dev-only wire sink.

use percent_encoding::{
    percent_decode, percent_encode, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC,
};
use ring::digest;
use time::format_description::BorrowedFormatItem;
use time::macros::{datetime, format_description};
use time::OffsetDateTime;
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
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(digest::digest(&digest::SHA256, data))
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

/// SigV4 URI-encode a request path: every byte outside the unreserved set (`A-Z a-z 0-9 - _ . ~`)
/// and `/` becomes `%XX` (uppercase hex). The inbound check derives the canonical URI with it
/// over the received path.
pub fn uri_encode_path(path: &str) -> String {
    utf8_percent_encode(path, PATH_SET).to_string()
}

/// The S3 signing names whose canonical URI is the path encoded once, never normalized: the ones
/// the AWS S3 endpoint ruleset signs with `disableDoubleEncoding` (S3 itself, S3 on Outposts, S3
/// Object Lambda and S3 Express One Zone). An exact list, never a prefix: any other name that
/// opens with `s3` (`s3control`, say) is signed as every other service is.
const SINGLE_ENCODED_SERVICES: [&str; 4] = ["s3", "s3-outposts", "s3-object-lambda", "s3express"];

/// The CANONICAL URI a request scoped to `service` is signed over, from its path as sent (already
/// percent-encoded once): for an S3 signing name ([`SINGLE_ENCODED_SERVICES`]), the path encoded
/// ONCE — each `%XX` escape decoded and every byte re-encoded over the unreserved set and `/` with
/// uppercase hex (an escaped `/` stays `%2F`, a separator never a key byte), never normalized; for every other service, the path as sent
/// NORMALIZED ([`normalize_path`]) then encoded once more ([`uri_encode_path`], AWS's double
/// encoding). The outbound signer and the inbound check both derive it here.
pub fn canonical_uri(path: &str, service: &str) -> String {
    if SINGLE_ENCODED_SERVICES.contains(&service) {
        encode_path_once(path)
    } else {
        uri_encode_path(&normalize_path(path))
    }
}

/// `path` normalized as AWS normalizes a non-S3 canonical URI: empty and `.` segments dropped (so
/// `//` collapses), each `..` removing the segment before it (never above the root), the result
/// rooted at `/` and keeping a trailing `/` when the path ends in one (or in `.` / `..`). An empty
/// path is `/`.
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

/// `path` in its single-encoded canonical form: each `/`-separated segment's `%XX` escapes decoded
/// once (a `%` not followed by two hex digits is a literal `%`) and every byte encoded over the
/// unreserved set, so an escaped `/` stays `%2F` and a separator stays `/`. Idempotent over the
/// canonical form.
fn encode_path_once(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for (i, segment) in path.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        let decoded: Vec<u8> = percent_decode(segment.as_bytes()).collect();
        out.extend(percent_encode(&decoded, QUERY_SET));
    }
    out
}

/// One query name or value in SigV4's canonical form: its `%XX` escapes decoded once (a `%` that
/// does not open two hex digits is a literal `%`), then every byte URI-encoded over the unreserved
/// set with uppercase hex. Idempotent over the canonical form. Both buffers are wiped on drop.
fn canonical_query_component(raw: &str) -> Zeroizing<String> {
    let decoded: Zeroizing<Vec<u8>> = Zeroizing::new(percent_decode(raw.as_bytes()).collect());
    let mut out = Zeroizing::new(String::with_capacity(raw.len().saturating_mul(3)));
    out.extend(percent_encode(&decoded, QUERY_SET));
    out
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
    let mut pairs: Vec<(Zeroizing<String>, Zeroizing<String>)> = q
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
        .map(|(k, v)| k.len() + v.len() + 1)
        .sum::<usize>()
        + pairs.len().saturating_sub(1);

    let mut out = String::with_capacity(capacity);
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        out.push_str(v);
    }
    out
}

/// `x-amz-date`'s basic ISO-8601 UTC form, `YYYYMMDDTHHMMSSZ`.
pub(crate) const AMZ_DATE: &[BorrowedFormatItem<'static>] =
    format_description!("[year][month][day]T[hour][minute][second]Z");

/// Convert seconds since the epoch (1970-01-01 UTC) to (amzdate `YYYYMMDDTHHMMSSZ`, datestamp
/// `YYYYMMDD`). An epoch past 9999-12-31T23:59:59Z, the last instant a four-digit year names,
/// formats as that instant.
pub fn format_amz_time(epoch_secs: u64) -> (String, String) {
    let at = i64::try_from(epoch_secs)
        .ok()
        .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
        .unwrap_or(datetime!(9999-12-31 23:59:59 UTC));
    let amz = at
        .format(AMZ_DATE)
        .expect("a year in 0..=9999 always formats as YYYYMMDDTHHMMSSZ");
    let date = amz[..8].to_string();
    (amz, date)
}

#[cfg(test)]
#[path = "tests/sigv4_tests.rs"]
mod tests;
