// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Inbound AWS Signature Version 4 verification.
//! Prefilters header/date/payload invariants before credential lookup, runs constant-time
//! verification against [`DUMMY_SECRET`] for unknown or inactive keys, and maps every failure
//! to [`Judgement::Reject`] (never logging secrets, signatures, tokens, or bodies).

use std::cmp::Ordering;
use std::fmt::{self, Write as _};

use smallvec::SmallVec;

use busbar_plugin_sdk::date::DateTime;
use busbar_plugin_sdk::host::{ct_eq, level};

use crate::crypto::Env;
use crate::recipe::{self, Aws4Request};
use crate::text::{Page, Wide};

use crate::sigv4::{
    push_canonical_query, push_canonical_uri, Hex64, SIGNATURE_TERMINATION, SIGV4_ALGORITHM,
};

/// Canonical `x-amz-date` header name.
pub const X_AMZ_DATE: &str = "x-amz-date";
/// Canonical `x-amz-content-sha256` header name.
pub const X_AMZ_CONTENT_SHA256: &str = "x-amz-content-sha256";
/// Canonical `x-amz-security-token` header name (signed outbound, stripped inbound).
pub const X_AMZ_SECURITY_TOKEN: &str = "x-amz-security-token";
/// Canonical `authorization` header name.
pub const AUTHORIZATION: &str = "authorization";
/// Issued credential kind registered with core.
pub const CREDENTIAL_KIND: &str = "sigv4";

const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// Dummy secret used when verifying unknown, inactive, or non-UTF-8 keys to equalize work.
const DUMMY_SECRET: &str = "AWS4-DUMMY-SECRET-FOR-CONSTANT-TIME-REJECT-PATH";

/// Returns `(verification_secret, secret_was_utf8)`, substituting [`DUMMY_SECRET`] for inactive or
/// non-UTF-8 answers so verification work stays uniform without changing admission.
fn verification_text(secret: &[u8], live: bool) -> (&str, bool) {
    match std::str::from_utf8(secret) {
        Ok(s) if live && !s.is_empty() => (s, true),
        Ok(_) => (DUMMY_SECRET, true),
        Err(_) => (DUMMY_SECRET, false),
    }
}

/// Allowed clock skew (+/-5 min, matching AWS) bounding signature replay without nonce state.
pub const CLOCK_SKEW_SECS: u64 = 300;

/// Internal rejection cause; all variants map to the same opaque wire [`Judgement::Reject`] to
/// avoid creating an AccessKeyId-enumeration oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// No `Authorization` header, or scheme is not `AWS4-HMAC-SHA256`.
    MissingAuthorization,
    /// Structurally malformed SigV4 `Authorization` header or scope.
    MalformedAuthorization,
    /// Absent, unparseable, or invalid `x-amz-date`.
    MissingDate,
    /// `x-amz-date` is outside the +/-`CLOCK_SKEW_SECS` replay window.
    Expired,
    /// Malformed `SignedHeaders`, missing `host`, or named header absent from request.
    SignedHeadersMismatch,
    /// Recomputed signature did not match (wrong secret, tampered request, or unknown key via dummy secret).
    SignatureMismatch,
    /// Host crypto failed to return a verdict.
    Crypto,
}

impl VerifyError {
    /// Coarse log-only rejection reason (never sent to the client).
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::MissingAuthorization | Self::MalformedAuthorization => "malformed",
            Self::MissingDate => "missing-date",
            Self::Expired => "expired",
            Self::SignedHeadersMismatch => "signed-headers",
            Self::SignatureMismatch => "signature",
            Self::Crypto => "crypto",
        }
    }
}

/// Parsed SigV4 `Authorization` header; `Debug` redacts `signature`.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedAuthHeader<S = String> {
    /// AccessKeyId from the Credential scope.
    pub access_key_id: S,
    /// `YYYYMMDD` date from the Credential scope.
    pub datestamp: S,
    /// Region from the Credential scope.
    pub region: S,
    /// Service from the Credential scope.
    pub service: S,
    /// Lowercase `;`-joined `SignedHeaders` list.
    pub signed_headers: S,
    /// Hex signature presented by the client.
    pub signature: S,
}

impl<S: fmt::Debug> fmt::Debug for ParsedAuthHeader<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedAuthHeader")
            .field("access_key_id", &self.access_key_id)
            .field("datestamp", &self.datestamp)
            .field("region", &self.region)
            .field("service", &self.service)
            .field("signed_headers", &self.signed_headers)
            .field("signature", &"<withheld>")
            .finish()
    }
}

/// Parses an `AWS4-HMAC-SHA256` `Authorization` header (ASCII case-insensitive scheme).
/// Returns `MissingAuthorization` for other schemes and `MalformedAuthorization` for broken SigV4 headers.
pub fn parse_authorization_header(value: &str) -> Result<ParsedAuthHeader<&str>, VerifyError> {
    let value = value.trim();
    let Some((algo, rest)) = value.split_once([' ', '\t']) else {
        return Err(VerifyError::MissingAuthorization);
    };
    if !algo.eq_ignore_ascii_case(SIGV4_ALGORITHM) {
        return Err(VerifyError::MissingAuthorization);
    }

    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for section in rest.split(',') {
        let section = section.trim();
        let Some((k, v)) = section.split_once('=') else {
            return Err(VerifyError::MalformedAuthorization);
        };
        let slot = match k.trim() {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut signed_headers,
            "Signature" => &mut signature,

            _ => continue,
        };
        if slot.replace(v.trim()).is_some() {
            return Err(VerifyError::MalformedAuthorization);
        }
    }
    let (Some(credential), Some(signed_headers), Some(signature)) =
        (credential, signed_headers, signature)
    else {
        return Err(VerifyError::MalformedAuthorization);
    };
    if signature.is_empty() || signed_headers.is_empty() {
        return Err(VerifyError::MalformedAuthorization);
    }

    let mut parts = credential.split('/');
    let (Some(access_key_id), Some(datestamp), Some(region), Some(service), Some(termination)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return Err(VerifyError::MalformedAuthorization);
    };
    if parts.next().is_some() || termination != SIGNATURE_TERMINATION {
        return Err(VerifyError::MalformedAuthorization);
    }
    if access_key_id.is_empty() || datestamp.is_empty() || region.is_empty() || service.is_empty() {
        return Err(VerifyError::MalformedAuthorization);
    }

    Ok(ParsedAuthHeader {
        access_key_id,
        datestamp,
        region,
        service,
        signed_headers,
        signature,
    })
}

/// Parses strict 16-byte ASCII `YYYYMMDDTHHMMSSZ` (year >= 1970, no leap seconds) into Unix seconds.
fn parse_amz_date(text: &str) -> Option<u64> {
    let b = text.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' || !text.is_ascii() {
        return None;
    }
    let field = |from: usize, to: usize| -> Option<u32> {
        let digits = text.get(from..to)?;
        if digits.bytes().all(|c| c.is_ascii_digit()) {
            digits.parse().ok()
        } else {
            None
        }
    };
    let t = DateTime {
        year: i64::from(field(0, 4)?),
        month: field(4, 6)?,
        day: field(6, 8)?,
        hour: field(9, 11)?,
        minute: field(11, 13)?,
        second: field(13, 15)?,
    };
    if t.year < 1970 || !t.is_valid(false) {
        return None;
    }
    u64::try_from(t.unix()).ok()
}

fn verify_amz_date(amzdate: &str, datestamp: &str, now: u64) -> Result<(), VerifyError> {
    let req_epoch = parse_amz_date(amzdate).ok_or(VerifyError::MissingDate)?;
    if req_epoch.abs_diff(now) > CLOCK_SKEW_SECS {
        return Err(VerifyError::Expired);
    }

    // `parse_amz_date` guaranteed 16 ASCII bytes.
    if datestamp != &amzdate[..8] {
        return Err(VerifyError::MalformedAuthorization);
    }
    Ok(())
}

/// Validates `SignedHeaders` is strictly ascending lowercase ASCII containing `host`.
fn validate_signed_headers<'a>(
    list: &'a str,
    mut on_name: impl FnMut(&'a str),
) -> Result<(), VerifyError> {
    let mut prev = None;
    let mut host_signed = false;
    for name in list.split(';') {
        if name.is_empty()
            || !name.is_ascii()
            || name.trim_ascii() != name
            || name.bytes().any(|b| b.is_ascii_uppercase())
            || prev.is_some_and(|p| p >= name)
        {
            return Err(VerifyError::SignedHeadersMismatch);
        }
        prev = Some(name);
        host_signed |= name == "host";
        on_name(name);
    }
    if !host_signed {
        return Err(VerifyError::SignedHeadersMismatch);
    }
    Ok(())
}

/// Canonicalized inputs for inbound SigV4 verification.
pub struct InboundRequest<'a, H = String> {
    /// Request method.
    pub method: &'a str,
    /// Canonical URI encoded via `crate::sigv4::push_canonical_uri`.
    pub canonical_uri: &'a str,
    /// Canonical query string encoded via `crate::sigv4::push_canonical_query`.
    pub canonical_querystring: &'a str,
    /// Request `(name, value)` pairs; must include every signed header.
    pub headers: &'a [(H, H)],
    /// Hex SHA-256 payload hash from `x-amz-content-sha256`.
    pub payload_hash: &'a str,
    /// Request `x-amz-date` (`YYYYMMDDTHHMMSSZ`).
    pub amzdate: &'a str,
}

/// Validates date skew, scope date, and `SignedHeaders` (requiring `host`), then verifies via [`recipe::verify`].
/// Callers must invoke this even for unknown AccessKeyIds (using [`DUMMY_SECRET`]) for timing parity.
#[cfg(test)]
pub(crate) fn verify_inbound_sigv4<H: AsRef<str>, S: AsRef<str>>(
    env: &impl Env,
    parsed: &ParsedAuthHeader<S>,
    req: &InboundRequest<'_, H>,
    secret: &str,
    now: u64,
) -> Result<(), VerifyError> {
    verify_amz_date(req.amzdate, parsed.datestamp.as_ref(), now)?;
    validate_signed_headers(parsed.signed_headers.as_ref(), |_| {})?;
    let mut by_name = std::collections::BTreeMap::new();
    for (position, (name, value)) in req.headers.iter().enumerate() {
        by_name.insert((AsciiCi(name.as_ref()), position), value.as_ref());
    }
    let mut selected: SmallVec<[(&str, &str); 16]> = SmallVec::new();
    for name in parsed.signed_headers.as_ref().split(';') {
        let before = selected.len();
        let range = by_name.range((AsciiCi(name), 0)..=(AsciiCi(name), usize::MAX));
        selected.extend(range.map(|(_, &value)| (name, value)));
        if selected.len() == before {
            return Err(VerifyError::SignedHeadersMismatch);
        }
    }
    let signed = InboundRequest {
        method: req.method,
        canonical_uri: req.canonical_uri,
        canonical_querystring: req.canonical_querystring,
        headers: selected.as_slice(),
        payload_hash: req.payload_hash,
        amzdate: req.amzdate,
    };
    verify_checked_inbound_sigv4(env, parsed, &signed, secret)
}

/// Verifies a request whose date and `SignedHeaders` were already validated and selected by `judge`.
fn verify_checked_inbound_sigv4<H: AsRef<str>, S: AsRef<str>>(
    env: &impl Env,
    parsed: &ParsedAuthHeader<S>,
    req: &InboundRequest<'_, H>,
    secret: &str,
) -> Result<(), VerifyError> {
    let request = Aws4Request {
        region: parsed.region.as_ref(),
        service: parsed.service.as_ref(),
        method: req.method,
        canonical_uri: req.canonical_uri,
        canonical_query: req.canonical_querystring,
        headers: req.headers,
        payload_hash: req.payload_hash,
        amzdate: req.amzdate,
        datestamp: parsed.datestamp.as_ref(),
    };

    match recipe::verify(env, secret, &request, parsed.signature.as_ref()) {
        Ok(true) => Ok(()),
        Ok(false) => Err(VerifyError::SignatureMismatch),
        Err(_) => Err(VerifyError::Crypto),
    }
}

/// `a` against `b` as ASCII lowercase, without allocating.
fn cmp_ascii_ci(a: &str, b: &str) -> Ordering {
    #[cfg(test)]
    tests::NAME_COMPARISONS.with(|count| count.set(count.get() + 1));

    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

#[cfg(test)]
struct AsciiCi<'a>(&'a str);

#[cfg(test)]
impl Ord for AsciiCi<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        cmp_ascii_ci(self.0, other.0)
    }
}

#[cfg(test)]
impl PartialOrd for AsciiCi<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
impl PartialEq for AsciiCi<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

#[cfg(test)]
impl Eq for AsciiCi<'_> {}

/// Returns `v` as `&str` only if every byte is visible ASCII or HTAB (matching HTTP header value rules).
fn header_str(v: &[u8]) -> Option<&str> {
    if v.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b)) {
        std::str::from_utf8(v).ok()
    } else {
        None
    }
}

/// Raw inbound request passed to `verify`; `Debug` omits header values, query, and body bytes.
#[derive(Clone, Default)]
pub struct Request<'a> {
    /// Raw HTTP method.
    pub method: &'a [u8],
    /// Raw request path.
    pub path: &'a [u8],
    /// Raw query without `?`.
    pub query: Option<&'a [u8]>,
    /// Header `(name, value)` pairs in wire order (inline up to 32).
    pub lines: SmallVec<[(&'a [u8], &'a [u8]); 32]>,
    /// Request body bytes, if supplied by the host.
    pub body: Option<&'a [u8]>,
    /// Host wall-clock Unix seconds.
    pub now: u64,
    /// HTTP/2 `:authority` fallback when no `host` header is present.
    pub authority: &'a [u8],
}

struct LineNames<'a, 'b>(&'a [(&'b [u8], &'b [u8])]);

impl fmt::Debug for LineNames<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(n, _)| String::from_utf8_lossy(n)))
            .finish()
    }
}

impl fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("method", &String::from_utf8_lossy(self.method))
            .field("path", &String::from_utf8_lossy(self.path))
            .field("query", &self.query.map(|_| "<redacted>"))
            .field("lines", &LineNames(&self.lines))
            .field("body_len", &self.body.map(<[u8]>::len))
            .field("now", &self.now)
            .field("authority", &String::from_utf8_lossy(self.authority))
            .finish()
    }
}

impl Request<'_> {
    fn first(&self, name: &str) -> Option<&[u8]> {
        for (n, v) in &self.lines {
            if n.eq_ignore_ascii_case(name.as_bytes()) {
                return Some(*v);
            }
        }
        None
    }

    fn has(&self, name: &str) -> bool {
        self.first(name).is_some()
    }
}

/// Returns the first `authorization` value if it opens with the whole `AWS4-HMAC-SHA256` token.
fn sigv4_line<'r>(req: &'r Request<'_>) -> Option<&'r [u8]> {
    req.first(AUTHORIZATION).filter(|value| {
        value
            .trim_ascii_start()
            .split_at_checked(SIGV4_ALGORITHM.len())
            .is_some_and(|(scheme, rest)| {
                scheme.eq_ignore_ascii_case(SIGV4_ALGORITHM.as_bytes())
                    && matches!(rest.first(), None | Some(b' ' | b'\t'))
            })
    })
}

/// State of the two-pass issued-credential lookup.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Issued<'a> {
    /// First pass: prefilter and request lookup for the AccessKeyId.
    Asked,
    /// Second pass: host-returned secret (empty if unknown, disabled, or revoked).
    Looked(&'a [u8]),
}

impl fmt::Debug for Issued<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asked => f.write_str("Asked"),
            Self::Looked(secret) => write!(f, "Looked(<{} bytes redacted>)", secret.len()),
        }
    }
}

/// Verification outcome for one inbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement<'a> {
    /// Not a SigV4 request; pass to the next auth module.
    Pass,
    /// Invalid or unverifiable SigV4 request (maps to opaque 401).
    Reject,
    /// Verified live credential; subject is the AccessKeyId.
    Identity(&'a str),
    /// Prefilter passed; host should look up this AccessKeyId and re-invoke `verify`.
    Wanted(&'a str),
}

/// Maximum AWS AccessKeyId length; longer IDs are rejected before lookup.
const ACCESS_KEY_ID_MAX: usize = 128;
const ACCESS_KEY_ID_LOG_CAP: usize = ACCESS_KEY_ID_MAX;

/// Escapes and caps a client AccessKeyId to prevent log injection or log flooding.
struct ShownId<'a>(&'a str);

impl fmt::Display for ShownId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self
            .0
            .chars()
            .take(ACCESS_KEY_ID_LOG_CAP)
            .flat_map(char::escape_debug)
        {
            fmt::Write::write_char(f, c)?;
        }
        Ok(())
    }
}

fn logged(env: &impl Env, at: u32, what: &str, reason: &str, access_key_id: Option<&str>) {
    let mut line = Wide::new();
    let _ = write!(
        line,
        "sigv4 inbound request rejected: {what} (reason={reason}"
    );
    if let Some(id) = access_key_id {
        let _ = write!(line, " access_key_id=\"{}\"", ShownId(id));
    }
    line.push(')');
    env.note(at, line.as_str());
}

fn reject(env: &impl Env, reason: &'static str) -> Judgement<'static> {
    logged(env, level::INFO, "declined", reason, None);
    Judgement::Reject
}

/// The request lines `SignedHeaders` names, as [`judge`] signs them.
struct SignedLines<'a> {
    /// Each signed name, in its strictly ascending order, and the first value a line carries for it.
    names: SmallVec<[(&'a str, Option<&'a str>); 16]>,
    /// The named lines, in wire order.
    lines: SmallVec<[(&'a str, &'a str); 24]>,
}

impl<'a> SignedLines<'a> {
    /// Validates the list: [`Self::select`] binary-searches it, so its order must be strictly ascending.
    fn named(signed_headers: &'a str) -> Result<Self, VerifyError> {
        let mut names: SmallVec<[(&str, Option<&str>); 16]> = SmallVec::new();
        validate_signed_headers(signed_headers, |name| names.push((name, None)))?;
        Ok(Self {
            names,
            lines: SmallVec::new(),
        })
    }

    /// Keeps every named line; `false` when one is unreadable, which must refuse rather than drop out of the signed set.
    fn select(&mut self, lines: &[(&'a [u8], &'a [u8])]) -> bool {
        for &(name, value) in lines {
            let Ok(name) = std::str::from_utf8(name) else {
                continue;
            };
            let Ok(index) = self
                .names
                .binary_search_by(|(signed, _)| cmp_ascii_ci(signed, name))
            else {
                continue;
            };
            let Some(value) = header_str(value) else {
                return false;
            };
            self.names[index].1.get_or_insert(value);
            self.lines.push((name, value));
        }
        true
    }

    /// The first selected value of `name`, given in lowercase as every signed name is.
    fn value(&self, name: &str) -> Option<&'a str> {
        let index = self
            .names
            .binary_search_by(|(signed, _)| (*signed).cmp(name))
            .ok()?;
        self.names[index].1
    }

    /// Refuses a name no line carries, except `host`, which HTTP/2 supplies in `:authority`.
    fn complete(&mut self, authority: &'a [u8]) -> Result<(), VerifyError> {
        for &(name, value) in &self.names {
            if value.is_some() {
                continue;
            }
            let authority = header_str(authority).filter(|a| name == "host" && !a.is_empty());
            self.lines
                .push(("host", authority.ok_or(VerifyError::SignedHeadersMismatch)?));
        }
        Ok(())
    }
}

/// Canonicalizes a request target as `service` signs it.
fn push_canonical_target(
    uri: &mut Page,
    querystring: &mut Page,
    path: &str,
    query: Option<&str>,
    service: &str,
) {
    push_canonical_uri(uri, if path.is_empty() { "/" } else { path }, service);
    push_canonical_query(querystring, query);
}

/// Only core's continuation of the same immutable request may skip re-hashing the body.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Payload {
    Check,
    CheckedBeforeLookup,
}

pub(crate) fn judge<'r>(
    env: &impl Env,
    req: &'r Request<'_>,
    issued: Issued<'_>,
    payload: Payload,
) -> Judgement<'r> {
    let Some(line) = sigv4_line(req) else {
        return Judgement::Pass;
    };
    let Some(Ok(parsed)) = header_str(line).map(parse_authorization_header) else {
        return reject(env, "unparseable SigV4 authorization");
    };
    if parsed.access_key_id.len() > ACCESS_KEY_ID_MAX {
        return reject_with_id(
            env,
            VerifyError::MalformedAuthorization,
            parsed.access_key_id,
        );
    }
    if !req.has(X_AMZ_DATE) {
        return reject(env, "no x-amz-date line");
    }

    let Some(body) = req.body else {
        logged(
            env,
            level::WARN,
            "the signed payload hash cannot be checked",
            "the host lent no body",
            None,
        );
        return Judgement::Reject;
    };

    let mut signed = match SignedLines::named(parsed.signed_headers) {
        Ok(signed) => signed,
        Err(error) => return reject_with_id(env, error, parsed.access_key_id),
    };
    if !signed.select(&req.lines) {
        return reject(env, "a signed header value is not visible ASCII");
    }

    let declared_payload_hash = match signed.value(X_AMZ_CONTENT_SHA256) {
        Some(v) => {
            if v.eq_ignore_ascii_case(UNSIGNED_PAYLOAD) {
                return reject(env, "unsigned payload refused");
            }
            Some(v)
        }
        None if req.has(X_AMZ_CONTENT_SHA256) => {
            return reject(env, "x-amz-content-sha256 is not signed");
        }
        None => None,
    };

    let Some(amzdate) = signed.value(X_AMZ_DATE) else {
        return reject(env, "x-amz-date is not signed");
    };
    if let Err(error) = verify_amz_date(amzdate, parsed.datestamp, req.now) {
        return reject_with_id(env, error, parsed.access_key_id);
    }

    if let Err(error) = signed.complete(req.authority) {
        return reject_with_id(env, error, parsed.access_key_id);
    }

    let mut declared_bytes = match declared_payload_hash {
        Some(payload_hash) => {
            let Some(bytes) = <[u8; 64]>::try_from(payload_hash.as_bytes())
                .ok()
                .filter(|bytes| bytes.iter().all(u8::is_ascii_hexdigit))
            else {
                return reject(env, "invalid x-amz-content-sha256");
            };
            Some(bytes)
        }
        None => None,
    };
    // The verifier compares the signature to the lowercase output of `Hex64`.
    if parsed.signature.len() != 64
        || !parsed
            .signature
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return reject(env, "unparseable SigV4 authorization");
    }
    if matches!(issued, Issued::Asked) || payload == Payload::Check {
        if let Some(ref mut declared) = declared_bytes {
            let Ok(digest) = env.sha256(body) else {
                return crypto_unavailable(env, None);
            };
            let actual = Hex64::of(&digest);
            declared.make_ascii_lowercase();
            if !ct_eq(actual.as_str().as_bytes(), declared) {
                return reject(env, "payload hash mismatch");
            }
        }
    }

    let (Ok(method), Ok(path)) = (
        std::str::from_utf8(req.method),
        std::str::from_utf8(req.path),
    ) else {
        return reject(env, "the method or path is not UTF-8");
    };
    let query = match req.query.map(std::str::from_utf8) {
        None => None,
        Some(Ok(q)) => Some(q),
        Some(Err(_)) => return reject(env, "the query is not UTF-8"),
    };

    // First pass asks core for the secret after prefiltering; second pass verifies using
    // `DUMMY_SECRET` when empty/inactive to preserve timing parity.
    let secret = match issued {
        Issued::Asked => return Judgement::Wanted(parsed.access_key_id),
        Issued::Looked(secret) => secret,
    };

    let own;
    let payload_hash = match declared_payload_hash {
        Some(v) => v,
        None => {
            let Ok(digest) = env.sha256(body) else {
                return crypto_unavailable(env, None);
            };
            own = Hex64::of(&digest);
            own.as_str()
        }
    };

    let mut canonical_uri = Page::new();
    let mut canonical_qs = Page::new();
    push_canonical_target(
        &mut canonical_uri,
        &mut canonical_qs,
        path,
        query,
        parsed.service,
    );
    let inbound = InboundRequest {
        method,
        canonical_uri: &canonical_uri,
        canonical_querystring: &canonical_qs,
        headers: signed.lines.as_slice(),
        payload_hash,
        amzdate,
    };
    let live = !secret.is_empty();
    let (text, utf8) = verification_text(secret, live);
    let checked = verify_checked_inbound_sigv4(env, &parsed, &inbound, text);
    let verified = checked.is_ok();

    if std::hint::black_box(u8::from(verified) & u8::from(live) & u8::from(utf8)) == 1 {
        Judgement::Identity(parsed.access_key_id)
    } else if checked == Err(VerifyError::Crypto) {
        crypto_unavailable(env, Some(parsed.access_key_id))
    } else if !utf8 {
        logged(
            env,
            level::WARN,
            "the stored secret is not UTF-8",
            "secret-not-utf8",
            Some(parsed.access_key_id),
        );
        Judgement::Reject
    } else {
        let error = checked.err().unwrap_or(VerifyError::SignatureMismatch);
        reject_with_id(env, error, parsed.access_key_id)
    }
}

/// Log a verification decline with the escaped, capped AccessKeyId.
fn reject_with_id(env: &impl Env, error: VerifyError, access_key_id: &str) -> Judgement<'static> {
    logged(
        env,
        level::INFO,
        "declined",
        error.word(),
        Some(access_key_id),
    );
    Judgement::Reject
}

fn crypto_unavailable(env: &impl Env, access_key_id: Option<&str>) -> Judgement<'static> {
    logged(
        env,
        level::WARN,
        "the host's crypto did not answer",
        "crypto",
        access_key_id,
    );
    Judgement::Reject
}

#[cfg(test)]
#[path = "tests/inbound_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/aws_vectors.rs"]
mod aws_vectors;
