// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Inbound AWS Signature Version 4 verification: the check a CLIENT's signature against busbar
//! passes before the request is admitted. The secret is core's answer to `ISSUED_WANTED`, keeping
//! the dummy-secret timing equivalence for an unknown AccessKeyId.
//!
//! Before hashing the body or asking for the credential, the verifier parses `Authorization`,
//! checks the `x-amz-date` window and scope date, and requires readable values for all signed
//! headers. It also requires a signature of 64 lowercase hex digits and a declared payload hash
//! of 64 hex digits in either case. It compares the body hash with the signed
//! `x-amz-content-sha256` in constant time. [`recipe::verify`] then recomputes the signature with
//! the host's crypto and the outbound signer's canonicalization.
//!
//! The AccessKeyId is looked up through core's issued credentials (`ISSUED_WANTED`, [`Issued`]),
//! which answer an empty secret, not live, for an id core does not hold, in the time they answer
//! a known one. Requests that pass the prefilter get full constant-time verification, using the
//! plugin's dummy secret for an unknown id or a disabled or revoked key. Admission requires both
//! a verified signature and a live credential.
//!
//! Every failure is one answer ([`Judgement::Reject`]): the kernel maps it to its one opaque 401.
//! The reason never reaches the client: [`judge`] names a coarse category in the plugin's OWN log
//! (an end-user decline at `info`, a host failure at `warn`). Header-list and date validation
//! failures and credential-check failures include the quoted, escaped, capped AccessKeyId. A missing
//! or unsigned `x-amz-content-sha256` or `x-amz-date` logs a fixed description. An unknown AccessKeyId
//! and a bad signature share the same reason. No secret, signature, token or body is logged.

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

/// The canonical lowercase name of the `x-amz-date` header.
pub const X_AMZ_DATE: &str = "x-amz-date";
/// The canonical lowercase name of the `x-amz-content-sha256` header.
pub const X_AMZ_CONTENT_SHA256: &str = "x-amz-content-sha256";
/// The canonical lowercase name of the `x-amz-security-token` header (a temporary credential's
/// session token): signed outbound, marked sensitive, and stripped inbound.
pub const X_AMZ_SECURITY_TOKEN: &str = "x-amz-security-token";
/// The `authorization` header: the one carrier this plugin's `verify` reads its credential from.
pub const AUTHORIZATION: &str = "authorization";
/// The credential kind core issues SigV4 credentials under (`D_ISSUED_KIND`).
pub const CREDENTIAL_KIND: &str = "sigv4";

/// The AWS sentinel for "I did not hash my body": refused for governed ingress.
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";

/// The secret a not-live or NON-UTF-8 host answer is verified against (never admitted): the
/// plugin's own dummy, as the kernel's `auth::DUMMY_SECRET`. Core answers an empty secret for an
/// unknown id and the verifier swaps this in, so the work matches.
const DUMMY_SECRET: &str = "AWS4-DUMMY-SECRET-FOR-CONSTANT-TIME-REJECT-PATH";

/// The text the verification runs over, and whether the host's secret was UTF-8. The host answers
/// an empty, not-live secret for an id it does not hold and leaves the dummy to the verifier, so
/// the plugin swaps in [`DUMMY_SECRET`] whenever the credential is not live or its secret is not
/// text: the work is the same for every id, and the admission mask is unchanged.
fn verification_text(secret: &[u8], live: bool) -> (&str, bool) {
    match std::str::from_utf8(secret) {
        Ok(s) if live && !s.is_empty() => (s, true),
        Ok(_) => (DUMMY_SECRET, true),
        Err(_) => (DUMMY_SECRET, false),
    }
}

/// Allowed clock skew (seconds) between the inbound request's `x-amz-date` and the verifier's clock.
/// AWS itself uses a 5-minute window; matching it rejects replay of a signature captured more than
/// `±CLOCK_SKEW_SECS` ago while tolerating ordinary client/server clock drift. Bounding the age of an
/// accepted signature is the replay defense (busbar does not track nonces).
pub const CLOCK_SKEW_SECS: u64 = 300;

/// Why an inbound SigV4 verification was rejected. EVERY variant is the SAME answer on the wire
/// ([`Judgement::Reject`]): the distinction stays inside this module, or it becomes an oracle (e.g.
/// distinguishing "unknown AccessKeyId" from "bad signature" would let an attacker enumerate valid
/// AccessKeyIds). The variants carry NO secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// No `Authorization` header, or it is not an `AWS4-HMAC-SHA256` credential.
    MissingAuthorization,
    /// The `Authorization` header is present but structurally malformed (bad Credential/SignedHeaders/
    /// Signature, or a Credential scope that is not `.../aws4_request`).
    MalformedAuthorization,
    /// No usable `x-amz-date` (absent, unparseable, or wrong format).
    MissingDate,
    /// `x-amz-date` is outside the ±`CLOCK_SKEW_SECS` window (stale → possible replay, or far future).
    Expired,
    /// `SignedHeaders` is malformed, omits the mandatory `host` name, or names a header absent
    /// from the request.
    SignedHeadersMismatch,
    /// The recomputed signature did not match the one in the `Authorization` header (wrong secret,
    /// tampered request, or — indistinguishably — an unknown AccessKeyId verified against a dummy
    /// secret).
    SignatureMismatch,
    /// The host's crypto answered no verdict (the host's failure, not the client's).
    Crypto,
}

impl VerifyError {
    /// The one reason word the plugin's log names this cause by (never sent to the client).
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

/// The parsed components of an inbound SigV4 `Authorization` header. Its `Debug` withholds the
/// signature (a log line never carries one). [`parse_authorization_header`] answers it borrowed
/// from the header value (`S = &str`); a test may build it owned.
#[derive(Clone, PartialEq, Eq)]
pub struct ParsedAuthHeader<S = String> {
    /// The Credential scope's AccessKeyId: which key the client claims to sign with.
    pub access_key_id: S,
    /// The Credential scope's `YYYYMMDD` date.
    pub datestamp: S,
    /// The Credential scope's region.
    pub region: S,
    /// The Credential scope's service.
    pub service: S,
    /// The lowercase, `;`-joined SignedHeaders list, e.g. `host;x-amz-content-sha256;x-amz-date`.
    pub signed_headers: S,
    /// The hex signature the client computed.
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

/// Parse an inbound `Authorization: AWS4-HMAC-SHA256 Credential=.../..., SignedHeaders=..., Signature=...`
/// header into its components. The scheme is ASCII case-insensitive. Returns `MissingAuthorization`
/// when the value is not an AWS4-HMAC-SHA256 credential at all (so a Bearer/Basic header falls through
/// cleanly), and `MalformedAuthorization` when it claims to be SigV4 but is structurally broken.
///
/// The `Credential` field is `AccessKeyId/datestamp/region/service/aws4_request` — five `/`-separated
/// parts, the last of which MUST be `aws4_request`. The three comma-separated sections
/// (Credential / SignedHeaders / Signature) may carry optional surrounding whitespace, which we trim.
///
/// # Errors
///
/// [`VerifyError::MissingAuthorization`] or [`VerifyError::MalformedAuthorization`], as above.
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

/// An `x-amz-date` (`YYYYMMDD'T'HHMMSS'Z'`, exactly 16 ASCII bytes, every field plain digits) as Unix
/// seconds. `None` for any other shape, an impossible date, a second of 60, or a date before 1970. The
/// plugin's own reader (core knows kinds: the SDK holds only the generic calendar, [`DateTime`]).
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

/// Validate the signed timestamp and scope date. The clock window includes both endpoints.
fn verify_amz_date(amzdate: &str, datestamp: &str, now: u64) -> Result<(), VerifyError> {
    let req_epoch = parse_amz_date(amzdate).ok_or(VerifyError::MissingDate)?;
    if req_epoch.abs_diff(now) > CLOCK_SKEW_SECS {
        return Err(VerifyError::Expired);
    }

    // `parse_amz_date` passed, so `amzdate` is 16 ASCII bytes.
    if datestamp != &amzdate[..8] {
        return Err(VerifyError::MalformedAuthorization);
    }
    Ok(())
}

/// Visit the client's signed names in canonical order, requiring `host` to be among them.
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

/// The fully-assembled inputs for verifying ONE inbound SigV4 request. `canonical_uri` MUST already
/// be URI-encoded the SAME way the signer encodes it (`crate::sigv4::push_canonical_uri`); `canonical_querystring`
/// MUST be `crate::sigv4::push_canonical_query`'s (or empty). `headers` carries the ACTUAL request header
/// values for (at least) every name in the parsed `SignedHeaders` list; extra headers are ignored
/// (only the signed ones enter the canonical request).
pub struct InboundRequest<'a, H = String> {
    /// The request method, as sent.
    pub method: &'a str,
    /// The URI-encoded request path.
    pub canonical_uri: &'a str,
    /// The sorted, encoded query string (or empty).
    pub canonical_querystring: &'a str,
    /// (name, value) pairs from the request; names case-insensitive. Must include every signed header.
    pub headers: &'a [(H, H)],
    /// The hex SHA-256 payload hash the client signed (its `x-amz-content-sha256` header value).
    pub payload_hash: &'a str,
    /// The request's `x-amz-date` (`YYYYMMDDTHHMMSSZ`).
    pub amzdate: &'a str,
}

/// Verify an inbound SigV4 signature against a candidate `secret`, at wall-clock `now` (Unix seconds).
///
/// This is the validating entry point for callers that supply unchecked inputs. It:
///   1. validates `x-amz-date` is within ±`CLOCK_SKEW_SECS` of `now` (replay/skew bound),
///   2. confirms the Credential's `datestamp` agrees with `x-amz-date`'s date (a signer always
///      derives the scope datestamp from the same timestamp),
///   3. requires `SignedHeaders` to be lowercase ASCII and strictly ascending (so it is exactly the list
///      the recomputation signs over) and selects EXACTLY the headers it names from the request
///      (rejecting if any is absent, or if `host` is not among them — `host` MUST be signed), and
///   4. recomputes the signature via [`recipe::verify`] (NO duplicate canonicalization), which
///      compares it to the client's in constant time.
///
/// Returns `Ok(())` only when every check passes. The caller MUST invoke this even for an UNKNOWN
/// AccessKeyId (with the plugin's dummy secret) so the unknown-key and bad-signature paths are
/// timing/response indistinguishable (no AccessKeyId-enumeration oracle).
///
/// # Errors
///
/// The [`VerifyError`] that rejected the request (never surfaced past this module).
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
    // Index borrowed lines by ASCII-case-insensitive name and request position in O(n log n).
    // Each validated signed name selects just its own range, in request order.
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

/// Verify an inbound SigV4 signature whose timestamp (`x-amz-date` vs `now` and `datestamp`) and
/// `SignedHeaders` list have already been validated by the caller, and whose `req.headers` are
/// exactly the request's lines of the signed names, each present (`judge`'s prefilter selects
/// them). The recipe sorts and groups them once; nothing here indexes them again.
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

/// `a` against `b` as ASCII lowercase, byte by byte: the order of the names lowercased, with no
/// lowercased copy of either.
fn cmp_ascii_ci(a: &str, b: &str) -> Ordering {
    #[cfg(test)]
    tests::NAME_COMPARISONS.with(|count| count.set(count.get() + 1));

    a.bytes()
        .map(|c| c.to_ascii_lowercase())
        .cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

/// A borrowed header name matched ASCII case-insensitively.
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

/// A header value as the kernel's `HeaderValue::to_str` read it: the text when every byte is
/// visible ASCII (or a tab), else `None` (the kernel then treated the value as absent).
fn header_str(v: &[u8]) -> Option<&str> {
    if v.iter().all(|&b| b == b'\t' || (0x20..0x7f).contains(&b)) {
        std::str::from_utf8(v).ok()
    } else {
        None
    }
}

/// One `verify`'s request, as the check reads it: the facts the host hands in, raw as received.
/// Its `Debug` prints the method, the path, the field NAMES and the body's length only: the
/// `authorization` and `x-amz-security-token` values (and the query and body) carry credentials.
#[derive(Clone, Default)]
pub struct Request<'a> {
    /// The method, as given.
    pub method: &'a [u8],
    /// The path, raw as received.
    pub path: &'a [u8],
    /// The query without `?`, raw as received; `None` = none.
    pub query: Option<&'a [u8]>,
    /// Every field line, in the order presented: (name, value). Held inline for up to 32 lines, so
    /// a `verify` call allocates nothing for them.
    pub lines: SmallVec<[(&'a [u8], &'a [u8]); 32]>,
    /// The whole body; `None` = the host lent none.
    pub body: Option<&'a [u8]>,
    /// Wall-clock seconds, read once by the host for this call.
    pub now: u64,
    /// The request's authority (`host[:port]`), as the host lends it: an HTTP/2 request carries
    /// its host here (`:authority`), never as a `host` line. Empty = none lent.
    pub authority: &'a [u8],
}

/// The field NAMES of a request's lines, as `Debug` prints them (their values are credentials).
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
    /// The FIRST line named `name` (ASCII case-insensitive): what the kernel's `HeaderMap::get`
    /// answered.
    fn first(&self, name: &str) -> Option<&[u8]> {
        for (n, v) in &self.lines {
            if n.eq_ignore_ascii_case(name.as_bytes()) {
                return Some(*v);
            }
        }
        None
    }

    /// Whether any line is named `name` (the kernel's `HeaderMap::contains_key`).
    fn has(&self, name: &str) -> bool {
        self.first(name).is_some()
    }
}

/// The request's inbound AWS SigV4 `Authorization` value (`AWS4-HMAC-SHA256 ...`), the kernel's
/// `has_sigv4_authorization`: the FIRST `authorization` line when, trimmed at the start, it opens
/// with the whole scheme token, compared ASCII case-insensitively before decoding the parameters.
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

/// What the issued-credential lookup has answered so far (IF §8.3 `ISSUED_WANTED`): core looks the
/// secret up under this plugin's `D_ISSUED_KIND` and calls `verify` again with it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Issued<'a> {
    /// The first call: nothing looked up. The check runs up to the lookup and asks for it.
    Asked,
    /// The second call: the secret access key core holds under the AccessKeyId. Empty when core
    /// holds none for it (an unknown id, a disabled or revoked key).
    Looked(&'a [u8]),
}

/// Never the secret: a `Looked` key renders as its length alone.
impl fmt::Debug for Issued<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Asked => f.write_str("Asked"),
            Self::Looked(secret) => write!(f, "Looked(<{} bytes redacted>)", secret.len()),
        }
    }
}

/// The check's answer for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgement<'a> {
    /// Not this plugin's credential (no SigV4 `Authorization`): the next module tries.
    Pass,
    /// A SigV4 credential that does not verify, for ANY reason: the one opaque 401.
    Reject,
    /// Verified, and the credential is live: the identity's subject is the AccessKeyId.
    Identity(&'a str),
    /// The request is well formed and names this AccessKeyId: look its secret up and ask again.
    Wanted(&'a str),
}

/// The longest AccessKeyId AWS issues: a longer one is declined before it is looked up.
const ACCESS_KEY_ID_MAX: usize = 128;

/// How many characters of a client's AccessKeyId a log line carries.
const ACCESS_KEY_ID_LOG_CAP: usize = ACCESS_KEY_ID_MAX;

/// The client's AccessKeyId as the log carries it, written straight into the log line: its first
/// [`ACCESS_KEY_ID_LOG_CAP`] characters, escaped (`char::escape_debug`), so a tab, a quote or a
/// megabyte of text in the header cannot forge a field or flood the log.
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

/// One log line of this plugin's own: `what`, its reason and, when provided, the quoted, escaped,
/// capped AccessKeyId. Never a signature, a secret, a token or a body.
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

/// A REJECT, its reason logged at `info` in the plugin's own log: an end-user decline. The client
/// still gets the one opaque 401.
fn reject(env: &impl Env, reason: &'static str) -> Judgement<'static> {
    logged(env, level::INFO, "declined", reason, None);
    Judgement::Reject
}

/// Only core's continuation of the same immutable request can reuse the signed payload
/// hash checked before lookup. A standalone request needs a check even with a supplied key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Payload {
    Check,
    CheckedBeforeLookup,
}

/// Judge one request. Bind the payload before asking for the issued credential. On return
/// from lookup, verify the signature over the same signed headers and payload hash.
pub(crate) fn judge<'r>(
    env: &impl Env,
    req: &'r Request<'_>,
    issued: Issued<'_>,
    payload: Payload,
) -> Judgement<'r> {
    let Some(line) = sigv4_line(req) else {
        return Judgement::Pass;
    };
    // Read as visible ASCII, then parsed: either failing is the same decline.
    let Some(Ok(parsed)) = header_str(line).map(parse_authorization_header) else {
        return reject(env, "unparseable SigV4 authorization");
    };
    // An AccessKeyId longer than any AWS or core issues can name no credential: it is declined
    // here, so it is never sent to core as the id to look up.
    if parsed.access_key_id.len() > ACCESS_KEY_ID_MAX {
        return reject_with_id(
            env,
            VerifyError::MalformedAuthorization,
            parsed.access_key_id,
        );
    }
    if !req.has(X_AMZ_CONTENT_SHA256) || !req.has(X_AMZ_DATE) {
        return reject(env, "no x-amz-content-sha256 or x-amz-date line");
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

    // PREFILTER: only the headers named in `SignedHeaders` (names matched ASCII case-insensitively), each value read as the
    // kernel's `HeaderValue::to_str` read it (a signed name's value that is not visible ASCII rejects).
    // Borrowed from the request: every name match below is ASCII case-insensitive.
    // Validate the order before using the client's names as a binary-search index.
    let mut signed_names: SmallVec<[(&str, bool); 16]> = SmallVec::new();
    if let Err(error) = validate_signed_headers(parsed.signed_headers, |name| {
        signed_names.push((name, false));
    }) {
        return reject_with_id(env, error, parsed.access_key_id);
    }
    let mut headers: SmallVec<[(&str, &str); 24]> = SmallVec::new();
    for (name, value) in &req.lines {
        let Ok(name) = std::str::from_utf8(name) else {
            continue;
        };
        let Ok(index) = signed_names.binary_search_by(|(signed, _)| cmp_ascii_ci(signed, name))
        else {
            continue;
        };
        // A line of a signed name must enter the verified set: leaving one out would verify the
        // signature over fewer lines than the request carries (and such a value cannot verify).
        let Some(value) = header_str(value) else {
            return reject(env, "a signed header value is not visible ASCII");
        };
        signed_names[index].1 = true;
        headers.push((name, value));
    }
    let signed_value = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    };

    let Some(payload_hash) = signed_value(X_AMZ_CONTENT_SHA256) else {
        return reject(env, "x-amz-content-sha256 is not signed");
    };

    if payload_hash.eq_ignore_ascii_case(UNSIGNED_PAYLOAD) {
        return reject(env, "unsigned payload refused");
    }

    let Some(amzdate) = signed_value(X_AMZ_DATE) else {
        return reject(env, "x-amz-date is not signed");
    };
    if let Err(error) = verify_amz_date(amzdate, parsed.datestamp, req.now) {
        return reject_with_id(env, error, parsed.access_key_id);
    }

    for (name, present) in signed_names {
        if present {
            continue;
        }
        // When HTTP/2 supplies the host in `:authority`, use it for an absent `host` line.
        if name == "host" {
            if let Some(authority) = header_str(req.authority).filter(|a| !a.is_empty()) {
                headers.push(("host", authority));
                continue;
            }
        }
        return reject_with_id(
            env,
            VerifyError::SignedHeadersMismatch,
            parsed.access_key_id,
        );
    }

    let Some(mut declared) = <[u8; 64]>::try_from(payload_hash.as_bytes())
        .ok()
        .filter(|bytes| bytes.iter().all(u8::is_ascii_hexdigit))
    else {
        return reject(env, "payload hash mismatch");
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
        let Ok(digest) = env.sha256(body) else {
            return crypto_unavailable(env, None);
        };
        let actual = Hex64::of(&digest);
        declared.make_ascii_lowercase();
        if !ct_eq(actual.as_str().as_bytes(), &declared) {
            return reject(env, "payload hash mismatch");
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

    // The first call asks for the secret after the prefilter and before canonicalization. Core
    // answers an empty secret in equal time for an unknown AccessKeyId. The second call runs
    // the same signature check with the plugin's dummy secret (`verification_text`).
    let secret = match issued {
        Issued::Asked => return Judgement::Wanted(parsed.access_key_id),
        Issued::Looked(secret) => secret,
    };

    let path = if path.is_empty() { "/" } else { path };
    let mut canonical_uri = Page::new();
    push_canonical_uri(&mut canonical_uri, path, parsed.service);
    let mut canonical_qs = Page::new();
    push_canonical_query(&mut canonical_qs, query);
    let inbound = InboundRequest {
        method,
        canonical_uri: &canonical_uri,
        canonical_querystring: &canonical_qs,
        headers: headers.as_slice(),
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

/// A REJECT because the host's crypto answered no verdict: the host's failure, logged at `warn`.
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
