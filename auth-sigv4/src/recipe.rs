// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SigV4 framing and key derivation owned by this auth plugin. All computed credential
//! material stays in the SDK's guarded values, including canonicalized session tokens.
//!
//! THE CANONICAL REQUEST'S CUSTODY: it is composed and hashed inside the SDK's wiped values
//! ([`SealedValue`]) whenever any byte of it could be credential material: a session token, a
//! query (a presigned URL carries its signature and token there), or the value of any signed
//! header outside [`PUBLIC_HEADERS`] (an `x-amz-*` line can carry an SSE-C key or a forwarded
//! token). Only when every byte is a public request fact is it streamed straight into a SHA-256
//! context instead (the same bytes, so the same digest), with no intermediate copy. The day key,
//! the string-to-sign's HMAC and the signature stay in the SDK's sealed values on every path.

use std::borrow::Cow;

use busbar_contract::abi::sdk::chip::{CredentialPart as Part, Digest, Refused, SealedValue};
use busbar_contract::abi::sdk::cred::Cred;
use smallvec::SmallVec;
#[cfg(test)]
use zeroize::Zeroizing;

use crate::inbound::X_AMZ_SECURITY_TOKEN;
use crate::sigv4::{SIGNATURE_TERMINATION, SIGV4_ALGORITHM};
use crate::small::Small;

pub(crate) struct Aws4Request<'a, H = String> {
    pub region: &'a str,
    pub service: &'a str,
    pub method: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub headers: &'a [(H, H)],
    pub payload_hash: &'a str,
    pub amzdate: &'a str,
    pub datestamp: &'a str,
}

/// What a signature is keyed by: an operator's sealed credential, or the secret bytes a caller or
/// the host lent for this one call (never copied: the sealed key is composed straight from them).
#[derive(Clone, Copy)]
pub(crate) enum Secret<'a> {
    /// The operator's own credential, sealed at open.
    Own(&'a Cred),
    /// Secret bytes lent for this call.
    Lent(&'a [u8]),
}

/// A session token, signed as the `x-amz-security-token` header.
#[derive(Clone, Copy)]
pub(crate) enum Token<'a> {
    /// The operator's own token, sealed at open.
    Own(&'a Cred),
    /// A token lent for this call.
    Lent(&'a str),
}

/// A signature, and the `SignedHeaders` list it covers.
#[cfg(test)]
pub(crate) struct Signature {
    pub signature: SealedValue,
    pub signed_headers: String,
}

fn public(bytes: &[u8]) -> SealedValue {
    SealedValue::compose(&[Part::Public(bytes)])
}

/// The day key for `date`, `region` and `service` under `secret`.
pub(crate) fn derive_day_key(
    secret: Secret<'_>,
    date: &str,
    region: &str,
    service: &str,
) -> SealedValue {
    let secret = match secret {
        Secret::Own(cred) => Part::Credential(cred),
        Secret::Lent(bytes) => Part::Public(bytes),
    };
    let mut key = SealedValue::compose(&[Part::Public(b"AWS4"), secret]);
    for component in [date, region, service, SIGNATURE_TERMINATION] {
        key = key.hmac_sha256(&public(component.as_bytes()));
    }
    key
}

/// The signed header names whose values never carry credential material: request facts every
/// SigV4 client sends in the clear. A canonical request whose signed names are all here (and that
/// has no query and no session token) is hashed outside the SDK's wiped custody (module docs).
/// Exact lowercase names, never a prefix.
const PUBLIC_HEADERS: [&str; 12] = [
    "accept",
    "amz-sdk-invocation-id",
    "amz-sdk-request",
    "content-length",
    "content-md5",
    "content-type",
    "host",
    "user-agent",
    "x-amz-api-version",
    "x-amz-content-sha256",
    "x-amz-date",
    "x-amz-target",
];

/// One canonical header: its lowercase name and its value as sent, or the session token's slot.
enum Value<'a> {
    Sent(&'a str),
    Token,
}

impl Default for Value<'_> {
    /// A placeholder slot of an inline list (never read).
    fn default() -> Self {
        Self::Sent("")
    }
}

/// The signed lines a request is expected to carry at most without a heap list.
const INLINE_LINES: usize = 8;

/// `name` lowercased as `str::to_lowercase` lowercases it, borrowed when it already is.
fn lowercase(name: &str) -> Cow<'_, str> {
    if name.is_ascii() {
        if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        }
    } else {
        Cow::Owned(name.to_lowercase())
    }
}

/// Where the canonical request's bytes go: public bytes, and the session token's normalized value.
trait Canonical {
    fn public(&mut self, bytes: &[u8]);
    fn token(&mut self);
}

/// `value` trimmed of ASCII spaces with interior runs collapsed to one (exactly
/// `Cred::normalize_ascii_spaces`: only `b' '` is a space), emitted as runs.
fn normalized(out: &mut impl Canonical, value: &[u8]) {
    let mut wrote = false;
    for run in value.split(|&b| b == b' ').filter(|run| !run.is_empty()) {
        if wrote {
            out.public(b" ");
        }
        out.public(run);
        wrote = true;
    }
}

/// The canonical request (method, URI, query, headers, signed names, payload hash) into `out`.
fn emit(
    out: &mut impl Canonical,
    r: &Aws4Request<'_, impl AsRef<str>>,
    headers: &[(Cow<'_, str>, Value<'_>)],
    signed_headers: &str,
) {
    out.public(r.method.as_bytes());
    out.public(b"\n");
    out.public(r.canonical_uri.as_bytes());
    out.public(b"\n");
    out.public(r.canonical_query.as_bytes());
    out.public(b"\n");
    let mut previous: Option<&str> = None;
    for (name, value) in headers {
        if previous == Some(name) {
            out.public(b",");
        } else {
            if previous.is_some() {
                out.public(b"\n");
            }
            out.public(name.as_bytes());
            out.public(b":");
        }
        match value {
            Value::Sent(v) => normalized(out, v.as_bytes()),
            Value::Token => out.token(),
        }
        previous = Some(name);
    }
    if previous.is_some() {
        out.public(b"\n");
    }
    out.public(b"\n");
    out.public(signed_headers.as_bytes());
    out.public(b"\n");
    out.public(r.payload_hash.as_bytes());
}

/// Public bytes straight into SHA-256 (no copy).
struct Hashed(ring::digest::Context);

impl Canonical for Hashed {
    fn public(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
    fn token(&mut self) {
        unreachable!("a canonical request with a session token is never hashed in the clear")
    }
}

/// Bytes into one wiped buffer; the token's place is recorded, its bytes never enter it.
struct Sealed {
    bytes: Zeroizing<Vec<u8>>,
    token_at: Option<usize>,
}

impl Canonical for Sealed {
    fn public(&mut self, bytes: &[u8]) {
        // The buffer is sized up front (`sealed_capacity`), so this never moves bytes into a new
        // allocation and leaves the old one unwiped.
        debug_assert!(self.bytes.len() + bytes.len() <= self.bytes.capacity());
        busbar_contract::secure::append(&mut self.bytes, bytes);
    }
    fn token(&mut self) {
        self.token_at = Some(self.bytes.len());
    }
}

fn string_to_sign<H: AsRef<str>>(
    r: &Aws4Request<'_, H>,
    token: Option<&Cred>,
) -> Result<(SealedValue, String), Refused> {
    let mut headers: Small<(Cow<'_, str>, Value<'_>), INLINE_LINES> =
        Small::with_capacity(r.headers.len() + usize::from(token.is_some()));
    for (name, value) in r.headers {
        let (name, value) = (name.as_ref(), value.as_ref());
        if token.is_none() || !name.eq_ignore_ascii_case(X_AMZ_SECURITY_TOKEN) {
            headers.push((lowercase(name), Value::Sent(value)));
        }
    }
    let token = match token {
        Some(token) if !token.is_text() => return Err(Refused("the session token is not text")),
        Some(token) => {
            headers.push((Cow::Borrowed(X_AMZ_SECURITY_TOKEN), Value::Token));
            Some(token.normalize_ascii_spaces())
        }
        None => None,
    };
    // Stable order preserves duplicate header values in their wire order.
    headers.as_mut_slice().sort_by(|a, b| a.0.cmp(&b.0));
    let headers = headers.as_slice();

    let mut signed_headers = String::with_capacity(
        headers
            .iter()
            .map(|(name, _)| name.len() + 1)
            .sum::<usize>(),
    );
    let mut previous: Option<&str> = None;
    for (name, _) in headers {
        if previous != Some(name) {
            if previous.is_some() {
                signed_headers.push(';');
            }
            signed_headers.push_str(name);
        }
        previous = Some(name);
    }

    let in_the_clear = token.is_none()
        && r.canonical_query.is_empty()
        && headers
            .iter()
            .all(|(name, _)| PUBLIC_HEADERS.contains(&name.as_ref()));
    let prefix: [&[u8]; 10] = [
        SIGV4_ALGORITHM.as_bytes(),
        b"\n",
        r.amzdate.as_bytes(),
        b"\n",
        r.datestamp.as_bytes(),
        b"/",
        r.region.as_bytes(),
        b"/",
        r.service.as_bytes(),
        b"/",
    ];
    let text = if in_the_clear {
        let mut hashed = Hashed(ring::digest::Context::new(&ring::digest::SHA256));
        emit(&mut hashed, r, headers, &signed_headers);
        let mut hash = [0_u8; 64];
        hex::encode_to_slice(hashed.0.finish(), &mut hash).expect("64 hex digits");
        compose_text(&prefix, Part::Public(&hash))
    } else {
        let mut sealed = Sealed {
            bytes: Zeroizing::new(Vec::with_capacity(sealed_capacity(
                r,
                headers,
                &signed_headers,
            ))),
            token_at: None,
        };
        emit(&mut sealed, r, headers, &signed_headers);
        let request = match (sealed.token_at, &token) {
            (Some(at), Some(token)) => SealedValue::compose(&[
                Part::Public(&sealed.bytes[..at]),
                Part::Value(token),
                Part::Public(&sealed.bytes[at..]),
            ]),
            _ => SealedValue::compose(&[Part::Public(&sealed.bytes)]),
        };
        let hash = request.digest(Digest::Sha256).hex_lower();
        compose_text(&prefix, Part::Value(&hash))
    };
    Ok((text, signed_headers))
}

/// The string-to-sign: `prefix`, the scope's termination and the canonical request's hash.
fn compose_text(prefix: &[&[u8]; 10], hash: Part<'_>) -> SealedValue {
    SealedValue::compose(&[
        Part::Public(prefix[0]),
        Part::Public(prefix[1]),
        Part::Public(prefix[2]),
        Part::Public(prefix[3]),
        Part::Public(prefix[4]),
        Part::Public(prefix[5]),
        Part::Public(prefix[6]),
        Part::Public(prefix[7]),
        Part::Public(prefix[8]),
        Part::Public(prefix[9]),
        Part::Public(SIGNATURE_TERMINATION.as_bytes()),
        Part::Public(b"\n"),
        hash,
    ])
}

/// An upper bound of the canonical request's public bytes (each value counted unnormalized).
fn sealed_capacity<H: AsRef<str>>(
    r: &Aws4Request<'_, H>,
    headers: &[(Cow<'_, str>, Value<'_>)],
    signed_headers: &str,
) -> usize {
    let lines: usize = headers
        .iter()
        .map(|(name, value)| {
            name.len()
                + 2
                + match value {
                    Value::Sent(v) => v.len(),
                    Value::Token => 0,
                }
        })
        .sum();
    r.method.len()
        + r.canonical_uri.len()
        + r.canonical_query.len()
        + lines
        + signed_headers.len()
        + r.payload_hash.len()
        + 6
}

pub(crate) fn sign<H: AsRef<str>>(
    key: &SealedValue,
    request: &Aws4Request<'_, H>,
    token: Option<&Cred>,
) -> Result<Signature, Refused> {
    let mut signed_headers = Page::new();
    let signature = sign_into(key, request, token.map(Token::Own), &mut signed_headers)?;
    Ok(Signature {
        signature,
        signed_headers: signed_headers.to_string(),
    })
}

pub(crate) fn verify<H: AsRef<str>>(
    secret: &Cred,
    request: &Aws4Request<'_, H>,
    presented: &str,
) -> bool {
    let key = day_key(secret, request.datestamp, request.region, request.service);
    sign(&key, request, None).is_ok_and(|signed| signed.signature.verify_eq(presented.as_bytes()))
}

#[cfg(test)]
#[path = "tests/recipe_tests.rs"]
mod tests;
