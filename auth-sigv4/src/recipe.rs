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
use crate::text::{Page, Wide};

/// The request a signature covers. `headers` are (name, value) pairs in any order; names are
/// case-insensitive and values are normalized here, so a caller lends what it was sent.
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

/// [`derive_day_key`] over a sealed credential.
#[cfg(test)]
pub(crate) fn day_key(secret: &Cred, date: &str, region: &str, service: &str) -> SealedValue {
    derive_day_key(Secret::Own(secret), date, region, service)
}

/// One header line of the canonical request: where its lowercased name and its value sit in the
/// buffers the lines were written to, and its place in the request (a duplicate name keeps its
/// values in request order).
struct Line {
    name: (usize, usize),
    value: Value,
    order: usize,
}

/// A header value: normalized text in the value buffer, or the sealed session token.
enum Value {
    Text((usize, usize)),
    Token,
}

/// The string to sign for `r`; the `SignedHeaders` list is written to `signed_headers`.
fn string_to_sign<H: AsRef<str>>(
    r: &Aws4Request<'_, H>,
    token: Option<Token<'_>>,
    signed_headers: &mut Page,
) -> Result<SealedValue, Refused> {
    let mut names = Wide::new();
    let mut values = Wide::new();
    let mut lines: SmallVec<[Line; 24]> = SmallVec::new();
    for (name, value) in r.headers {
        let name = name.as_ref();
        if token.is_some() && name.eq_ignore_ascii_case(X_AMZ_SECURITY_TOKEN) {
            continue;
        }
        let (name_from, value_from) = (names.len(), values.len());
        names.push_lower(name);
        values.push_spaced(value.as_ref());
        lines.push(Line {
            name: (name_from, names.len()),
            value: Value::Text((value_from, values.len())),
            order: lines.len(),
        });
    }
    let mut sealed_token = None;
    match token {
        Some(Token::Own(cred)) => {
            if !cred.is_text() {
                return Err(Refused("the session token is not text"));
            }
            sealed_token = Some(cred.normalize_ascii_spaces());
            let name_from = names.len();
            names.push_str(X_AMZ_SECURITY_TOKEN);
            lines.push(Line {
                name: (name_from, names.len()),
                value: Value::Token,
                order: lines.len(),
            });
        }
        Some(Token::Lent(text)) => {
            let (name_from, value_from) = (names.len(), values.len());
            names.push_str(X_AMZ_SECURITY_TOKEN);
            values.push_spaced(text);
            lines.push(Line {
                name: (name_from, names.len()),
                value: Value::Text((value_from, values.len())),
                order: lines.len(),
            });
        }
        None => {}
    }
    let (name_bytes, value_bytes) = (names.as_bytes(), values.as_bytes());
    // Order by name; a duplicate name keeps its values in request order.
    lines.sort_unstable_by(|a, b| {
        name_bytes[a.name.0..a.name.1]
            .cmp(&name_bytes[b.name.0..b.name.1])
            .then(a.order.cmp(&b.order))
    });
    let mut canonical: SmallVec<[Part<'_>; 64]> = SmallVec::new();
    let mut previous: Option<&[u8]> = None;
    for line in &lines {
        let name = &name_bytes[line.name.0..line.name.1];
        if previous == Some(name) {
            out.public(b",");
        } else {
            if previous.is_some() {
                out.public(b"\n");
            }
            canonical.push(Part::Public(name));
            canonical.push(Part::Public(b":"));
            signed_headers.push_str(&names[line.name.0..line.name.1]);
        }
        match (&line.value, &sealed_token) {
            (Value::Text(range), _) => canonical.push(Part::Public(&value_bytes[range.0..range.1])),
            (Value::Token, Some(sealed)) => canonical.push(Part::Value(sealed)),
            (Value::Token, None) => {}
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
        Part::Value(&hash),
    ]))
}

/// Sign `request` under `key`, writing the `SignedHeaders` list to `signed_headers`.
pub(crate) fn sign_into<H: AsRef<str>>(
    key: &SealedValue,
    request: &Aws4Request<'_, H>,
    token: Option<Token<'_>>,
    signed_headers: &mut Page,
) -> Result<SealedValue, Refused> {
    let text = string_to_sign(request, token, signed_headers)?;
    Ok(key.hmac_sha256(&text).hex_lower())
}

/// [`sign_into`] with the list returned beside the signature.
#[cfg(test)]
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

/// Whether `presented` is the signature `request` carries under the day key `secret` derives.
pub(crate) fn verify<H: AsRef<str>>(
    secret: Secret<'_>,
    request: &Aws4Request<'_, H>,
    presented: &str,
) -> bool {
    let key = derive_day_key(secret, request.datestamp, request.region, request.service);
    let mut signed_headers = Page::new();
    sign_into(&key, request, None, &mut signed_headers)
        .is_ok_and(|signature| signature.verify_eq(presented.as_bytes()))
}

#[cfg(test)]
#[path = "tests/recipe_tests.rs"]
mod tests;
