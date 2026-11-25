// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SigV4 framing and key derivation owned by this auth plugin, over the host's crypto
//! ([`Env`]): the day key is an HMAC chain, the canonical request is hashed with the host's
//! SHA-256 and the signature is the host's HMAC over the string to sign.
//!
//! THE CANONICAL REQUEST'S CUSTODY: it is composed once, in a [`Canon`] (wiped), because any byte
//! of it may be credential material: a session token, a query (a presigned URL carries its
//! signature and token there), or the value of a signed `x-amz-*` line (an SSE-C key, a forwarded
//! token). The day key and the signature's raw bytes live in [`Key32`] (wiped on drop), and the
//! derivation seed in a [`Page`] (wiped).

use std::fmt::Write as _;

use busbar_plugin_abi::host::{ct_eq, CryptoErr};
use smallvec::SmallVec;

use crate::crypto::{Env, Key32};
use crate::inbound::X_AMZ_SECURITY_TOKEN;
use crate::sigv4::{Hex64, SIGNATURE_TERMINATION, SIGV4_ALGORITHM};
use crate::text::{Canon, Page, Wide};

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

/// A signature, and the `SignedHeaders` list it covers.
#[cfg(test)]
pub(crate) struct Signature {
    pub signature: String,
    pub signed_headers: String,
}

/// The day key for `date`, `region` and `service` under the secret access key `secret`, written in place into
/// `out`. The chain (kDate, kRegion, kService, kSigning) runs through one pair of wiped holders, `out` and a
/// local spare, taking turns: no key is returned or moved by value.
///
/// # Errors
///
/// The host's crypto error; `out` then holds no finished key (the caller drops it, wiped).
pub(crate) fn derive_day_key(
    env: &impl Env,
    secret: &str,
    date: &str,
    region: &str,
    service: &str,
    out: &mut Key32,
) -> Result<(), CryptoErr> {
    // The seed is built on the stack and wiped when this returns: no heap for a secret under 252 bytes.
    let mut seed = Page::new();
    seed.push_str("AWS4");
    seed.push_str(secret);
    let mut spare = Key32::empty();
    env.hmac_sha256(seed.as_bytes(), date.as_bytes(), &mut spare)?;
    env.hmac_sha256(spare.as_bytes(), region.as_bytes(), out)?;
    env.hmac_sha256(out.as_bytes(), service.as_bytes(), &mut spare)?;
    env.hmac_sha256(spare.as_bytes(), SIGNATURE_TERMINATION.as_bytes(), out)
}

/// `name` lowercased, a character at a time: the order and the identity of a canonical header
/// name, with no lowercased copy of it (the order of the characters is the order of their UTF-8).
fn lower(name: &str) -> impl Iterator<Item = char> + '_ {
    name.chars().flat_map(char::to_lowercase)
}

/// One header line of the canonical request, borrowed from the request: its position in the
/// request (the order of a repeated name's values), its name and its value.
type Line<'a> = (usize, &'a str, &'a str);

/// Order `lines` by lowercased name, a repeated name's values kept in request order: one sort
/// (`O(n log n)`; the inbound check runs this over lines a client chooses before any credential
/// is known), nothing copied until the canonical request is written.
fn order_lines(lines: &mut SmallVec<[Line<'_>; 24]>) {
    lines.sort_unstable_by(|a, b| lower(a.1).cmp(lower(b.1)).then(a.0.cmp(&b.0)));
}

/// The string to sign for `r`; the `SignedHeaders` list is written to `signed_headers`. `token`
/// is the session token, signed as the `x-amz-security-token` line in place of any sent one.
fn string_to_sign<H: AsRef<str>>(
    env: &impl Env,
    r: &Aws4Request<'_, H>,
    token: Option<&str>,
    signed_headers: &mut Page,
) -> Result<Wide, CryptoErr> {
    let mut lines: SmallVec<[Line<'_>; 24]> = SmallVec::new();
    for (name, value) in r.headers {
        let name = name.as_ref();
        if token.is_none() || !name.eq_ignore_ascii_case(X_AMZ_SECURITY_TOKEN) {
            lines.push((lines.len(), name, value.as_ref()));
        }
    }
    if let Some(text) = token {
        lines.push((lines.len(), X_AMZ_SECURITY_TOKEN, text));
    }
    order_lines(&mut lines);
    // The canonical request, written once: each header line straight into it, each name into the
    // `SignedHeaders` list beside it.
    let mut request = Canon::new();
    for part in [
        r.method,
        "\n",
        r.canonical_uri,
        "\n",
        r.canonical_query,
        "\n",
    ] {
        request.push_str(part);
    }
    let mut previous: Option<&str> = None;
    for &(_, name, value) in &lines {
        if previous.is_some_and(|before| lower(before).eq(lower(name))) {
            request.push(',');
        } else {
            if previous.is_some() {
                request.push('\n');
                signed_headers.push(';');
            }
            request.push_lower(name);
            request.push(':');
            signed_headers.push_lower(name);
        }
        request.push_spaced(value);
        previous = Some(name);
    }
    if previous.is_some() {
        request.push('\n');
    }
    for part in ["\n", signed_headers.as_str(), "\n", r.payload_hash] {
        request.push_str(part);
    }
    let hash = Hex64::of(&env.sha256(request.as_bytes())?);
    let mut text = Wide::new();
    let _ = write!(
        text,
        "{SIGV4_ALGORITHM}\n{}\n{}/{}/{}/{SIGNATURE_TERMINATION}\n{}",
        r.amzdate,
        r.datestamp,
        r.region,
        r.service,
        hash.as_str()
    );
    Ok(text)
}

/// Sign `request` under `key`, writing the `SignedHeaders` list to `signed_headers`: the
/// lowercase-hex signature.
///
/// # Errors
///
/// The host's crypto error.
pub(crate) fn sign_into<H: AsRef<str>>(
    env: &impl Env,
    key: &Key32,
    request: &Aws4Request<'_, H>,
    token: Option<&str>,
    signed_headers: &mut Page,
) -> Result<Hex64, CryptoErr> {
    let text = string_to_sign(env, request, token, signed_headers)?;
    let mut mac = Key32::empty();
    env.hmac_sha256(key.as_bytes(), text.as_bytes(), &mut mac)?;
    Ok(Hex64::of(mac.as_bytes()))
}

/// [`sign_into`] with the list returned beside the signature.
#[cfg(test)]
pub(crate) fn sign<H: AsRef<str>>(
    env: &impl Env,
    key: &Key32,
    request: &Aws4Request<'_, H>,
    token: Option<&str>,
) -> Result<Signature, CryptoErr> {
    let mut signed_headers = Page::new();
    let signature = sign_into(env, key, request, token, &mut signed_headers)?;
    Ok(Signature {
        signature: signature.as_str().to_owned(),
        signed_headers: signed_headers.as_str().to_owned(),
    })
}

/// Whether `presented` is the signature `request` carries under the day key `secret` derives,
/// compared in constant time.
///
/// # Errors
///
/// The host's crypto error: no verdict.
pub(crate) fn verify<H: AsRef<str>>(
    env: &impl Env,
    secret: &str,
    request: &Aws4Request<'_, H>,
    presented: &str,
) -> Result<bool, CryptoErr> {
    let mut key = Key32::empty();
    derive_day_key(
        env,
        secret,
        request.datestamp,
        request.region,
        request.service,
        &mut key,
    )?;
    let mut signed_headers = Page::new();
    let signature = sign_into(env, &key, request, None, &mut signed_headers)?;
    Ok(ct_eq(signature.as_str().as_bytes(), presented.as_bytes()))
}

#[cfg(test)]
#[path = "tests/recipe_tests.rs"]
mod tests;
