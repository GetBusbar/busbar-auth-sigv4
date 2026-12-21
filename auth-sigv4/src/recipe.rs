// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SigV4 canonical-request framing, key derivation, signing, and verification over [`Env`].
//! The canonical request, seed, day key, and raw MAC live in self-wiping buffers (`Canon`, `Page`,
//! `Key32`) because signed headers or queries may contain credentials or session tokens.

use std::{cmp::Ordering, collections::BTreeMap, fmt::Write as _};

use busbar_plugin_sdk::host::{ct_eq, CryptoErr};

use crate::crypto::{Env, Key32};
use crate::inbound::X_AMZ_SECURITY_TOKEN;
use crate::sigv4::{Hex64, SIGNATURE_TERMINATION, SIGV4_ALGORITHM};
use crate::text::{Canon, Page, Wide};

/// Request inputs for signing or verification; header names are case-insensitive and normalized here.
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

#[cfg(test)]
pub(crate) struct Signature {
    pub signature: String,
    pub signed_headers: String,
}

/// Derives the SigV4 day key (kDate -> kRegion -> kService -> kSigning) in place into `out`
/// using only wiped buffers so no key material is moved by value.
pub(crate) fn derive_day_key(
    env: &impl Env,
    secret: &str,
    date: &str,
    region: &str,
    service: &str,
    out: &mut Key32,
) -> Result<(), CryptoErr> {
    let mut seed = Page::new();
    seed.push_str("AWS4");
    seed.push_str(secret);
    let mut spare = Key32::empty();
    env.hmac_sha256(seed.as_bytes(), date.as_bytes(), &mut spare)?;
    env.hmac_sha256(spare.as_bytes(), region.as_bytes(), out)?;
    env.hmac_sha256(out.as_bytes(), service.as_bytes(), &mut spare)?;
    env.hmac_sha256(spare.as_bytes(), SIGNATURE_TERMINATION.as_bytes(), out)
}

fn lower(name: &str) -> impl Iterator<Item = char> + '_ {
    name.chars().flat_map(char::to_lowercase)
}

struct HeaderName<'a>(&'a str);

impl Ord for HeaderName<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        lower(self.0).cmp(lower(other.0))
    }
}

impl PartialOrd for HeaderName<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for HeaderName<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for HeaderName<'_> {}

/// Builds the string to sign and writes `SignedHeaders` into `signed_headers`.
/// When `token` is `Some`, it replaces any caller-sent `x-amz-security-token` header.
fn string_to_sign<H: AsRef<str>>(
    env: &impl Env,
    r: &Aws4Request<'_, H>,
    token: Option<&str>,
    signed_headers: &mut Page,
) -> Result<Wide, CryptoErr> {
    let mut lines = BTreeMap::new();
    for (position, (name, value)) in r.headers.iter().enumerate() {
        let name = name.as_ref();
        if token.is_none() || !name.eq_ignore_ascii_case(X_AMZ_SECURITY_TOKEN) {
            lines.insert((HeaderName(name), position), value.as_ref());
        }
    }
    if let Some(text) = token {
        lines.insert((HeaderName(X_AMZ_SECURITY_TOKEN), r.headers.len()), text);
    }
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
    let mut previous = None;
    for ((name, _), value) in lines {
        if previous.as_ref() == Some(&name) {
            request.push(',');
        } else {
            if previous.is_some() {
                request.push('\n');
                signed_headers.push(';');
            }
            request.push_lower(name.0);
            request.push(':');
            signed_headers.push_lower(name.0);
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

/// Recomputes the signature under `secret` and compares it to `presented` in constant time.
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
