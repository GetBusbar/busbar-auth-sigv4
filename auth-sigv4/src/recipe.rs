// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SigV4 framing and key derivation owned by this auth plugin, over the host's crypto
//! ([`Env`]): the day key is an HMAC chain, the canonical request is hashed with the host's
//! SHA-256 and the signature is the host's HMAC over the string to sign.
//!
//! THE CANONICAL REQUEST'S CUSTODY: it is composed in a [`Canon`] (wiped on drop) because any byte
//! of it may be credential material: a session token, a query (a presigned URL carries its
//! signature and token there), or the value of a signed `x-amz-*` line (an SSE-C key, a forwarded
//! token). The day key and the signature's raw bytes live in [`Key32`] (wiped on drop), and the
//! derivation seed in [`SecureVec`].

use std::fmt::Write as _;

use busbar_plugin_abi::host::{ct_eq, CryptoErr};
use smallvec::SmallVec;

use crate::crypto::{Env, Key32};
use crate::inbound::X_AMZ_SECURITY_TOKEN;
use crate::sigv4::{Hex64, SIGNATURE_TERMINATION, SIGV4_ALGORITHM};
use crate::text::{Canon, Page, Wide};
use busbar_plugin_abi::secure::SecureVec;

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

/// The day key for `date`, `region` and `service` under the secret access key `secret`.
///
/// # Errors
///
/// The host's crypto error.
pub(crate) fn derive_day_key(
    env: &impl Env,
    secret: &[u8],
    date: &str,
    region: &str,
    service: &str,
) -> Result<Key32, CryptoErr> {
    let mut seed = SecureVec::with_capacity(4 + secret.len()).map_err(|_| CryptoErr::Rng)?;
    seed.extend_from_slice(b"AWS4");
    seed.extend_from_slice(secret);
    let mut key = env.hmac_sha256(&seed, date.as_bytes())?;
    for component in [region, service, SIGNATURE_TERMINATION] {
        key = env.hmac_sha256(key.as_bytes(), component.as_bytes())?;
    }
    Ok(key)
}

/// One header line of the canonical request: where its lowercased name and its value sit in the
/// buffers the lines were written to. A duplicate name keeps its values in request order, which
/// [`insert_line`] keeps.
struct Line {
    name: (usize, usize),
    value: (usize, usize),
}

/// Insert `line` after every line of an equal or lesser name, so `lines` stays ordered by name as
/// it is built and a duplicate name keeps its values in request order.
fn insert_line(lines: &mut SmallVec<[Line; 24]>, names: &Wide, line: Line) {
    let bytes = names.as_bytes();
    let key = &bytes[line.name.0..line.name.1];
    let at = lines.partition_point(|l| bytes[l.name.0..l.name.1] <= *key);
    lines.insert(at, line);
}

/// The string to sign for `r`; the `SignedHeaders` list is written to `signed_headers`. `token`
/// is the session token, signed as the `x-amz-security-token` line in place of any sent one.
fn string_to_sign<H: AsRef<str>>(
    env: &impl Env,
    r: &Aws4Request<'_, H>,
    token: Option<&str>,
    signed_headers: &mut Page,
) -> Result<Wide, CryptoErr> {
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
        insert_line(
            &mut lines,
            &names,
            Line {
                name: (name_from, names.len()),
                value: (value_from, values.len()),
            },
        );
    }
    if let Some(text) = token {
        let (name_from, value_from) = (names.len(), values.len());
        names.push_str(X_AMZ_SECURITY_TOKEN);
        values.push_spaced(text);
        insert_line(
            &mut lines,
            &names,
            Line {
                name: (name_from, names.len()),
                value: (value_from, values.len()),
            },
        );
    }
    let mut canonical_headers = Canon::new();
    let mut previous: Option<(usize, usize)> = None;
    for line in &lines {
        let name = &names[line.name.0..line.name.1];
        let same = previous.is_some_and(|(from, to)| &names[from..to] == name);
        if same {
            canonical_headers.push(',');
        } else {
            if previous.is_some() {
                canonical_headers.push('\n');
                signed_headers.push(';');
            }
            canonical_headers.push_str(name);
            canonical_headers.push(':');
            signed_headers.push_str(name);
        }
        canonical_headers.push_str(&values[line.value.0..line.value.1]);
        previous = Some(line.name);
    }
    if previous.is_some() {
        canonical_headers.push('\n');
    }
    let mut request = Canon::new();
    for part in [
        r.method,
        "\n",
        r.canonical_uri,
        "\n",
        r.canonical_query,
        "\n",
        canonical_headers.as_str(),
        "\n",
        signed_headers.as_str(),
        "\n",
        r.payload_hash,
    ] {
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
    let mac = env.hmac_sha256(key.as_bytes(), text.as_bytes())?;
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
    secret: &[u8],
    request: &Aws4Request<'_, H>,
    presented: &str,
) -> Result<bool, CryptoErr> {
    let key = derive_day_key(
        env,
        secret,
        request.datestamp,
        request.region,
        request.service,
    )?;
    let mut signed_headers = Page::new();
    let signature = sign_into(env, &key, request, None, &mut signed_headers)?;
    Ok(ct_eq(signature.as_str().as_bytes(), presented.as_bytes()))
}

#[cfg(test)]
#[path = "tests/recipe_tests.rs"]
mod tests;
