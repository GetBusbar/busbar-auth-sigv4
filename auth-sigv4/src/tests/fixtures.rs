// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only fixture helpers: HMAC, the owner's day-key and signature recipes over the reference
//! crypto (`ring`), and a reader of the fields a signature sets.

use crate::crypto::reference::Reference;
use crate::crypto::{Env, Key32};
use crate::recipe::{self, Aws4Request};
use crate::signing::Field;

/// HMAC-SHA256 of `data` under `key`.
pub(crate) fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    *Reference
        .hmac_sha256(key, data)
        .expect("the reference signs")
        .as_bytes()
}

/// The test fixture's day key, derived by the owner recipe over the reference crypto.
pub(crate) fn signing_key(secret: &str, datestamp: &str, region: &str, service: &str) -> Key32 {
    recipe::derive_day_key(&Reference, secret.as_bytes(), datestamp, region, service)
        .expect("the reference derives")
}

/// Compute the SigV4 signature hex + the `SignedHeaders` string through the owner recipe
/// (`headers` as (name, value) pairs; the owner canonicalizes them).
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_v4<H: AsRef<str>>(
    secret: &str,
    region: &str,
    service: &str,
    method: &str,
    canonical_uri: &str,
    canonical_querystring: &str,
    headers: &[(H, H)],
    payload_hash: &str,
    amzdate: &str,
    datestamp: &str,
) -> (String, String) {
    let headers = headers
        .iter()
        .map(|(k, v)| (k.as_ref().to_owned(), v.as_ref().to_owned()))
        .collect::<Vec<_>>();
    let key = signing_key(secret, datestamp, region, service);
    sign_v4_with_key(
        &key,
        region,
        service,
        method,
        canonical_uri,
        canonical_querystring,
        &headers,
        payload_hash,
        amzdate,
        datestamp,
    )
}

/// Sign under a pre-derived day `key` for fixture comparisons.
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_v4_with_key(
    key: &Key32,
    region: &str,
    service: &str,
    method: &str,
    canonical_uri: &str,
    canonical_querystring: &str,
    headers: &[(String, String)],
    payload_hash: &str,
    amzdate: &str,
    datestamp: &str,
) -> (String, String) {
    let signed = recipe::sign(
        &Reference,
        key,
        &Aws4Request {
            region,
            service,
            method,
            canonical_uri,
            canonical_query: canonical_querystring,
            headers,
            payload_hash,
            amzdate,
            datestamp,
        },
        None,
    )
    .expect("the fixture signs");
    (signed.signature, signed.signed_headers)
}

/// The fields a signature set, each value as text.
pub(crate) fn plain(fields: impl IntoIterator<Item = Field>) -> Vec<(String, String)> {
    fields
        .into_iter()
        .map(|(name, value)| {
            (
                name.to_string(),
                String::from_utf8(value.as_slice().to_vec()).expect("a signed field is text"),
            )
        })
        .collect()
}
