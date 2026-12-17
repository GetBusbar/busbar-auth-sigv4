// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test-only fixture helpers: the owner's day-key and signature recipes over the reference crypto
//! (`ring`), and a reader of the fields a signature sets.

use crate::crypto::reference::Reference;
use crate::crypto::Key32;
use crate::recipe::{self, Aws4Request};
use crate::signing::Field;

/// The test fixture's day key, derived by the owner recipe over the reference crypto.
pub(crate) fn signing_key(secret: &str, datestamp: &str, region: &str, service: &str) -> Key32 {
    let mut key = Key32::empty();
    recipe::derive_day_key(&Reference, secret, datestamp, region, service, &mut key)
        .expect("the reference derives");
    key
}

/// Compute the SigV4 signature hex + the `SignedHeaders` string of `request` through the owner
/// recipe (`request.headers` as (name, value) pairs; the owner canonicalizes them).
pub(crate) fn sign_v4<H: AsRef<str>>(
    secret: &str,
    request: &Aws4Request<'_, H>,
) -> (String, String) {
    let key = signing_key(secret, request.datestamp, request.region, request.service);
    sign_v4_with_key(&key, request)
}

/// Sign `request` under a pre-derived day `key` for fixture comparisons.
pub(crate) fn sign_v4_with_key<H: AsRef<str>>(
    key: &Key32,
    request: &Aws4Request<'_, H>,
) -> (String, String) {
    let signed = recipe::sign(&Reference, key, request, None).expect("the fixture signs");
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
