// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Test signing helpers over the pure-std reference crypto.

use crate::crypto::reference::Reference;
use crate::crypto::Key32;
use crate::recipe::{self, Aws4Request};
use crate::signing::Field;

pub(crate) fn signing_key(secret: &str, datestamp: &str, region: &str, service: &str) -> Key32 {
    let mut key = Key32::empty();
    recipe::derive_day_key(&Reference, secret, datestamp, region, service, &mut key)
        .expect("the reference derives");
    key
}

pub(crate) fn sign_v4<H: AsRef<str>>(
    secret: &str,
    request: &Aws4Request<'_, H>,
) -> (String, String) {
    let key = signing_key(secret, request.datestamp, request.region, request.service);
    sign_v4_with_key(&key, request)
}

pub(crate) fn sign_v4_with_key<H: AsRef<str>>(
    key: &Key32,
    request: &Aws4Request<'_, H>,
) -> (String, String) {
    let signed = recipe::sign(&Reference, key, request, None).expect("the fixture signs");
    (signed.signature, signed.signed_headers)
}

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
