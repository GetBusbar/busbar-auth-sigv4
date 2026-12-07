// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! GAP-021-08 contract test for the sigv4 plugin, read off the real image's answers: a keyless binding (one
//! with no `credential`, passthrough-only) refuses to sign with its own credential, fails closed (the request
//! is never sent unsigned, no `Authorization` or any other header is written) and never echoes the request.
//! (`content_type` is never a setting: `style_tests::an_unknown_settings_key_is_refused_by_name`.)

#[allow(
    dead_code,
    reason = "the shared golden recorder serves several test files; this one drives only outbound"
)]
mod golden;

use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use golden::AuthCall;

const NOW: u64 = 1_700_000_000;
const URL: &str = "https://s3.eu-west-1.amazonaws.com/bucket/key";
const KEYLESS: &[u8] = br#"{"style":"sigv4","settings":{"service":"s3","region":"us-east-1"}}"#;

/// One outbound request as core builds it, with no caller credential lent.
fn request() -> AuthCall<'static> {
    let mut r = Reply::new();
    r.put_text(atag::O_METHOD, "PUT").expect("a record");
    r.put_text(atag::O_URL, URL).expect("a record");
    r.put_pair(tag::PAIR, "content-type", b"application/json")
        .expect("a record");
    r.put_fact(aw::F_NOW_S, NOW).expect("a record");
    AuthCall::Outbound(r.as_bytes().to_vec())
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The status and answer bytes of the transcript line `label`.
fn line(wire: &str, label: &str) -> (u32, Vec<u8>) {
    let row = wire
        .lines()
        .find(|l| l.split(' ').next() == Some(label))
        .unwrap_or_else(|| panic!("no transcript line {label}"));
    let mut parts = row.split(' ');
    parts.next();
    let status = parts.next().expect("status").parse().expect("number");
    let hex = parts.next().unwrap_or("");
    let bytes = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
        .collect();
    (status, bytes)
}

#[test]
fn a_keyless_binding_refuses_to_sign_with_its_own_credential_and_never_sends_unsigned() {
    let wire = golden::auth(&busbar_auth_sigv4::PLUGIN, KEYLESS, &[request()], |_| {
        Vec::new()
    });
    let (open_status, _) = line(&wire, "open");
    assert_eq!(
        open_status, 0,
        "a keyless binding is a valid passthrough-only binding"
    );
    let (status, bytes) = line(&wire, "outbound.0");
    assert_ne!(status, 0, "the call is refused");
    assert!(
        contains(&bytes, b"holds no credential of its own"),
        "the refusal names the missing own credential"
    );
    assert!(contains(&bytes, b"not sent unsigned"));
    // Nothing signed: no Authorization value and no echo of the request URL.
    assert!(!contains(&bytes, b"AWS4-HMAC-SHA256"));
    assert!(!contains(&bytes, b"bucket/key"));
}
