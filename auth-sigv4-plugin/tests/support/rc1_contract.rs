// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies a keyless (passthrough-only) sigv4 binding fails closed on outbound calls without
//! writing any signature headers or echoing the request.

use super::golden::AuthCall;
use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::records::{tag, Reply, Writer};

const NOW: u64 = 1_700_000_000;
const URL: &str = "https://s3.eu-west-1.amazonaws.com/bucket/key";
const KEYLESS: &[u8] = br#"{"style":"sigv4","settings":{"service":"s3","region":"us-east-1"}}"#;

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
    let wire = super::golden::auth(&busbar_auth_sigv4::PLUGIN, KEYLESS, &[request()], |_| {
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
    assert!(!contains(&bytes, b"AWS4-HMAC-SHA256"));
    assert!(!contains(&bytes, b"bucket/key"));
}
