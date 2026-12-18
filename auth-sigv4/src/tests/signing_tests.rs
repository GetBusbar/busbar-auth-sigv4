// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` style, ported from the identity unit's `egress_auth/tests.rs` in the kernel: the
//! assembly around the signer and the refusals, over the reference crypto.

use super::*;
use crate::crypto::reference::Reference;
use crate::fixtures::plain;

const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

fn params() -> SigV4Params {
    SigV4Params {
        service: "iam".to_string(),
        region: Some("us-east-1".to_string()),
        ..SigV4Params::default()
    }
}

fn facts<'a>(hash: &'a str) -> SignFacts<'a> {
    SignFacts {
        method: "POST",
        host: "runtime.signer.example",
        path: "/model/m/converse",
        query: None,
        headers: &[("content-type", "application/json")],
        payload_hash: hash,
        timestamp_epoch: 1_440_938_160,
    }
}

/// Sign `facts` with the credential text `raw` under [`params`].
fn signed(raw: &str, facts: &SignFacts<'_>) -> Result<Vec<(String, String)>, SignError> {
    let credential = CredentialView::parse(raw).unwrap_or_else(|_| panic!("{raw:?} parses"));
    sign(&Reference, &params(), credential, facts).map(plain)
}

fn field(fields: &[(String, String)], name: &str) -> String {
    fields
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| panic!("{name} is sent"))
}

/// A temporary credential's session token is SENT and SIGNED over exactly the set 1.5.5's signing
/// writer signed (`content-type`, `host`, the two `x-amz-*` fields and the token), and the whole
/// `Authorization` value is the one `sign_v4` computes from arguments written out in its own
/// parameter order — so a transposed region/service or a dropped input disagrees.
#[test]
fn session_token_is_sent_and_signed_over_the_writer_header_set() {
    let hash = sigv4::sha256_hex(br#"{"messages":[]}"#);
    let sent = signed(&format!("AKIDEXAMPLE:{SECRET}:SESSIONTOKEN"), &facts(&hash)).expect("signs");
    assert_eq!(
        sent.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        [
            "authorization",
            "x-amz-date",
            "x-amz-content-sha256",
            "x-amz-security-token"
        ],
        "1.5.5's field order"
    );
    assert_eq!(field(&sent, "x-amz-security-token"), "SESSIONTOKEN");
    assert_eq!(field(&sent, "x-amz-content-sha256"), hash);
    let signed_over = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("host".to_string(), "runtime.signer.example".to_string()),
        ("x-amz-content-sha256".to_string(), hash.clone()),
        ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
        (
            "x-amz-security-token".to_string(),
            "SESSIONTOKEN".to_string(),
        ),
    ];
    let (signature, signed_headers) = crate::fixtures::sign_v4(
        SECRET,
        &Aws4Request {
            region: "us-east-1",
            service: "iam",
            method: "POST",
            canonical_uri: "/model/m/converse",
            canonical_query: "",
            headers: &signed_over,
            payload_hash: &hash,
            amzdate: "20150830T123600Z",
            datestamp: "20150830",
        },
    );
    assert_eq!(
        signed_headers,
        "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
    );
    assert_eq!(
        field(&sent, "authorization"),
        format!(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders={signed_headers}, Signature={signature}"
        )
    );
}

/// Sent `x-amz-*` lines are signed (once), while a caller-sent date, content hash or (with a token
/// credential) security token never overrides the signer's own.
#[test]
fn sent_amz_headers_are_signed_and_never_override_the_signers_own() {
    let hash = sigv4::sha256_hex(b"{}");
    let sent_lines = [
        ("content-type", "application/json"),
        ("x-amz-meta-a", "v"),
        ("X-Amz-Date", "bogus"),
        ("x-amz-security-token", "CALLER"),
    ];
    let mut f = facts(&hash);
    f.headers = &sent_lines;
    let sent = signed(&format!("AKIDEXAMPLE:{SECRET}:SESSIONTOKEN"), &f).expect("signs");
    assert_eq!(field(&sent, "x-amz-date"), "20150830T123600Z");
    assert_eq!(field(&sent, "x-amz-security-token"), "SESSIONTOKEN");
    let signed_over = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("host".to_string(), "runtime.signer.example".to_string()),
        ("x-amz-content-sha256".to_string(), hash.clone()),
        ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
        ("x-amz-meta-a".to_string(), "v".to_string()),
        (
            "x-amz-security-token".to_string(),
            "SESSIONTOKEN".to_string(),
        ),
    ];
    let (signature, signed_headers) = crate::fixtures::sign_v4(
        SECRET,
        &Aws4Request {
            region: "us-east-1",
            service: "iam",
            method: "POST",
            canonical_uri: "/model/m/converse",
            canonical_query: "",
            headers: &signed_over,
            payload_hash: &hash,
            amzdate: "20150830T123600Z",
            datestamp: "20150830",
        },
    );
    assert_eq!(
        signed_headers,
        "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-meta-a;x-amz-security-token"
    );
    assert_eq!(
        field(&sent, "authorization"),
        format!(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, \
             SignedHeaders={signed_headers}, Signature={signature}"
        )
    );
}

/// OWNER RULING: a credential 1.5.5 bound to sign nothing — a session token the wire cannot carry,
/// an empty secret or access key id, an access key id no header value may carry — is refused when
/// it is parsed, naming what is wrong.
#[test]
fn unsendable_or_incomplete_signing_credentials_are_refused_not_signed_with_nothing() {
    for (raw, finding) in [
        (
            format!("AKIDEXAMPLE:{SECRET}:TOK\r\nEN"),
            SESSION_TOKEN_UNSENDABLE,
        ),
        (
            format!("AKIDEXAMPLE:{SECRET}:TOK\u{1}EN"),
            SESSION_TOKEN_UNSENDABLE,
        ),
        ("AKIDEXAMPLE:".to_string(), SECRET_EMPTY),
        (format!(":{SECRET}"), ACCESS_KEY_ID_EMPTY),
        (format!("AKID\u{7f}:{SECRET}"), ACCESS_KEY_ID_UNSENDABLE),
    ] {
        let findings = CredentialView::parse(&raw)
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(findings.iter().collect::<Vec<_>>(), [finding], "{raw:?}");
    }
}

/// The credential splits into access key id, secret and an optional session token that keeps every
/// colon after the second; a credential missing either of the first two halves is refused.
#[test]
fn a_credential_splits_on_the_first_two_colons_and_refuses_a_missing_half() {
    let parts = |raw: &str| {
        let c = CredentialView::parse(raw).unwrap_or_else(|_| panic!("{raw:?} parses"));
        (
            c.access_key_id.to_string(),
            c.secret.to_string(),
            c.session_token.map(str::to_string),
        )
    };
    assert_eq!(parts("AKID:SECRET"), ("AKID".into(), "SECRET".into(), None));
    assert_eq!(
        parts("AKID:SECRET:TOKEN:with:colons"),
        (
            "AKID".into(),
            "SECRET".into(),
            Some("TOKEN:with:colons".into())
        )
    );
    for refused in ["", "AKID", "AKID:", ":SECRET", "::TOKEN"] {
        assert!(CredentialView::parse(refused).is_err(), "{refused:?}");
    }
    let findings = |raw: &str| -> Vec<&'static str> {
        CredentialView::parse(raw)
            .map(|_| ())
            .expect_err("refused")
            .iter()
            .collect()
    };
    assert_eq!(findings(""), [CREDENTIAL_SHAPE]);
    assert_eq!(findings("AKID:SECRET:"), [SESSION_TOKEN_EMPTY]);
}

/// A service or region no header value may carry makes the `Authorization` value unsendable: the
/// call is refused with the reason, never sent unsigned.
#[test]
fn an_authorization_the_wire_cannot_carry_is_refused() {
    let hash = sigv4::sha256_hex(b"{}");
    let params = SigV4Params {
        service: "iam\u{7f}".to_string(),
        region: Some("us-east-1".to_string()),
        ..SigV4Params::default()
    };
    let raw = format!("AKIDEXAMPLE:{SECRET}");
    let credential = CredentialView::parse(&raw).expect("parses");
    assert_eq!(
        sign(&Reference, &params, credential, &facts(&hash)).map(|_| ()),
        Err(SignError::Unsendable)
    );
}

/// Re-signing the same request gives the same fields: nothing is held between two calls.
#[test]
fn signing_is_deterministic() {
    let hash = sigv4::sha256_hex(b"{}");
    let raw = format!("AKIDEXAMPLE:{SECRET}");
    let first = signed(&raw, &facts(&hash)).expect("signs");
    let second = signed(&raw, &facts(&hash)).expect("signs");
    assert_eq!(first, second);
}

/// A request signed at a later day is scoped to that day: the day key is derived per request.
#[test]
fn each_request_is_scoped_to_its_own_day() {
    let hash = sigv4::sha256_hex(b"{}");
    let raw = format!("AKIDEXAMPLE:{SECRET}");
    let mut later = facts(&hash);
    later.timestamp_epoch += 2 * sigv4::SECS_PER_DAY;
    let sent = signed(&raw, &later).expect("signs");
    assert_eq!(field(&sent, "x-amz-date"), "20150901T123600Z");
    assert!(field(&sent, "authorization").contains("Credential=AKIDEXAMPLE/20150901/"));
}

/// A session token is emitted in the SDK's shared wiping owner, at arbitrary valid length.
#[test]
fn a_long_session_token_keeps_shared_secure_custody() {
    let token = "t".repeat(4097);
    let raw = format!("AKIDEXAMPLE:{SECRET}:{token}");
    let credential = CredentialView::parse(&raw).expect("credential");
    let hash = sigv4::sha256_hex(b"body");
    let fields: Vec<(&str, busbar_plugin_sdk::secure::SecureVec)> =
        sign(&Reference, &params(), credential, &facts(&hash)).expect("signs");
    assert_eq!(fields.len(), 4);
    assert_eq!(fields[3].0, X_AMZ_SECURITY_TOKEN);
    assert_eq!(fields[3].1.as_slice(), token.as_bytes());
}

#[test]
fn credential_ids_must_fit_in_the_authorization_scope() {
    for raw in [
        "part/part:secret",
        "part,part:secret",
        " part:secret",
        "\tpart:secret",
        "\u{a0}part:secret",
    ] {
        let findings = CredentialView::parse(raw).map(|_| ()).expect_err("refused");
        assert_eq!(findings.iter().collect::<Vec<_>>(), [ACCESS_KEY_ID_SCOPE]);
    }

    let raw = "Key = value\t:secret/with,delimiters:\ttoken/with,delimiters:and:colons ";
    let credential = CredentialView::parse(raw).expect("parses");
    assert_eq!(credential.access_key_id, "Key = value\t");
    assert_eq!(credential.secret, "secret/with,delimiters");
    assert_eq!(
        credential.session_token,
        Some("\ttoken/with,delimiters:and:colons ")
    );
}

/// The body of `struct Held { .. }` in `signing.rs` (the held day-key slot), or "" when there is none.
fn held_slot(source: &str) -> &str {
    source
        .split_once("struct Held {")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .map_or("", |(body, _)| body)
}

/// GUARD (W-ADV-SIGV4 H1): the held day-key slot matches the own credential by a SHA-256
/// fingerprint of its secret, never by a copy of the secret, so the plugin holds no long-term secret
/// between calls.
#[test]
fn the_day_key_slot_holds_a_fingerprint_never_the_secret() {
    let held = held_slot(include_str!("../signing.rs"));
    assert!(
        held.contains("fingerprint: Key32,"),
        "the slot must match by a wiping SHA-256 fingerprint of the secret: {held:?}"
    );
    assert!(
        !held.contains("secret:") && !held.contains("SecureVec"),
        "the slot must hold no copy of the secret: {held:?}"
    );
}

/// GUARD (W-ADV-SIGV4 M1): the slot is refilled in place under its lock. A `Held` built on the
/// stack and moved into an `Option` leaves the moved-from bytes of its key behind, unwiped.
#[test]
fn the_day_key_slot_is_refilled_in_place() {
    let source = include_str!("../signing.rs");
    assert!(
        source.contains("held: Mutex<Held>,"),
        "the slot is one Held, refilled in place"
    );
    assert!(
        !source.contains("Mutex<Option<Held>>") && !source.contains("*held ="),
        "no Held is built elsewhere and moved into the slot"
    );
    assert!(
        source.contains("held.generation == observed_gen"),
        "DayKeys::derive must publish only when the slot generation is unchanged"
    );
}

/// GUARD (W-ADV-SIGV4 M2): the crate's security paragraph states the one held day key, not the
/// round-23 "no derived key and no cache" it no longer is.
#[test]
fn the_crate_doc_states_the_held_day_key() {
    let lib = include_str!("../lib.rs");
    assert!(
        !lib.contains("no derived key and no cache"),
        "lib.rs still claims no derived key and no cache"
    );
    assert!(
        lib.contains("holds no secret between calls") && lib.contains("at most one UTC day"),
        "lib.rs must state the held own-credential day key, its scope and its lifetime"
    );
}
