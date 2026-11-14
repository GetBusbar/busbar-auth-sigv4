// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn credential(bytes: &[u8]) -> Cred {
    Cred::captured(busbar_contract::secure::SecureVec::from(bytes))
}

fn request(headers: &[(String, String)]) -> Aws4Request<'_> {
    Aws4Request {
        region: "us-east-1",
        service: "service",
        method: "GET",
        canonical_uri: "/",
        canonical_query: "",
        headers,
        payload_hash: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        amzdate: "20150830T123600Z",
        datestamp: "20150830",
    }
}

#[test]
fn published_get_vanilla_vector_and_verification_preserve_key_custody() {
    let secret = credential(b"wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY").require_secure();
    let headers = vec![
        ("Host".into(), "example.amazonaws.com".into()),
        ("X-Amz-Date".into(), "20150830T123600Z".into()),
    ];
    let request = request(&headers);
    let key = day_key(&secret, request.datestamp, request.region, request.service);
    assert!(key.secure_required());
    let signed = sign(&key, &request, None).expect("signs");
    let expected = "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31";
    assert!(signed.signature.verify_eq(expected.as_bytes()));
    assert!(signed.signature.secure_required());
    assert_eq!(signed.signed_headers, "host;x-amz-date");
    assert!(verify(Secret::Own(&secret), &request, expected));
    assert!(!verify(Secret::Own(&secret), &request, "00"));
}

#[test]
fn opaque_session_token_replaces_headers_and_propagates_secure_requirement() {
    let key = day_key(&credential(b"secret"), "20150830", "us-east-1", "service");
    let token = credential(b"  token  with   spaces  ").require_secure();
    let supplied = vec![
        ("HOST".into(), "example.amazonaws.com".into()),
        ("X-Amz-Security-Token".into(), "stale".into()),
        ("x-amz-security-token".into(), "another stale token".into()),
    ];
    let expected = vec![
        ("host".into(), "example.amazonaws.com".into()),
        ("x-amz-security-token".into(), "token with spaces".into()),
    ];
    let actual = sign(&key, &request(&supplied), Some(&token)).expect("signs");
    let (expected, _) = crate::fixtures::sign_v4_with_key(
        &key,
        "us-east-1",
        "service",
        "GET",
        "/",
        "",
        &expected,
        request(&supplied).payload_hash,
        "20150830T123600Z",
        "20150830",
    );
    assert!(actual.signature.verify_eq(expected.as_bytes()));
    assert_eq!(actual.signed_headers, "host;x-amz-security-token");
    assert!(actual.signature.secure_required());
    assert!(sign(&key, &request(&supplied), Some(&credential(&[0xff]))).is_err());
}

/// The string-to-sign as the plugin built it before it streamed the canonical request (every
/// value through `Cred::normalize_ascii_spaces`, composed in the SDK's sealed values): the oracle
/// both custody paths of [`string_to_sign`] are pinned against.
fn oracle_string_to_sign(r: &Aws4Request<'_>, token: Option<&Cred>) -> (Vec<u8>, String) {
    let mut headers: Vec<(String, SealedValue)> = r
        .headers
        .iter()
        .filter(|(name, _)| token.is_none() || !name.eq_ignore_ascii_case(X_AMZ_SECURITY_TOKEN))
        .map(|(name, value)| {
            let value = Cred::captured(busbar_contract::secure::SecureVec::from(value.as_bytes()));
            (name.to_lowercase(), value.normalize_ascii_spaces())
        })
        .collect();
    if let Some(token) = token {
        headers.push((
            X_AMZ_SECURITY_TOKEN.to_owned(),
            token.normalize_ascii_spaces(),
        ));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let mut canonical = Vec::new();
    let mut signed_headers = String::new();
    let mut previous = None;
    for (name, value) in &headers {
        if previous == Some(name) {
            canonical.push(Part::Public(b","));
        } else {
            if previous.is_some() {
                canonical.push(Part::Public(b"\n"));
                signed_headers.push(';');
            }
            canonical.push(Part::Public(name.as_bytes()));
            canonical.push(Part::Public(b":"));
            signed_headers.push_str(name);
        }
        canonical.push(Part::Value(value));
        previous = Some(name);
    }
    if previous.is_some() {
        canonical.push(Part::Public(b"\n"));
    }
    let canonical_headers = SealedValue::compose(&canonical);
    let request = SealedValue::compose(&[
        Part::Public(r.method.as_bytes()),
        Part::Public(b"\n"),
        Part::Public(r.canonical_uri.as_bytes()),
        Part::Public(b"\n"),
        Part::Public(r.canonical_query.as_bytes()),
        Part::Public(b"\n"),
        Part::Value(&canonical_headers),
        Part::Public(b"\n"),
        Part::Public(signed_headers.as_bytes()),
        Part::Public(b"\n"),
        Part::Public(r.payload_hash.as_bytes()),
    ]);
    let hash = request.digest(Digest::Sha256).hex_lower();
    let prefix = format!(
        "{SIGV4_ALGORITHM}\n{}\n{}/{}/{}/{SIGNATURE_TERMINATION}\n",
        r.amzdate, r.datestamp, r.region, r.service
    );
    let text = SealedValue::compose(&[Part::Public(prefix.as_bytes()), Part::Value(&hash)]);
    (crate::fixtures::unseal_value(&text), signed_headers)
}

/// Both custody paths of [`string_to_sign`] (public lines streamed in the clear; any query, token
/// or other line in the wiped buffer) build byte for byte the oracle's string-to-sign, over
/// public-only, non-public, duplicate, space-bearing, non-ASCII-name, queried and token requests.
#[test]
fn both_custody_paths_build_the_oracle_string_to_sign() {
    let line = |n: &str, v: &str| (n.to_owned(), v.to_owned());
    let sets: Vec<Vec<(String, String)>> = vec![
        vec![],
        vec![line("Host", "example.amazonaws.com")],
        vec![
            line("Host", "example.amazonaws.com"),
            line("Content-Type", "  application/json  "),
            line("X-Amz-Date", "20150830T123600Z"),
            line("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
        ],
        vec![
            line("host", "h"),
            line("X-Amz-Server-Side-Encryption-Customer-Key", " k  e\ty "),
            line("my-header", "a"),
            line("MY-HEADER", "  b   c "),
        ],
        vec![
            line("host", "h"),
            line("X-Amz-Security-Token", "  sent   token "),
            line("ÄNon-Ascii", "\u{a0}v\u{a0}"),
        ],
        vec![
            line("user-agent", ""),
            line("accept", "   "),
            line("host", "h"),
        ],
    ];
    let token = credential(b"  token  with   spaces  ");
    for headers in &sets {
        for query in ["", "a=b&c=d"] {
            for token in [None, Some(&token)] {
                let mut r = request(headers);
                r.canonical_query = query;
                let mut signed_headers = Page::new();
                let text =
                    string_to_sign(&r, token.map(Token::Own), &mut signed_headers).expect("builds");
                let signed = signed_headers.to_string();
                let (oracle, oracle_signed) = oracle_string_to_sign(&r, token);
                let label = format!("{headers:?} {query:?} {}", token.is_some());
                assert_eq!(crate::fixtures::unseal_value(&text), oracle, "{label}");
                assert_eq!(signed, oracle_signed, "{label}");
            }
        }
    }
}
