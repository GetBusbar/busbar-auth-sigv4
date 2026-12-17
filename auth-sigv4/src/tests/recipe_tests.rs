// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::crypto::reference::Reference;
use crate::fixtures::sign_v4_with_key;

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

fn day_key(secret: &str, date: &str, region: &str, service: &str) -> Key32 {
    let mut key = Key32::empty();
    derive_day_key(&Reference, secret, date, region, service, &mut key).expect("derives");
    key
}

#[test]
fn published_get_vanilla_vector_and_verification() {
    let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    let headers = vec![
        ("Host".into(), "example.amazonaws.com".into()),
        ("X-Amz-Date".into(), "20150830T123600Z".into()),
    ];
    let request = request(&headers);
    let key = day_key(secret, request.datestamp, request.region, request.service);
    let signed = sign(&Reference, &key, &request, None).expect("signs");
    let expected = "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31";
    assert_eq!(signed.signature, expected);
    assert_eq!(signed.signed_headers, "host;x-amz-date");
    assert_eq!(verify(&Reference, secret, &request, expected), Ok(true));
    assert_eq!(verify(&Reference, secret, &request, "00"), Ok(false));
}

#[test]
fn the_session_token_replaces_sent_lines() {
    let key = day_key("secret", "20150830", "us-east-1", "service");
    let token = "  token  with   spaces  ";
    let supplied = vec![
        ("HOST".into(), "example.amazonaws.com".into()),
        ("X-Amz-Security-Token".into(), "stale".into()),
        ("x-amz-security-token".into(), "another stale token".into()),
    ];
    let expected: Vec<(String, String)> = vec![
        ("host".into(), "example.amazonaws.com".into()),
        ("x-amz-security-token".into(), "token with spaces".into()),
    ];
    let actual = sign(&Reference, &key, &request(&supplied), Some(token)).expect("signs");
    let (expected, _) = sign_v4_with_key(
        &key,
        &Aws4Request {
            region: "us-east-1",
            service: "service",
            method: "GET",
            canonical_uri: "/",
            canonical_query: "",
            headers: &expected,
            payload_hash: request(&supplied).payload_hash,
            amzdate: "20150830T123600Z",
            datestamp: "20150830",
        },
    );
    assert_eq!(actual.signature, expected);
    assert_eq!(actual.signed_headers, "host;x-amz-security-token");
}

/// The string-to-sign built the plain way (every value's ASCII space runs collapsed and trimmed,
/// lines ordered by lowercased name, duplicates joined by `,` in request order): the oracle
/// [`string_to_sign`] is pinned against.
fn oracle_string_to_sign(r: &Aws4Request<'_>, token: Option<&str>) -> (String, String) {
    let squash = |v: &str| {
        v.split(' ')
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut headers: Vec<(String, String)> = r
        .headers
        .iter()
        .filter(|(name, _)| token.is_none() || !name.eq_ignore_ascii_case(X_AMZ_SECURITY_TOKEN))
        .map(|(name, value)| (name.to_lowercase(), squash(value)))
        .collect();
    if let Some(token) = token {
        headers.push((X_AMZ_SECURITY_TOKEN.to_owned(), squash(token)));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));
    let mut canonical = String::new();
    let mut signed_headers = String::new();
    let mut previous: Option<&String> = None;
    for (name, value) in &headers {
        if previous == Some(name) {
            canonical.push(',');
        } else {
            if previous.is_some() {
                canonical.push('\n');
                signed_headers.push(';');
            }
            canonical.push_str(name);
            canonical.push(':');
            signed_headers.push_str(name);
        }
        canonical.push_str(value);
        previous = Some(name);
    }
    if previous.is_some() {
        canonical.push('\n');
    }
    let request = format!(
        "{}\n{}\n{}\n{canonical}\n{signed_headers}\n{}",
        r.method, r.canonical_uri, r.canonical_query, r.payload_hash
    );
    let hash = crate::sigv4::sha256_hex(request.as_bytes());
    let text = format!(
        "{SIGV4_ALGORITHM}\n{}\n{}/{}/{}/{SIGNATURE_TERMINATION}\n{hash}",
        r.amzdate, r.datestamp, r.region, r.service
    );
    (text, signed_headers)
}

#[test]
fn canonical_headers_order_lowercase_names_and_keep_each_value_in_request_order() {
    let headers = [
        ("z-end", "last name"),
        ("X-Tag", " second "),
        ("İ-Key", "first spelling"),
        ("A-First", "first name"),
        ("x-tag", "first"),
        ("i\u{307}-KEY", "second spelling"),
        ("X-TAG", " second "),
    ]
    .map(|(name, value)| (name.to_owned(), value.to_owned()));
    let req = request(&headers);
    let mut signed_headers = Page::new();
    let text = string_to_sign(&Reference, &req, None, &mut signed_headers).expect("builds");
    let (expected, _) = oracle_string_to_sign(&req, None);
    assert_eq!(text.as_str(), expected);
    assert_eq!(signed_headers.as_str(), "a-first;i\u{307}-key;x-tag;z-end");
}

/// [`string_to_sign`] builds byte for byte the oracle's string-to-sign, over public-only,
/// non-public, duplicate, space-bearing, non-ASCII-name, queried and token requests.
#[test]
fn the_string_to_sign_matches_the_oracle() {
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
    for headers in &sets {
        for query in ["", "a=b&c=d"] {
            for token in [None, Some("  token  with   spaces  ")] {
                let mut r = request(headers);
                r.canonical_query = query;
                let mut signed_headers = Page::new();
                let text =
                    string_to_sign(&Reference, &r, token, &mut signed_headers).expect("builds");
                let (oracle, oracle_signed) = oracle_string_to_sign(&r, token);
                let label = format!("{headers:?} {query:?} {}", token.is_some());
                assert_eq!(text.as_str(), oracle, "{label}");
                assert_eq!(signed_headers.as_str(), oracle_signed, "{label}");
            }
        }
    }
}
