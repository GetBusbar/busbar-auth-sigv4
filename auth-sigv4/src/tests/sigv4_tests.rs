// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::fixtures::{sign_v4, sign_v4_with_key, signing_key};
use crate::recipe::Aws4Request;

/// [`push_normalized_encoded_path`] over a fresh buffer, as text: the one-pass form the signer runs.
fn normalize_and_encode(path: &str) -> String {
    let mut out = Page::new();
    push_normalized_encoded_path(&mut out, path);
    out.to_string()
}

/// `path` normalized as AWS normalizes a non-S3 canonical URI (the oracle [`normalize_and_encode`]
/// is pinned against): empty and `.` segments dropped (so `//` collapses), each `..` removing the
/// segment before it (never above the root), the result rooted at `/` and keeping a trailing `/`
/// when the path ends in one (or in `.` / `..`). An empty path is `/`.
fn normalize_path(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                kept.pop();
            }
            s => kept.push(s),
        }
    }
    let last = path.rsplit('/').next().unwrap_or("");
    let trailing = path.contains('/') && matches!(last, "" | "." | "..");
    let mut out = String::with_capacity(path.len() + 1);
    for s in &kept {
        out.push('/');
        out.push_str(s);
    }
    if out.is_empty() || trailing {
        out.push('/');
    }
    out
}

#[test]
fn format_amz_time_known_epoch() {
    let (amz, date) = format_amz_time(1_440_938_160);
    assert_eq!(amz, "20150830T123600Z");
    assert_eq!(date, "20150830");
}

#[test]
fn format_amz_time_leap_days_and_century_boundary() {
    for (epoch, amz, date) in [
        (951_782_400, "20000229T000000Z", "20000229"),
        (1_078_012_800, "20040229T000000Z", "20040229"),
        (1_609_459_199, "20201231T235959Z", "20201231"),
        (4_102_444_800, "21000101T000000Z", "21000101"),
    ] {
        assert_eq!(format_amz_time(epoch), (amz.to_string(), date.to_string()));
    }
}

#[test]
fn format_amz_time_known_epochs_table() {
    let cases: &[(u64, &str)] = &[
        (0, "19700101T000000Z"),
        (86_399, "19700101T235959Z"),
        (5_097_600, "19700301T000000Z"),
        (951_782_400, "20000229T000000Z"),
        (1_078_012_800, "20040229T000000Z"),
        (1_609_459_199, "20201231T235959Z"),
        (1_609_459_200, "20210101T000000Z"),
        (1_717_200_000, "20240601T000000Z"),
        (4_102_444_800, "21000101T000000Z"),
        (4_107_542_400, "21000301T000000Z"),
    ];
    for (epoch, amzdate) in cases {
        let (amz, date) = format_amz_time(*epoch);
        assert_eq!(&amz, amzdate, "epoch {epoch}");
        assert_eq!(date, amzdate[..8], "datestamp of epoch {epoch}");
    }
}

#[test]
fn canonicalize_header_value_ascii_space_only() {
    use crate::crypto::reference::{hmac_sha256, sha256};
    let secret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    let payload_hash = sha256_hex(b"");

    let date = hmac_sha256(format!("AWS4{secret}").as_bytes(), b"20150830");
    let region = hmac_sha256(&date, b"us-east-1");
    let service = hmac_sha256(&region, b"iam");
    let key = hmac_sha256(&service, b"aws4_request");
    for (raw, canonical) in [
        ("a   b    c", "a b c"),
        ("  a b c  ", "a b c"),
        ("", ""),
        ("   ", ""),
        ("single", "single"),
        ("a\tb", "a\tb"),
        ("a\u{00a0}b", "a\u{00a0}b"),
        ("a\nb", "a\nb"),
        ("a  \t  b", "a \t b"),
        ("\u{00a0}a", "\u{00a0}a"),
    ] {
        let request = format!(
            "GET\n/\n\nhost:iam.amazonaws.com\nx-custom:{canonical}\n\nhost;x-custom\n{payload_hash}"
        );
        let hash = hex::encode(sha256(request.as_bytes()));
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\n{hash}"
        );
        let expected = hex::encode(hmac_sha256(&key, to_sign.as_bytes()));
        let (actual, names) = sign_v4(
            secret,
            &Aws4Request {
                region: "us-east-1",
                service: "iam",
                method: "GET",
                canonical_uri: "/",
                canonical_query: "",
                headers: &[
                    ("host".to_string(), "iam.amazonaws.com".to_string()),
                    ("x-custom".to_string(), raw.to_string()),
                ],
                payload_hash: &payload_hash,
                amzdate: "20150830T123600Z",
                datestamp: "20150830",
            },
        );
        assert_eq!(actual, expected, "header value {raw:?}");
        assert_eq!(names, "host;x-custom");
    }
}

#[test]
fn sign_v4_collapses_ascii_space_in_header_value() {
    let payload_hash = sha256_hex(b"");
    let mk = |v: &str| {
        sign_v4(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            &Aws4Request {
                region: "us-east-1",
                service: "iam",
                method: "GET",
                canonical_uri: "/",
                canonical_query: "",
                headers: &[
                    ("host".to_string(), "iam.amazonaws.com".to_string()),
                    ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
                    ("x-custom".to_string(), v.to_string()),
                ],
                payload_hash: &payload_hash,
                amzdate: "20150830T123600Z",
                datestamp: "20150830",
            },
        )
    };
    let (sig_single, _) = mk("a b");
    let (sig_padded, _) = mk("a    b");
    assert_eq!(sig_single, sig_padded);
}

#[test]
fn sign_v4_does_not_fold_nbsp_or_tab_in_header_value() {
    let payload_hash = sha256_hex(b"");
    let mk = |v: &str| {
        sign_v4(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            &Aws4Request {
                region: "us-east-1",
                service: "iam",
                method: "GET",
                canonical_uri: "/",
                canonical_query: "",
                headers: &[
                    ("host".to_string(), "iam.amazonaws.com".to_string()),
                    ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
                    ("x-custom".to_string(), v.to_string()),
                ],
                payload_hash: &payload_hash,
                amzdate: "20150830T123600Z",
                datestamp: "20150830",
            },
        )
    };
    let (sig_tab, _) = mk("a\tb");
    let (sig_nbsp, _) = mk("a\u{00a0}b");
    let (sig_space, _) = mk("a b");
    assert_ne!(
        sig_tab, sig_space,
        "a tab must not be folded into a space by the signer"
    );
    assert_ne!(
        sig_nbsp, sig_space,
        "an NBSP must not be folded into a space by the signer"
    );
}

/// Per the SigV4 canonicalisation rule, a header name that appears twice is not two lines in the
/// canonical headers block and not two entries in `SignedHeaders` — it is ONE entry whose value is
/// the comma-joined, individually-trimmed values, in their original order. Proven by comparing
/// against the header handed over pre-merged: if the signer folds them the same way itself, the two
/// signatures and `SignedHeaders` strings must match exactly.
#[test]
fn sign_v4_merges_a_duplicate_header_name_by_comma_joining_its_values() {
    let payload_hash = sha256_hex(b"");
    let common = [
        ("host".to_string(), "iam.amazonaws.com".to_string()),
        ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
    ];
    let sign = |headers: &[(String, String)]| {
        sign_v4(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            &Aws4Request {
                region: "us-east-1",
                service: "iam",
                method: "GET",
                canonical_uri: "/",
                canonical_query: "",
                headers,
                payload_hash: &payload_hash,
                amzdate: "20150830T123600Z",
                datestamp: "20150830",
            },
        )
    };

    let mut duplicated = common.to_vec();
    duplicated.push(("x-custom".to_string(), "  foo  ".to_string()));
    duplicated.push(("x-custom".to_string(), "bar".to_string()));
    let (sig_duplicated, signed_duplicated) = sign(&duplicated);

    let mut premerged = common.to_vec();
    premerged.push(("x-custom".to_string(), "foo,bar".to_string()));
    let (sig_premerged, signed_premerged) = sign(&premerged);

    assert_eq!(
        signed_duplicated, "host;x-amz-date;x-custom",
        "the duplicate name appears once in SignedHeaders, not twice"
    );
    assert_eq!(signed_duplicated, signed_premerged);
    assert_eq!(
        sig_duplicated, sig_premerged,
        "a duplicated header must sign identically to its comma-joined, pre-trimmed equivalent"
    );
}

/// AWS published worked example — GET iam ListUsers, 2015-08-30. If our canonical-request ->
/// string-to-sign -> signature chain reproduces AWS's documented signature, the algorithm is
/// correct.
/// (the AWS General Reference, "Examples of signed Signature Version 4 requests")
#[test]
fn sign_v4_matches_aws_published_example() {
    let headers = vec![
        (
            "content-type".to_string(),
            "application/x-www-form-urlencoded; charset=utf-8".to_string(),
        ),
        ("host".to_string(), "iam.amazonaws.com".to_string()),
        ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
    ];
    let payload_hash = sha256_hex(b"");
    let (sig, signed) = sign_v4(
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        &Aws4Request {
            region: "us-east-1",
            service: "iam",
            method: "GET",
            canonical_uri: "/",
            canonical_query: "Action=ListUsers&Version=2010-05-08",
            headers: &headers,
            payload_hash: &payload_hash,
            amzdate: "20150830T123600Z",
            datestamp: "20150830",
        },
    );
    assert_eq!(signed, "content-type;host;x-amz-date");
    assert_eq!(
        sig,
        "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
    );
}

/// THE AWS PUBLISHED VECTOR WITH A SESSION TOKEN (BUSBAR-1.6.0.md THE DESIGN, §6's proof: "the AWS SigV4 published
/// vector with a session token"): `post-sts-header-before` from the AWS signing test suite
/// (awslabs/aws-c-auth, tests/aws-signing-test-suite/v4/post-sts-header-before), where the token is
/// sent AND signed. Driven through the request path's own split — the day key from
/// [`signing_key`], then [`sign_v4_with_key`] — so the pre-derived key is what the vector pins.
#[test]
fn the_day_key_path_matches_the_aws_published_session_token_vector() {
    const TOKEN: &str = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";
    let key = signing_key(
        "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
        "20150830",
        "us-east-1",
        "service",
    );
    let headers = vec![
        ("host".to_string(), "example.amazonaws.com".to_string()),
        ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
        ("x-amz-security-token".to_string(), TOKEN.to_string()),
    ];
    let (sig, signed) = sign_v4_with_key(
        &key,
        &Aws4Request {
            region: "us-east-1",
            service: "service",
            method: "POST",
            canonical_uri: "/",
            canonical_query: "",
            headers: &headers,
            payload_hash: &sha256_hex(b""),
            amzdate: "20150830T123600Z",
            datestamp: "20150830",
        },
    );
    assert_eq!(signed, "host;x-amz-date;x-amz-security-token");
    assert_eq!(
        sig,
        "85d96828115b5dc0cfc3bd16ad9e210dd772bbebba041836c64533a82be05ead"
    );
}

/// The outbound canonical query: names and values decoded once and re-encoded over the unreserved
/// set (uppercase hex), sorted by name then value; a `+` is a literal byte (RFC 3986), a `%` that
/// opens no two hex digits is a literal `%`, and a decoded multi-byte character is re-escaped.
#[test]
fn canonical_query_encodes_each_name_and_value() {
    assert_eq!(canonical_query(None), "");
    assert_eq!(canonical_query(Some("")), "");
    assert_eq!(canonical_query(Some("b=2&a=1&&a=0")), "a=0&a=1&b=2");
    assert_eq!(canonical_query(Some("q=1+2")), "q=1%2B2");
    assert_eq!(canonical_query(Some("t=abc==")), "t=abc%3D%3D");
    assert_eq!(canonical_query(Some("p=%zz&r=%4")), "p=%25zz&r=%254");
    assert_eq!(canonical_query(Some("u=%e1%88%b4")), "u=%E1%88%B4");
    assert_eq!(canonical_query(Some("s=a b,c")), "s=a%20b%2Cc");
    assert_eq!(
        canonical_query(Some("x%2Fy=1&x/z=2")),
        "x%2Fy=1&x%2Fz=2",
        "a name is encoded too"
    );
}

#[test]
fn canonical_query_sorts_literal_and_escaped_names_and_tied_values_together() {
    let query = "common-z=0&common=%7e&common=~&comm%6fn=%41&common=a&common=-&\
                 common=+&common=%&common&common%2fz=é&&common-a&commo%6e=A";
    let expected = "common=&common=%25&common=%2B&common=-&common=A&common=A&\
                    common=a&common=~&common=~&common%2Fz=%C3%A9&common-a=&common-z=0";
    assert_eq!(canonical_query(Some(query)), expected);
    let reversed = query.rsplit('&').collect::<Vec<_>>().join("&");
    assert_eq!(canonical_query(Some(&reversed)), expected);
}

/// THE AWS SIGV4 TEST SUITE (aws-sig-v4-test-suite: credential AKIDEXAMPLE /
/// wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY, us-east-1, service `service`, 20150830T123600Z, the
/// signed set `host;x-amz-date`, an empty body): each request, path and query exactly as the suite
/// sends them, canonicalized by [`canonical_uri`] and [`canonical_query`] and signed, answers AWS's
/// published signature.
#[test]
fn the_aws_suite_requests_sign_to_the_published_signatures() {
    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
    let headers = [
        ("host".to_string(), "example.amazonaws.com".to_string()),
        ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
    ];
    let empty = sha256_hex(b"");
    const VANILLA: &str = "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31";
    for (name, path, query, signature) in [
        ("get-vanilla", "/", None, VANILLA),
        ("get-slash", "//", None, VANILLA),
        ("get-relative", "/example/..", None, VANILLA),
        (
            "get-relative-relative",
            "/example1/example2/../..",
            None,
            VANILLA,
        ),
        ("get-slash-dot-slash", "/./", None, VANILLA),
        (
            "get-slashes",
            "//example//",
            None,
            "9a624bd73a37c9a373b5312afbebe7a714a789de108f0bdfe846570885f57e84",
        ),
        (
            "get-space",
            "/example space/",
            None,
            "652487583200325589f1fba4c7e578f72c47cb61beeca81406b39ddec1366741",
        ),
        (
            "get-utf8",
            "/\u{1234}",
            None,
            "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85",
        ),
        (
            "get-unreserved",
            "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            None,
            "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f",
        ),
        (
            "get-vanilla-query-order-key-case",
            "/",
            Some("Param2=value2&Param1=value1"),
            "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500",
        ),
        (
            "get-vanilla-query-order-key",
            "/",
            Some("Param1=value2&Param1=Value1"),
            "eedbc4e291e521cf13422ffca22be7d2eb8146eecf653089df300a15b2382bd1",
        ),
        (
            "get-vanilla-utf8-query",
            "/",
            Some("\u{1234}=bar"),
            "2cdec8eed098649ff3a119c94853b13c643bcf08f8b0a1d91e12c9027818dd04",
        ),
    ] {
        let (got, signed) = sign_v4(
            SECRET,
            &Aws4Request {
                region: "us-east-1",
                service: "service",
                method: "GET",
                canonical_uri: &canonical_uri(path, "service"),
                canonical_query: &canonical_query(query),
                headers: &headers,
                payload_hash: &empty,
                amzdate: "20150830T123600Z",
                datestamp: "20150830",
            },
        );
        assert_eq!(signed, "host;x-amz-date", "{name}");
        assert_eq!(got, signature, "{name}");
    }
}

/// The S3 signing names the AWS SDKs sign with `disableDoubleEncoding` (the S3 endpoint
/// ruleset's `s3`, `s3-outposts`, `s3-object-lambda` and `s3express`) each sign the path encoded
/// ONCE and never normalized; a name merely opening with `s3`, or any other service, signs it
/// normalized and encoded twice. The list is exact: no prefix, no case folding.
#[test]
fn the_s3_signing_names_encode_the_path_once_and_no_other_name_does() {
    let wire = "/bucket//./key%3Aa b";
    for service in ["s3", "s3-outposts", "s3-object-lambda", "s3express"] {
        assert_eq!(
            canonical_uri(wire, service),
            "/bucket//./key%3Aa%20b",
            "{service} encodes once, never normalized"
        );
        assert_eq!(
            canonical_uri("/bucket/a%2fb", service),
            "/bucket/a%2Fb",
            "{service} keeps an escaped `/` escaped"
        );
    }
    for service in [
        "s3control",
        "s3-control",
        "s3x",
        "s3express-control",
        "S3",
        "bedrock",
    ] {
        assert_eq!(
            canonical_uri(wire, service),
            "/bucket/key%253Aa%20b",
            "{service} is normalized and encoded twice"
        );
    }
}

/// The one-pass [`normalize_and_encode`] the signer runs is exactly [`uri_encode_path`] of
/// [`normalize_path`] (the two-pass oracle), over every path of up to five segments drawn from
/// empty, `.`, `..`, plain, escaped and space-bearing segments, rooted or not.
#[test]
fn the_one_pass_canonical_uri_is_the_two_pass_oracle() {
    const SEGMENTS: [&str; 7] = ["", ".", "..", "a", "%2F", "b c", "~é"];
    let mut checked = 0;
    let mut stack: Vec<Vec<usize>> = vec![Vec::new()];
    while let Some(picked) = stack.pop() {
        let joined = picked
            .iter()
            .map(|&i| SEGMENTS[i])
            .collect::<Vec<_>>()
            .join("/");
        for path in [joined.clone(), format!("/{joined}")] {
            assert_eq!(
                normalize_and_encode(&path),
                uri_encode_path(&normalize_path(&path)),
                "{path:?}"
            );
            checked += 1;
        }
        if picked.len() < 5 {
            for i in 0..SEGMENTS.len() {
                let mut next = picked.clone();
                next.push(i);
                stack.push(next);
            }
        }
    }
    assert!(checked > 30_000);
}

/// [`amz_stamps`] writes each stamp exactly, at day and leap-day boundaries and past the year
/// 9999 (where `{year:04}` widens), the datestamp the amzdate's first field.
#[test]
fn amz_time_writes_what_format_wrote() {
    for (epoch, expected) in [
        (0_u64, "19700101T000000Z"),
        (59, "19700101T000059Z"),
        (86_399, "19700101T235959Z"),
        (951_782_400, "20000229T000000Z"),
        (4_102_444_800, "21000101T000000Z"),
        (253_402_300_799, "99991231T235959Z"),
        (253_402_300_800, "100000101T000000Z"),
    ] {
        let (amz, date) = amz_stamps(epoch);
        assert_eq!(&*amz, expected, "{epoch}");
        assert_eq!(&*date, &expected[..expected.len() - 8], "{epoch}");
    }
}

/// DEPENDENCY-LADDER S16: the SigV4 percent codec pinned byte for byte before it moves to
/// `percent-encoding`. Every ASCII byte outside `A-Z a-z 0-9 - _ . ~` (and `/` in a path) is `%XX`
/// in uppercase hex; a UTF-8 character is each of its bytes escaped; a `%` that does not open two
/// hex digits is a literal `%` (escaped to `%25`); an escape is decoded once before re-encoding.
#[test]
fn the_sigv4_percent_codec_is_pinned_byte_for_byte() {
    let mut every_ascii = String::new();
    for b in 0u8..0x80 {
        every_ascii.push(b as char);
    }
    let mut expected = String::new();
    for b in 0u8..0x80 {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                expected.push(b as char)
            }
            _ => expected.push_str(&format!("%{b:02X}")),
        }
    }
    assert_eq!(uri_encode_path(&every_ascii), expected);
    assert_eq!(
        uri_encode_path("/caf\u{e9}/\u{1f600}"),
        "/caf%C3%A9/%F0%9F%98%80"
    );
    assert_eq!(uri_encode_path("%2F%zz"), "%252F%25zz");

    assert_eq!(canonical_query(Some("a/b=c/d")), "a%2Fb=c%2Fd");
    assert_eq!(canonical_query(Some("k=%")), "k=%25");
    assert_eq!(canonical_query(Some("k=%4")), "k=%254");
    assert_eq!(canonical_query(Some("k=a%")), "k=a%25");
    assert_eq!(canonical_query(Some("k=%41%7e%2d")), "k=A~-");
    assert_eq!(canonical_query(Some("k=%c3%a9")), "k=%C3%A9");
    assert_eq!(canonical_query(Some("k=%ff")), "k=%FF");
    assert_eq!(canonical_query(Some("k=%2525")), "k=%2525");
    assert_eq!(canonical_query(Some("=v&k")), "=v&k=");

    for service in ["s3", "bedrock"] {
        let once = service == "s3";
        assert_eq!(
            canonical_uri("/a%41%7e/%2f/%", service),
            if once {
                "/aA~/%2F/%25"
            } else {
                "/a%2541%257e/%252f/%25"
            },
            "{service}"
        );
        assert_eq!(canonical_uri("/x%4", service), "/x%254", "{service}");
        assert_eq!(
            canonical_uri("/caf\u{e9}%C3%A9", service),
            if once {
                "/caf%C3%A9%C3%A9"
            } else {
                "/caf%C3%A9%25C3%25A9"
            },
            "{service}"
        );
    }
}

/// Literal query names and values (every byte in the RFC 3986 unreserved set) emit identically
/// through `Page::push_str` as through `push_canonical_query_component`, both inline and past
/// `Page`'s 256-byte spill threshold.
#[test]
fn canonical_query_literal_fast_path_matches_bytewise_encoder() {
    const UNRESERVED: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~";
    let mut reference = Page::new();
    push_canonical_query_component(&mut reference, UNRESERVED);
    assert_eq!(reference.as_str(), UNRESERVED);

    let long_literal = UNRESERVED.repeat(5);
    let long_query = format!(
        "z={long_literal}&a%2Fb=plain&plain=a%2fb&bare&&=val&{UNRESERVED}={UNRESERVED}&mid=1+2"
    );
    let expected = format!(
        "=val&{UNRESERVED}={UNRESERVED}&a%2Fb=plain&bare=&mid=1%2B2&plain=a%2Fb&z={long_literal}"
    );
    assert_eq!(canonical_query(Some(&long_query)), expected);

    // Every single ASCII byte as a 1-byte name and 1-byte value matches the canonical byte iterator.
    for b in 0u8..0x80 {
        if b == b'&' || b == b'=' {
            continue;
        }
        let byte = [b];
        let s = std::str::from_utf8(&byte).expect("ASCII");
        let mut expected_comp = Page::new();
        push_canonical_query_component(&mut expected_comp, s);
        let q = format!("{s}={s}");
        assert_eq!(
            canonical_query(Some(&q)),
            format!("{}={}", expected_comp.as_str(), expected_comp.as_str()),
            "ASCII byte 0x{b:02x}"
        );
    }
}
