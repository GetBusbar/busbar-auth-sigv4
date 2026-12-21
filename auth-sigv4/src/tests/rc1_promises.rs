// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies outbound SigV4 signing against an independent spec-level reference computation
//! (method, canonical query, content-type, duplicate header merging, and AWS worked example).

use super::*;
use crate::crypto::reference::{hmac_sha256, sha256};
use crate::recipe::Aws4Request;
use crate::text::Page;

const HOST: &str = "svc.us-east-1.amazonaws.com";
const AMZ_DATE: &str = "20150830T123600Z";
const DATE: &str = "20150830";

fn independent_sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256(data))
}

fn independent_signature(canonical_request: &str) -> String {
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{AMZ_DATE}\n{DATE}/us-east-1/svc/aws4_request\n{}",
        independent_sha256_hex(canonical_request.as_bytes())
    );
    let mut key = format!("AWS4{SECRET}").into_bytes();
    for part in [DATE, "us-east-1", "svc", "aws4_request"] {
        key = hmac_sha256(&key, part.as_bytes()).to_vec();
    }
    hex::encode(hmac_sha256(&key, string_to_sign.as_bytes()))
}

fn independent_authorization(signed_headers: &str, canonical_request: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/{DATE}/us-east-1/svc/aws4_request, \
         SignedHeaders={signed_headers}, Signature={}",
        independent_signature(canonical_request)
    )
}

fn outbound_fields(r: &Request<'_>) -> Fields {
    let reply = run(r, &format!("AKIDEXAMPLE:{SECRET}"), Who::Own).expect("signs");
    fields(&reply).0
}

fn outbound_authorization(r: &Request<'_>) -> String {
    outbound_fields(r)
        .into_iter()
        .find(|(name, _)| name == "authorization")
        .map(|(_, value)| value)
        .expect("sets authorization")
}

mod promise_sigv4_signs_real_request {
    use super::*;

    #[test]
    fn method_query_and_content_type_match_an_independent_signer() {
        let url = "https://svc.us-east-1.amazonaws.com/items?b=2&a=x%20y&c=%7e&a=1";
        let canonical_query = "a=1&a=x%20y&b=2&c=~";
        let body = b"";
        let hash = independent_sha256_hex(body);
        for (method, content_type) in [
            ("GET", "text/plain; charset=utf-8"),
            ("PUT", "application/octet-stream"),
            ("DELETE", "application/x-www-form-urlencoded"),
            ("PATCH", "application/cbor"),
            ("HEAD", "application/xml"),
        ] {
            let mut r = request();
            r.method = method;
            r.url = url;
            r.headers = vec![("content-type", content_type.as_bytes())];
            r.body_sha256 = Some(sha256(body));
            let canonical_request = format!(
            "{method}\n/items\n{canonical_query}\n\
             content-type:{content_type}\nhost:{HOST}\nx-amz-content-sha256:{hash}\nx-amz-date:{AMZ_DATE}\n\n\
             content-type;host;x-amz-content-sha256;x-amz-date\n{hash}"
        );
            assert_eq!(
                outbound_authorization(&r),
                independent_authorization(
                    "content-type;host;x-amz-content-sha256;x-amz-date",
                    &canonical_request
                ),
                "{method} {content_type}"
            );
        }
    }

    #[test]
    fn the_query_is_signed_in_canonical_form_whatever_its_sent_order() {
        let mut sent_order = request();
        sent_order.method = "GET";
        sent_order.url = "https://svc.us-east-1.amazonaws.com/items?b=2&a=x%20y&c=%7e&a=1";
        let mut canonical_order = request();
        canonical_order.method = "GET";
        canonical_order.url = "https://svc.us-east-1.amazonaws.com/items?a=1&a=x%20y&b=2&c=~";
        assert_eq!(
            outbound_authorization(&sent_order),
            outbound_authorization(&canonical_order)
        );
        let mut changed = request();
        changed.method = "GET";
        changed.url = "https://svc.us-east-1.amazonaws.com/items?a=1&a=x%20y&b=3&c=~";
        assert_ne!(
            outbound_authorization(&sent_order),
            outbound_authorization(&changed)
        );
    }

    #[test]
    fn a_repeated_header_name_is_comma_merged_as_aws_specifies() {
        let body = b"part-bytes";
        let hash = independent_sha256_hex(body);
        let mut r = request();
        r.method = "PUT";
        r.url = "https://svc.us-east-1.amazonaws.com/uploads/k?uploadId=7&partNumber=2";
        r.headers = vec![
            ("content-type", b"application/octet-stream".as_slice()),
            ("x-amz-meta-tag", b"one".as_slice()),
            ("X-Amz-Meta-Tag", b"two".as_slice()),
        ];
        r.body_sha256 = Some(sha256(body));
        let canonical_request = format!(
        "PUT\n/uploads/k\npartNumber=2&uploadId=7\n\
         content-type:application/octet-stream\nhost:{HOST}\nx-amz-content-sha256:{hash}\nx-amz-date:{AMZ_DATE}\n\
         x-amz-meta-tag:one,two\n\n\
         content-type;host;x-amz-content-sha256;x-amz-date;x-amz-meta-tag\n{hash}"
    );
        let repeated = outbound_authorization(&r);
        assert_eq!(
            repeated,
            independent_authorization(
                "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-meta-tag",
                &canonical_request
            )
        );
        let mut folded = request();
        folded.method = r.method;
        folded.url = r.url;
        folded.body_sha256 = r.body_sha256;
        folded.headers = vec![
            ("content-type", b"application/octet-stream".as_slice()),
            ("x-amz-meta-tag", b"one,two".as_slice()),
        ];
        assert_eq!(outbound_authorization(&folded), repeated);
        let mut swapped = request();
        swapped.method = r.method;
        swapped.url = r.url;
        swapped.body_sha256 = r.body_sha256;
        swapped.headers = vec![
            ("content-type", b"application/octet-stream".as_slice()),
            ("x-amz-meta-tag", b"two".as_slice()),
            ("x-amz-meta-tag", b"one".as_slice()),
        ];
        assert_ne!(outbound_authorization(&swapped), repeated);
    }

    #[test]
    fn post_json_without_query_signs_as_1_5_5_did() {
        let r = request();
        assert_eq!(r.method, "POST");
        assert_eq!(r.url, "https://svc.us-east-1.amazonaws.com/p/q");
        let hash = independent_sha256_hex(b"{}");
        let canonical_request = format!(
        "POST\n/p/q\n\n\
         content-type:application/json\nhost:{HOST}\nx-amz-content-sha256:{hash}\nx-amz-date:{AMZ_DATE}\n\n\
         content-type;host;x-amz-content-sha256;x-amz-date\n{hash}"
    );
        let set = outbound_fields(&r);
        assert_eq!(
            set,
            [
                (
                    "authorization".to_owned(),
                    independent_authorization(
                        "content-type;host;x-amz-content-sha256;x-amz-date",
                        &canonical_request
                    )
                ),
                ("x-amz-date".to_owned(), AMZ_DATE.to_owned()),
                ("x-amz-content-sha256".to_owned(), hash),
            ]
        );
    }

    // AWS published worked example (GET iam ListUsers, 2015-08-30):
    // https://docs.aws.amazon.com/general/latest/gr/sigv4-signed-request-examples.html
    #[test]
    fn aws_published_get_query_form_example_signs_to_its_vector() {
        let mut query = Page::new();
        crate::sigv4::push_canonical_query(&mut query, Some("Version=2010-05-08&Action=ListUsers"));
        assert_eq!(query.as_str(), "Action=ListUsers&Version=2010-05-08");
        let mut uri = Page::new();
        crate::sigv4::push_canonical_uri(&mut uri, "/", "iam");
        let headers = [
            (
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8",
            ),
            ("host", "iam.amazonaws.com"),
            ("x-amz-date", AMZ_DATE),
        ];
        let empty = independent_sha256_hex(b"");
        let key = crate::fixtures::signing_key(SECRET, DATE, "us-east-1", "iam");
        let signed = crate::recipe::sign(
            &Reference,
            &key,
            &Aws4Request {
                region: "us-east-1",
                service: "iam",
                method: "GET",
                canonical_uri: uri.as_str(),
                canonical_query: query.as_str(),
                headers: headers.as_slice(),
                payload_hash: &empty,
                amzdate: AMZ_DATE,
                datestamp: DATE,
            },
            None,
        )
        .expect("signs");
        assert_eq!(signed.signed_headers, "content-type;host;x-amz-date");
        assert_eq!(
            signed.signature,
            "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }
}
