// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Runs the pinned AWS SigV4 header-signing test suite through `judge` (for normalized vectors)
//! and through the underlying selection, canonicalization, and signature check for vectors whose
//! fixture overrides path normalization independently of the credential scope's service name.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use super::{
    judge, parse_amz_date, parse_authorization_header, push_canonical_target, verify_amz_date,
    verify_checked_inbound_sigv4, InboundRequest, Issued, Judgement, ParsedAuthHeader, Payload,
    Request, SignedLines, VerifyError,
};
use crate::crypto::reference::{hmac_sha256, Reference};
use crate::sigv4::sha256_hex;
use crate::text::Page;

const EXAMPLE_KEY: &str = "AKIDEXAMPLE";
const EXAMPLE_SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

fn signed_requests(dir: &Path, requests: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("read AWS vector directory") {
        let path = entry.expect("read AWS vector entry").path();
        if path.is_dir() {
            signed_requests(&path, requests);
        } else if path
            .file_name()
            .is_some_and(|name| name == "header-signed-request.txt")
        {
            requests.push(path);
        }
    }
}

struct SignedRequest<'a> {
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    headers: Vec<(String, String)>,
    body: &'a str,
}

impl<'a> SignedRequest<'a> {
    fn parse(raw: &'a str) -> Self {
        let (head, body) = raw
            .split_once("\r\n\r\n")
            .or_else(|| raw.split_once("\n\n"))
            .unwrap_or((raw, ""));
        let mut lines = head.lines();
        let (method, target) = lines
            .next()
            .and_then(|line| line.strip_suffix(" HTTP/1.1"))
            .and_then(|line| line.split_once(' '))
            .expect("AWS request line");
        let (path, query) = match target.split_once('?') {
            Some((path, query)) => (path, Some(query)),
            None => (target, None),
        };

        let mut headers: Vec<(String, String)> = Vec::new();
        for line in lines {
            if line.starts_with([' ', '\t']) {
                // Decode HTTP line folding before handing fields to the verifier.
                let (_, value) = headers.last_mut().expect("continuation without a header");
                value.push(' ');
                value.push_str(line.trim_ascii());
            } else {
                let (name, value) = line.split_once(':').expect("AWS header");
                headers.push((name.to_owned(), value.trim_ascii().to_owned()));
            }
        }
        Self {
            method,
            path,
            query,
            headers,
            body,
        }
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
            .expect("AWS signed request header")
    }
}

/// Check AWS's signature over its pinned string-to-sign independently of Busbar's recipe.
fn reference_mac(string_to_sign: &str) -> [u8; 32] {
    let scope = string_to_sign
        .lines()
        .nth(2)
        .expect("AWS string-to-sign scope");
    let mut key = format!("AWS4{EXAMPLE_SECRET}").into_bytes();
    for component in scope.split('/') {
        key = hmac_sha256(&key, component.as_bytes()).to_vec();
    }
    hmac_sha256(&key, string_to_sign.as_bytes())
}

/// Judges `vector` as `judge` does once it has the secret; `path_mode` is the service whose path rule applies.
fn verify(
    parsed: &ParsedAuthHeader<&str>,
    vector: &SignedRequest<'_>,
    path_mode: &str,
) -> Result<(), VerifyError> {
    let date = vector.header("x-amz-date");
    let now = parse_amz_date(date).expect("AWS vector timestamp");
    verify_amz_date(date, parsed.datestamp, now)?;
    let lines: Vec<(&[u8], &[u8])> = vector
        .headers
        .iter()
        .map(|(name, value)| (name.as_bytes(), value.as_bytes()))
        .collect();
    let mut signed = SignedLines::named(parsed.signed_headers)?;
    assert!(signed.select(&lines), "AWS header values are visible ASCII");
    signed.complete(b"")?;
    let (mut uri, mut query) = (Page::new(), Page::new());
    push_canonical_target(&mut uri, &mut query, vector.path, vector.query, path_mode);
    let request = InboundRequest {
        method: vector.method,
        canonical_uri: &uri,
        canonical_querystring: &query,
        headers: signed.lines.as_slice(),
        payload_hash: &sha256_hex(vector.body.as_bytes()),
        amzdate: date,
    };
    verify_checked_inbound_sigv4(&Reference, parsed, &request, EXAMPLE_SECRET)
}

#[test]
#[ignore = "run by testing/conformance/aws-sigv4.sh with the pinned upstream suite"]
fn aws_sigv4_vectors() {
    let fixtures = std::env::var_os("AWS_SIGV4_VECTORS").expect("AWS suite path");
    let out = std::env::var_os("CONFORMANCE_OUT").expect("conformance output path");
    let revision = std::env::var("AWS_SIGV4_REVISION").expect("AWS suite commit");
    let digest = std::env::var("AWS_SIGV4_SHA256").expect("AWS suite archive checksum");
    let mut requests = Vec::new();
    signed_requests(Path::new(&fixtures), &mut requests);
    requests.sort();
    assert_eq!(
        requests.len(),
        38,
        "the pinned AWS v4 header-signing corpus"
    );

    let mut passed = 0;
    let mut control = true;
    let mut negative_control = false;
    for path in &requests {
        let raw = fs::read_to_string(path).expect("AWS signed request");
        let vector = SignedRequest::parse(&raw);
        let parsed =
            parse_authorization_header(vector.header("authorization")).expect("AWS authorization");
        assert_eq!(parsed.access_key_id, EXAMPLE_KEY);
        let case = path.parent().expect("AWS vector directory");
        let context: serde_json::Value =
            serde_json::from_slice(&fs::read(case.join("context.json")).expect("AWS context"))
                .expect("AWS context JSON");
        let sts =
            fs::read_to_string(case.join("header-string-to-sign.txt")).expect("AWS string-to-sign");
        let expected_mac = hex::decode(parsed.signature).expect("AWS signature hex");
        let reference = reference_mac(sts.trim_end_matches(['\r', '\n']));
        let matches = reference.as_ref() == expected_mac.as_slice();
        control &= matches;

        // The AWS fixture selects path normalization independently from the credential
        // scope. Run normalized vectors through `judge` directly, and use the `s3` path
        // mode override only when the fixture disables normalization for a non-S3 service.
        let normalize = context["normalize"].as_bool().expect("AWS normalize flag");
        let path_mode = if normalize { parsed.service } else { "s3" };
        let result = verify(&parsed, &vector, path_mode);
        if normalize {
            let now = parse_amz_date(vector.header("x-amz-date")).expect("AWS vector timestamp");
            let req = Request {
                method: vector.method.as_bytes(),
                path: vector.path.as_bytes(),
                query: vector.query.map(str::as_bytes),
                lines: vector
                    .headers
                    .iter()
                    .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
                    .collect(),
                body: Some(vector.body.as_bytes()),
                now,
                authority: b"",
            };
            assert_eq!(
                judge(&Reference, &req, Issued::Asked, Payload::Check),
                Judgement::Wanted(EXAMPLE_KEY),
                "{}: judge prefilter",
                path.display()
            );
            assert_eq!(
                judge(
                    &Reference,
                    &req,
                    Issued::Looked(EXAMPLE_SECRET.as_bytes()),
                    Payload::CheckedBeforeLookup,
                ),
                Judgement::Identity(EXAMPLE_KEY),
                "{}: judge verification",
                path.display()
            );
        }
        if result.is_ok() {
            passed += 1;
        }
        if case.file_name().is_some_and(|name| name == "get-vanilla") {
            // The verifier itself must refuse this vector's signature with one bit flipped.
            let mut altered = expected_mac;
            altered[0] ^= 1;
            let altered = hex::encode(altered);
            let forged = ParsedAuthHeader {
                signature: altered.as_str(),
                ..parsed
            };
            let refused = verify(&forged, &vector, path_mode);
            negative_control = matches && refused == Err(VerifyError::SignatureMismatch);
        }
        println!("{}: {result:?}; AWS control: {matches}", path.display());
    }

    let total = requests.len();
    let report = json!({
        "schema": "busbar.conformance.report/1",
        "kind": "conformance",
        "origin": "third-party",
        "suite": {"name": "AWS Signature Version 4 test suite", "version": &revision[..12], "commit": revision},
        "passed": passed, "failed": total - passed, "total": total, "skipped": 0,
        "controls": {
            "control": if control { "pass" } else { "fail" },
            "negative_control": if negative_control { "graded-red" } else { "not-red" },
        },
    });
    let out = Path::new(&out);
    fs::write(
        out.join("report.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    fs::write(out.join("aws-suite.sha256"), format!("{digest}\n")).unwrap();
    assert_eq!(passed, total, "AWS signed requests accepted");
    assert!(control && negative_control, "AWS fixture controls");
}
