// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The AWS header-signing vectors at the inbound signature verifier boundary.
//! The fixture supplies the clock and the public AWS example credential. Core's
//! issued-credential lookup and the plugin's additional ingress policy are tested separately.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::json;

use super::{
    parse_amz_date, parse_authorization_header, verify_inbound_sigv4, InboundRequest,
    ParsedAuthHeader, VerifyError,
};
use crate::crypto::reference::{hmac_sha256, Reference};
use crate::sigv4::{canonical_query, canonical_uri, sha256_hex};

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
        // scope. Use the corresponding production URI mode without changing that scope.
        let path_mode = if context["normalize"].as_bool().expect("AWS normalize flag") {
            parsed.service
        } else {
            "s3"
        };
        let uri = canonical_uri(vector.path, path_mode);
        let query = canonical_query(vector.query);
        let payload_hash = sha256_hex(vector.body.as_bytes());
        let date = vector.header("x-amz-date");
        let request = InboundRequest {
            method: vector.method,
            canonical_uri: &uri,
            canonical_querystring: &query,
            headers: &vector.headers,
            payload_hash: &payload_hash,
            amzdate: date,
        };
        let now = parse_amz_date(date).expect("AWS vector timestamp");
        let result = verify_inbound_sigv4(&Reference, &parsed, &request, EXAMPLE_SECRET, now);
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
            let refused = verify_inbound_sigv4(&Reference, &forged, &request, EXAMPLE_SECRET, now);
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
