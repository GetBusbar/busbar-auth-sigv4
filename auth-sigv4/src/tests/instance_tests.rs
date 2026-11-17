// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE INSTANCE: the config judgement (`read`, the one `open` and `check` share, with the
//! migration folded into it), the head `outbound` parses and the answer it writes, both credential
//! modes, over the reference crypto. The whole call, custody read included, runs through the SDK
//! auth suite in the plugin crate's `tests/suite.rs`.

use super::*;
use crate::crypto::reference::{take_lines, Reference};
use busbar_plugin_abi::fail::refused;
use busbar_plugin_abi::host::level;

const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const NOW: u64 = 1_440_938_160;
const SCOPE: &str = r#"{"service":"svc","region":"us-east-1"}"#;

fn read_ok(config: &str, opening: bool) -> Read {
    match read(&Reference, config.as_bytes(), opening) {
        Ok(read) => read,
        Err(e) => panic!("{config}: refused: {}", e.text()),
    }
}

fn refusal(config: &str) -> (u32, String) {
    match read(&Reference, config.as_bytes(), true) {
        Ok(_) => panic!("{config}: opened"),
        Err(e) => (e.code(), e.text().to_string()),
    }
}

#[test]
fn an_empty_config_is_an_inbound_verifier() {
    let read = read_ok("{}", true);
    assert!(read.binding.is_none() && read.canonical.is_none());
    assert_eq!(refusal(r#"{"settings":{}}"#).0, refused::R_CONFIG);
    assert_eq!(
        refusal(r#"{"credential":{"$secret":1}}"#).0,
        refused::R_CONFIG
    );
}

#[test]
fn a_binding_keeps_its_params_and_the_credentials_handle_only() {
    let config = format!(r#"{{"style":"sigv4","credential":{{"$secret":7}},"settings":{SCOPE}}}"#);
    let read = read_ok(&config, true);
    let binding = read.binding.expect("a binding");
    assert_eq!(binding.params.service, "svc");
    assert_eq!(binding.params.region, "us-east-1");
    assert_eq!(binding.secret, Some(SecretHandle(7)));
    assert!(
        read.canonical.is_none(),
        "a canonical config is a fixed point"
    );
    let keyless = read_ok(&format!(r#"{{"style":"sigv4","settings":{SCOPE}}}"#), true);
    assert_eq!(keyless.binding.expect("a binding").secret, None);
}

/// The provider keys core forwards are dropped with one report line each on `open`, and the
/// canonical config handed back holds none of them; a dry run (`check`) reports nothing.
#[test]
fn forwarded_provider_keys_are_dropped_with_one_report_line_each() {
    let config = r#"{"style":"sigv4","credential":{"$secret":2},"settings":{"service":"svc","region":"us-east-1","token_url":"https://x","scope":"s","subject":"u"}}"#;
    let _ = take_lines();
    let read = read_ok(config, true);
    let lines = take_lines();
    assert_eq!(lines.len(), 3, "{lines:?}");
    for (key, (at, line)) in ["token_url", "scope", "subject"].iter().zip(
        // dropped in FORWARDED_KEYS order: token_url, token_uri, scope, subject
        lines.iter(),
    ) {
        assert_eq!(*at, level::INFO);
        assert!(line.starts_with(&format!("settings.{key}:")), "{line}");
        assert!(!line.contains("https://x"), "a value leaked: {line}");
    }
    let canonical = read.canonical.expect("something was dropped");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&canonical).expect("JSON"),
        serde_json::json!({
            "style": "sigv4",
            "credential": {"$secret": 2},
            "settings": {"service": "svc", "region": "us-east-1"},
        })
    );
    // The canonical config is a fixed point: nothing is dropped or handed back again.
    let again = read_ok(&canonical, true);
    assert!(again.canonical.is_none());
    assert!(take_lines().is_empty());
    // A dry run converts the same and reports nothing.
    let dry = read_ok(config, false);
    assert!(dry.canonical.is_some());
    assert!(take_lines().is_empty());
}

#[test]
fn a_config_in_no_known_shape_is_refused_without_echoing_it() {
    for bad in [
        "not json",
        "[1]",
        "null",
        r#"{"style":"sigv4","stile":"x"}"#,
        r#"{"style":"sigv4","credential":{"$secret":"hunter2"},"settings":{}}"#,
    ] {
        let (code, text) = refusal(bad);
        assert_eq!(code, refused::R_CONFIG, "{bad}");
        assert!(text.starts_with("config: must be"), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }
    let (code, text) = refusal(&format!(r#"{{"style":"kerberos","settings":{SCOPE}}}"#));
    assert_eq!(code, refused::R_CONFIG);
    assert_eq!(
        text,
        "settings: outbound auth style `kerberos` is not served by this plugin"
    );
    let (_, text) = refusal(r#"{"style":"sigv4","settings":{}}"#);
    assert_eq!(
        text,
        "settings.service: required for sigv4 signing\nsettings.region: required for sigv4 signing"
    );
}

/// The `D_ISSUED_SHAPE` body: the two lengths, then exactly three nested TEXT records (the id
/// prefix, the id alphabet, the secret alphabet), byte-equal to the 1.5.5 marks.
#[test]
fn the_issued_shape_is_the_1_5_5_marks() {
    let body = issued_shape();
    assert_eq!(body[..4], 20_u32.to_le_bytes());
    assert_eq!(body[4..8], 40_u32.to_le_bytes());
    let texts: Vec<&str> = Records::new(&body[8..])
        .map(|rec| {
            let rec = rec.expect("a record");
            assert_eq!(rec.tag, tag::TEXT);
            rec.text().expect("text")
        })
        .collect();
    assert_eq!(
        texts,
        [
            "AKIA",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        ]
    );
}

/// The `D_STYLE_FLAGS` body: `STYLE_PER_REQUEST`, then the style word.
#[test]
fn the_style_flags_say_per_request() {
    let body = style_flags();
    assert_eq!(body[..8], auth::STYLE_PER_REQUEST.to_le_bytes());
    assert_eq!(&body[8..], b"sigv4");
}

#[test]
fn a_url_splits_into_authority_path_and_query() {
    assert_eq!(
        split_url("https://bedrock-runtime.eu-west-1.amazonaws.com/model/m/converse?a=1#f"),
        Some((
            "bedrock-runtime.eu-west-1.amazonaws.com",
            "/model/m/converse",
            Some("a=1")
        ))
    );
    assert_eq!(
        split_url("http://svc.example:8080"),
        Some(("svc.example:8080", "/", None))
    );
    assert_eq!(
        split_url("https://svc.example?x=1"),
        Some(("svc.example", "/", Some("x=1")))
    );
    assert_eq!(
        split_url("https://svc.example/p?"),
        Some(("svc.example", "/p", None))
    );
    assert_eq!(split_url("https:///p"), None);
    assert_eq!(split_url("/p"), None);
}

#[test]
fn a_caller_authorization_loses_its_bearer_word() {
    assert_eq!(caller_token("Authorization", b"Bearer AK:S"), b"AK:S");
    assert_eq!(caller_token("authorization", b"bEaReR AK:S"), b"AK:S");
    assert_eq!(caller_token("authorization", b"AK:S"), b"AK:S");
    assert_eq!(caller_token("x-other", b"Bearer AK:S"), b"Bearer AK:S");
}

/// One `outbound` request's records, as core writes them.
struct Request<'a> {
    method: &'a str,
    url: &'a str,
    headers: Vec<(&'a str, &'a [u8])>,
    body_sha256: Option<[u8; 32]>,
    caller: Option<(&'a str, &'a [u8])>,
}

fn request<'a>() -> Request<'a> {
    Request {
        method: "POST",
        url: "https://svc.us-east-1.amazonaws.com/model/m/converse",
        headers: vec![("content-type", b"application/json")],
        body_sha256: Some(sha256(b"{}")),
        caller: None,
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    use crate::crypto::Env;
    Reference.sha256(data).expect("digests")
}

fn bytes(r: &Request<'_>) -> Vec<u8> {
    let mut w = Reply::new();
    w.put_text(auth::tag::O_METHOD, r.method).expect("room");
    w.put_text(auth::tag::O_URL, r.url).expect("room");
    for (name, value) in &r.headers {
        w.put_pair(tag::PAIR, name, value).expect("room");
    }
    if let Some(sha) = &r.body_sha256 {
        w.put(auth::tag::O_BODY_SHA256, sha).expect("room");
    }
    if let Some((header, value)) = r.caller {
        w.put_pair(auth::tag::O_CALLER_CRED, header, value)
            .expect("room");
    }
    w.put_fact(auth::F_MIN_VALID_S, 60).expect("room");
    w.as_bytes().to_vec()
}

fn binding() -> Binding {
    Binding {
        params: SigV4Params {
            service: "svc".into(),
            region: "us-east-1".into(),
            region_unread: None,
        },
        secret: Some(SecretHandle(1)),
    }
}

/// The `SET_HEADER` fields of an answer, and its facts.
fn fields(reply: &Reply) -> (Vec<(String, String)>, Vec<(u32, u64)>) {
    let mut set = Vec::new();
    let mut facts = Vec::new();
    for rec in Records::new(reply.as_bytes()) {
        let rec = rec.expect("a record");
        if rec.tag == auth::tag::SET_HEADER {
            let (name, value) = rec.pair().expect("a pair");
            set.push((
                name.to_string(),
                String::from_utf8(value.to_vec()).expect("text"),
            ));
        } else if rec.tag == tag::FACT {
            let fact: busbar_plugin_abi::records::FactRec = rec.pod().expect("a fact");
            facts.push((fact.key, fact.value));
        }
    }
    (set, facts)
}

fn run(r: &Request<'_>, raw: &str, who: Who) -> Result<Reply, Fail> {
    let encoded = bytes(r);
    let head = parse_head(&encoded)?;
    answer(&Reference, NOW, &binding(), &head, raw.as_bytes(), who)
}

fn authorization_for(access_key: &str, secret: &str, r: &Request<'_>) -> String {
    let hash = crate::sigv4::sha256_hex(b"{}");
    let host = "svc.us-east-1.amazonaws.com";
    let signed_over = vec![
        ("content-type".to_string(), "application/json".to_string()),
        ("host".to_string(), host.to_string()),
        ("x-amz-content-sha256".to_string(), hash.clone()),
        ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
    ];
    let (signature, signed_headers) = crate::fixtures::sign_v4(
        secret,
        "us-east-1",
        "svc",
        r.method,
        "/model/m/converse",
        "",
        &signed_over,
        &hash,
        "20150830T123600Z",
        "20150830",
    );
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/20150830/us-east-1/svc/aws4_request, \
         SignedHeaders={signed_headers}, Signature={signature}"
    )
}

#[test]
fn the_own_credential_signs_the_head_core_built() {
    let r = request();
    let reply = run(&r, &format!("AKIDEXAMPLE:{SECRET}"), Who::Own).expect("signs");
    let (set, facts) = fields(&reply);
    assert_eq!(
        set.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        ["authorization", "x-amz-date", "x-amz-content-sha256"]
    );
    assert_eq!(set[0].1, authorization_for("AKIDEXAMPLE", SECRET, &r));
    assert_eq!(set[1].1, "20150830T123600Z");
    assert_eq!(set[2].1, crate::sigv4::sha256_hex(b"{}"));
    // A per-request credential states F_CACHE_S 0; core ignores it (STYLE_PER_REQUEST).
    assert_eq!(facts, [(auth::F_CACHE_S, 0)]);
}

#[test]
fn a_caller_credential_signs_the_same_way() {
    let mut r = request();
    r.caller = Some(("authorization", b"Bearer CALLERID:calleR/secret"));
    let encoded = bytes(&r);
    let head = parse_head(&encoded).expect("parses");
    let lent = head.caller.expect("a caller credential");
    assert_eq!(lent, b"CALLERID:calleR/secret");
    let reply = answer(&Reference, NOW, &binding(), &head, lent, Who::Caller).expect("signs");
    let (set, _) = fields(&reply);
    assert_eq!(set[0].1, authorization_for("CALLERID", "calleR/secret", &r));
}

#[test]
fn the_head_is_parsed_for_what_a_signature_covers() {
    let mut r = request();
    r.headers = vec![
        ("content-type", b"application/json"),
        ("grpc-timeout", b"5S"),
        ("content-length", b"2"),
        ("X-Amz-Meta-A", b"v"),
        ("content-type", b"text/plain"),
    ];
    r.url = "https://svc.example/p/q?b=2&a=1";
    let encoded = bytes(&r);
    let head = parse_head(&encoded).expect("parses");
    assert_eq!(head.method, "POST");
    assert_eq!(head.authority, "svc.example");
    assert_eq!(head.path, "/p/q");
    assert_eq!(head.query.as_deref(), Some("b=2&a=1"));
    assert_eq!(head.content_type.as_deref(), Some("application/json"));
    // Every x-amz-* line and each further content-type line; never grpc-timeout or content-length.
    assert_eq!(
        head.signed.collect::<Vec<_>>(),
        [("X-Amz-Meta-A", "v"), ("content-type", "text/plain"),]
    );
    assert_eq!(head.body_sha256, Some(sha256(b"{}")));
}

#[test]
fn a_head_that_cannot_be_signed_is_refused_with_its_reason() {
    let mut r = request();
    r.method = "";
    assert_eq!(
        parse_head(&bytes(&r))
            .map(|_| ())
            .expect_err("refused")
            .text(),
        NO_METHOD
    );
    let mut r = request();
    r.url = "/just/a/path";
    assert_eq!(
        parse_head(&bytes(&r))
            .map(|_| ())
            .expect_err("refused")
            .text(),
        NO_AUTHORITY
    );
    let mut r = request();
    r.headers.push(("content-type", &[0xff]));
    r.headers.remove(0);
    assert_eq!(
        parse_head(&bytes(&r))
            .map(|_| ())
            .expect_err("refused")
            .text(),
        CONTENT_TYPE_NOT_UTF8
    );
    let mut r = request();
    r.headers.push(("x-amz-meta-a", &[0xff]));
    assert_eq!(
        parse_head(&bytes(&r))
            .map(|_| ())
            .expect_err("refused")
            .text(),
        AMZ_NOT_UTF8
    );
    let mut r = request();
    r.body_sha256 = None;
    let e = run(&r, &format!("AKID:{SECRET}"), Who::Own)
        .map(|_| ())
        .expect_err("refused");
    assert_eq!((e.code(), e.text()), (refused::R_INVALID, NO_BODY_HASH));
}

/// A credential that cannot sign refuses the call, never sends the request unsigned: an own
/// credential as `R_CONFIG` `credential:` lines, a caller's as `R_BAD_CREDENTIAL`; neither names
/// a byte of the credential.
#[test]
fn a_credential_that_cannot_sign_refuses_the_call() {
    let r = request();
    let e = run(&r, "AKIA:", Who::Own).map(|_| ()).expect_err("refused");
    assert_eq!(
        (e.code(), e.text()),
        (
            refused::R_CONFIG,
            "credential: the secret access key is empty"
        )
    );
    let e = run(&r, "no-colon-at-all", Who::Own)
        .map(|_| ())
        .expect_err("refused");
    assert_eq!(
        e.text(),
        "credential: expected ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]"
    );
    assert!(!e.text().contains("no-colon"));
    let e = run(&r, ":secret:", Who::Caller)
        .map(|_| ())
        .expect_err("refused");
    assert_eq!(e.code(), refused::R_BAD_CREDENTIAL);
    assert_eq!(
        e.text(),
        "caller credential: the access key id is empty; caller credential: the session token is empty"
    );
    let mut bad = binding();
    bad.params.service = "svc\u{7f}".into();
    let encoded = bytes(&r);
    let head = parse_head(&encoded).expect("parses");
    let e = answer(
        &Reference,
        NOW,
        &bad,
        &head,
        format!("AK:{SECRET}").as_bytes(),
        Who::Own,
    )
    .map(|_| ())
    .expect_err("refused");
    assert_eq!(e.text(), signing::AUTHORIZATION_UNSENDABLE);
}

/// Core's `region_unread` warning is logged with each signature, naming the host.
#[test]
fn a_defaulted_region_warns_on_every_signature() {
    let r = request();
    let mut b = binding();
    b.params.region_unread = Some("could not derive the signing region".into());
    let encoded = bytes(&r);
    let head = parse_head(&encoded).expect("parses");
    let _ = take_lines();
    for _ in 0..2 {
        answer(
            &Reference,
            NOW,
            &b,
            &head,
            format!("AK:{SECRET}").as_bytes(),
            Who::Own,
        )
        .expect("signs");
    }
    let lines = take_lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    for (at, line) in &lines {
        assert_eq!(*at, level::WARN);
        assert!(line.contains("svc.us-east-1.amazonaws.com"), "{line}");
        assert!(
            line.contains("could not derive the signing region"),
            "{line}"
        );
        assert!(!line.contains(SECRET), "the secret leaked: {line}");
    }
}

/// Request facts remain borrowed from the host's record buffer until terminal output.
#[test]
fn request_method_and_caller_credential_are_borrowed() {
    let mut r = request();
    r.caller = Some(("authorization", b"Bearer CALLERID:secret"));
    let encoded = bytes(&r);
    let head = parse_head(&encoded).expect("parses");
    let source = Records::new(&encoded)
        .map(|record| record.expect("record"))
        .find(|record| record.tag == auth::tag::O_METHOD)
        .expect("method");
    assert_eq!(head.method.as_ptr(), source.body.as_ptr());
    let caller = Records::new(&encoded)
        .map(|record| record.expect("record"))
        .find(|record| record.tag == auth::tag::O_CALLER_CRED)
        .expect("caller");
    let (_, value) = caller.pair().expect("caller pair");
    assert_eq!(head.caller.expect("caller").as_ptr(), value[7..].as_ptr());
}

#[test]
fn a_bad_credential_is_refused_before_an_absent_body_hash() {
    let mut r = request();
    r.body_sha256 = None;
    let error = run(&r, "missing-colon", Who::Own)
        .map(|_| ())
        .expect_err("refused");
    assert_eq!(error.code(), refused::R_CONFIG);
    assert_eq!(
        error.text(),
        "credential: expected ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]"
    );
}
