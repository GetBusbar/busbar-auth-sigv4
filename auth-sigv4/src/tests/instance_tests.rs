// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for `instance.rs`: config validation, URL/head parsing, outbound/eventstream signing,
//! and day-key caching over the reference crypto.

use super::*;
use crate::crypto::reference::Reference;
use crate::inbound::parse_authorization_header;
use busbar_plugin_sdk::auth;
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};
use busbar_plugin_sdk::typed::auth::FrameRecord;

const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const NOW: u64 = 1_440_938_160;
const SCOPE: &str = r#"{"service":"svc","region":"us-east-1"}"#;

fn read_ok(config: &str, opening: bool) -> SigV4 {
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
    assert_eq!(binding.params.region.as_deref(), Some("us-east-1"));
    assert_eq!(binding.secret, Some(SecretHandle(7)));
    assert!(
        read.canonical.is_none(),
        "a canonical config is a fixed point"
    );
    let keyless = read_ok(&format!(r#"{{"style":"sigv4","settings":{SCOPE}}}"#), true);
    assert_eq!(keyless.binding.expect("a binding").secret, None);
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
        assert!(text.contains(r#""sigv4" | "sigv4-eventstream""#), "{text}");
        assert!(!text.contains("hunter2"), "{text}");
    }
    let (code, text) = refusal(r#"{"style":"sigv4","stile":"x"}"#);
    assert_eq!(code, refused::R_CONFIG);
    assert!(
        text.contains("stile"),
        "misspelled top-level key named: {text}"
    );
    let (code, text) = refusal(&format!(r#"{{"style":"kerberos","settings":{SCOPE}}}"#));
    assert_eq!(code, refused::R_CONFIG);
    assert_eq!(
        text,
        "settings: outbound auth style `kerberos` is not served by this plugin"
    );
    let (_, text) = refusal(r#"{"style":"sigv4","settings":{}}"#);
    assert_eq!(text, "settings.service: required for sigv4 signing");
}

#[test]
fn a_positional_credential_is_refused_at_check_and_open() {
    for style in ["sigv4", "sigv4-eventstream"] {
        let config = format!(r#"{{"style":"{style}","credential":[1],"settings":{SCOPE}}}"#);
        for opening in [false, true] {
            let err = read(&Reference, config.as_bytes(), opening).unwrap_err();
            assert_eq!(err.code(), refused::R_CONFIG);
            assert!(err.text().starts_with("config: must be"));
        }
    }
}

#[test]
fn eventstream_without_credential_is_refused_at_check_and_open() {
    let config =
        r#"{"style":"sigv4-eventstream","settings":{"service":"bedrock","region":"us-east-1"}}"#;
    for opening in [false, true] {
        let Err(e) = read(&Reference, config.as_bytes(), opening) else {
            panic!("{config}: accepted (opening {opening})");
        };
        assert_eq!(e.code(), refused::R_CONFIG, "opening {opening}");
        assert_eq!(
            e.text(),
            "config: style sigv4-eventstream requires a credential",
            "opening {opening}"
        );
    }
}

#[test]
fn a_secret_handle_outside_1_to_65535_is_refused() {
    for n in [0_u32, 65_536] {
        let config =
            format!(r#"{{"style":"sigv4","credential":{{"$secret":{n}}},"settings":{SCOPE}}}"#);
        for opening in [false, true] {
            let Err(e) = read(&Reference, config.as_bytes(), opening) else {
                panic!("{config}: accepted (opening {opening})");
            };
            assert_eq!(e.code(), refused::R_CONFIG, "{config}");
            assert_eq!(
                e.text(),
                "credential: $secret must be an integer from 1 to 65535"
            );
        }
    }
    for n in [1_u32, 65_535] {
        let config =
            format!(r#"{{"style":"sigv4","credential":{{"$secret":{n}}},"settings":{SCOPE}}}"#);
        assert!(read_ok(&config, false).binding.is_some());
        let binding = read_ok(&config, true).binding.expect("a binding");
        assert_eq!(binding.secret, Some(SecretHandle(n)));
    }
}

#[test]
fn invalid_secret_position_and_missing_service_are_reported_together() {
    let config = br#"{"style":"sigv4","credential":{"$secret":0},"settings":{}}"#;
    for opening in [false, true] {
        let error = read(&Reference, config, opening).expect_err("invalid binding");
        assert_eq!(error.code(), refused::R_CONFIG);
        assert_eq!(
            error.text(),
            "settings.service: required for sigv4 signing\ncredential: $secret must be an integer from 1 to 65535"
        );
    }
}

#[test]
fn a_url_splits_into_authority_path_and_query() {
    assert_eq!(
        split_url("https://svc.eu-west-1.amazonaws.com/p/q?a=1#f"),
        Some(("svc.eu-west-1.amazonaws.com", "/p/q", Some("a=1")))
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
    // Userinfo is never part of the `host` a request is sent with, so it is never signed.
    assert_eq!(
        split_url("https://user:pw@s3.us-east-1.amazonaws.com/k"),
        Some(("s3.us-east-1.amazonaws.com", "/k", None))
    );
    assert_eq!(
        split_url("https://a@b@svc.example:8443/p?x=1"),
        Some(("svc.example:8443", "/p", Some("x=1")))
    );
    assert_eq!(split_url("https://user@/p"), None);
    // A `#` before the `?` ends the URL there: the `?` is fragment text, not a query.
    assert_eq!(split_url("https://h/p#frag?x=1"), Some(("h", "/p", None)));
    // Scheme-default ports are stripped to match the `Host` header core sends on the wire;
    // non-default ports stay.
    for (url, authority) in [
        (
            "https://bedrock-runtime.us-east-1.amazonaws.com:443/p",
            "bedrock-runtime.us-east-1.amazonaws.com",
        ),
        ("HTTPS://svc.example:443", "svc.example"),
        ("wss://svc.example:443/s", "svc.example"),
        ("http://svc.example:80/p", "svc.example"),
        ("ws://svc.example:80/s", "svc.example"),
        ("https://u:p@[::1]:443/p", "[::1]"),
        ("https://svc.example:8443/p", "svc.example:8443"),
        ("https://svc.example:80/p", "svc.example:80"),
        ("http://svc.example:443/p", "svc.example:443"),
        ("http://svc.example:8080/p", "svc.example:8080"),
    ] {
        assert_eq!(split_url(url).map(|(a, _, _)| a), Some(authority), "{url}");
    }
    assert_eq!(
        split_url("https://svc.eu-west-1.amazonaws.com:443/p/q?a=1"),
        Some(("svc.eu-west-1.amazonaws.com", "/p/q", Some("a=1")))
    );
    assert_eq!(
        split_url("HTTPS://svc.example:443/p"),
        Some(("svc.example", "/p", None))
    );
    assert_eq!(
        split_url("wss://svc.example:443/stream"),
        Some(("svc.example", "/stream", None))
    );
    assert_eq!(
        split_url("http://svc.example:80/p"),
        Some(("svc.example", "/p", None))
    );
    assert_eq!(
        split_url("ws://svc.example:80/stream"),
        Some(("svc.example", "/stream", None))
    );
    assert_eq!(
        split_url("https://[2001:db8::1]:443/p"),
        Some(("[2001:db8::1]", "/p", None))
    );
    assert_eq!(
        split_url("https://svc.example:80/p"),
        Some(("svc.example:80", "/p", None))
    );
    assert_eq!(
        split_url("http://svc.example:443/p"),
        Some(("svc.example:443", "/p", None))
    );
    assert_eq!(
        split_url("https://svc.example:4430/p"),
        Some(("svc.example:4430", "/p", None))
    );
    assert_eq!(split_url("https://:443/p"), None);
}

#[test]
fn explicit_default_ports_sign_like_portless_urls_and_non_default_ports_stay_signed() {
    let raw = format!("AKIDEXAMPLE:{SECRET}");

    let portless = request();
    let mut with_443 = request();
    with_443.url = "https://svc.us-east-1.amazonaws.com:443/p/q";
    assert_eq!(
        fields(&run(&with_443, &raw, Who::Own).expect("signs :443")),
        fields(&run(&portless, &raw, Who::Own).expect("signs portless"))
    );

    let mut plain_portless = request();
    plain_portless.url = "http://svc.us-east-1.amazonaws.com/p/q";
    let mut with_80 = request();
    with_80.url = "http://svc.us-east-1.amazonaws.com:80/p/q";
    assert_eq!(
        fields(&run(&with_80, &raw, Who::Own).expect("signs :80")),
        fields(&run(&plain_portless, &raw, Who::Own).expect("signs plain portless"))
    );

    let mut with_8443 = request();
    with_8443.url = "https://svc.us-east-1.amazonaws.com:8443/p/q";
    let (set_8443, _) = fields(&run(&with_8443, &raw, Who::Own).expect("signs :8443"));
    let (set_portless, _) = fields(&run(&portless, &raw, Who::Own).expect("signs portless"));
    assert_ne!(set_8443[0].1, set_portless[0].1);

    let hash = crate::sigv4::sha256_hex(b"{}");
    let signed_over = vec![
        ("content-type".to_string(), "application/json".to_string()),
        (
            "host".to_string(),
            "svc.us-east-1.amazonaws.com:8443".to_string(),
        ),
        ("x-amz-content-sha256".to_string(), hash.clone()),
        ("x-amz-date".to_string(), "20150830T123600Z".to_string()),
    ];
    let (signature, signed_headers) = crate::fixtures::sign_v4(
        SECRET,
        &crate::recipe::Aws4Request {
            region: "us-east-1",
            service: "svc",
            method: "POST",
            canonical_uri: "/p/q",
            canonical_query: "",
            headers: &signed_over,
            payload_hash: &hash,
            amzdate: "20150830T123600Z",
            datestamp: "20150830",
        },
    );
    let expected_8443 = format!(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/svc/aws4_request, \
         SignedHeaders={signed_headers}, Signature={signature}"
    );
    assert_eq!(set_8443[0].1, expected_8443);
}

#[test]
fn the_config_shape_refusal_names_both_styles() {
    let (_, text) = refusal(r#"{"style":"sigv4-eventstream","setings":{}}"#);
    assert!(
        text.contains(r#""style": "sigv4" | "sigv4-eventstream""#),
        "{text}"
    );
}

#[test]
fn a_caller_authorization_loses_its_bearer_word() {
    assert_eq!(caller_token("Authorization", b"Bearer AK:S"), b"AK:S");
    assert_eq!(caller_token("authorization", b"bEaReR AK:S"), b"AK:S");
    assert_eq!(caller_token("authorization", b"AK:S"), b"AK:S");
    assert_eq!(caller_token("x-other", b"Bearer AK:S"), b"Bearer AK:S");
}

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
        url: "https://svc.us-east-1.amazonaws.com/p/q",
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

#[derive(Default)]
struct Lines<'a> {
    method: &'a str,
    url: &'a str,
    lines: Vec<(&'a str, &'a [u8])>,
    body: Option<&'a [u8]>,
    callers: Vec<(&'a str, &'a [u8])>,
}

impl<'a> Lent<'a> for Lines<'a> {
    fn method(&self) -> &'a str {
        self.method
    }
    fn url(&self) -> &'a str {
        self.url
    }
    fn lines(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.lines.iter().copied()
    }
    fn body_sha256(&self) -> Option<&'a [u8]> {
        self.body
    }
    fn callers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.callers.iter().copied()
    }
}

pub(super) fn parse_head<'a>(bytes: &'a [u8], own: Option<&[u8]>) -> Result<Head<'a>, Fail> {
    let mut lent = Lines::default();
    for rec in Records::new(bytes) {
        let rec = rec.map_err(Fail::from)?;
        match rec.tag {
            auth::tag::O_METHOD => lent.method = rec.text().map_err(Fail::from)?,
            auth::tag::O_URL => lent.url = rec.text().map_err(Fail::from)?,
            tag::PAIR => lent.lines.push(rec.pair().map_err(Fail::from)?),
            auth::tag::O_BODY_SHA256 => lent.body = Some(rec.body),
            auth::tag::O_CALLER_CRED => lent.callers.push(rec.pair().map_err(Fail::from)?),
            _ => {}
        }
    }
    super::parse_head(&lent, own)
}

fn signer<'a>(binding: &'a Binding, raw: &'a [u8], who: Who) -> Signer<'a> {
    match who {
        Who::Own => Signer::Own(raw, binding.keys.turn()),
        Who::Caller => Signer::Caller(raw),
    }
}

/// The answer as core receives it, which must fit the one size reserved before its first write.
pub(super) fn answer(
    env: &impl crate::crypto::Env,
    now: u64,
    binding: &Binding,
    head: &Head<'_>,
    raw: &[u8],
    who: Who,
) -> Result<Reply, Fail> {
    let mut reply = Reply::new();
    let mut reserved = None;
    let signer = signer(binding, raw, who);
    super::answer(env, now, binding, head, signer, |put| match put {
        Put::Reserve(bytes) => {
            assert!(reply.as_bytes().is_empty() && reserved.is_none());
            reserved = Some(bytes);
            Ok(())
        }
        Put::Header(name, value) => reply.put_pair(auth::tag::SET_HEADER, name, value),
        Put::ChainSeed(seed) => reply.put(auth::tag::CHAIN_SEED, seed),
        Put::CacheS(seconds) => reply.put_fact(auth::F_CACHE_S, seconds),
    })?;
    assert!(reserved.is_some_and(|bytes| reply.as_bytes().len() <= bytes));
    Ok(reply)
}

fn frame_records(bytes: &[u8]) -> impl Iterator<Item = FrameRecord<'_>> {
    Records::new(bytes).scan(false, |broken, rec| {
        if *broken {
            return None;
        }
        let Ok(rec) = rec else {
            *broken = true;
            return Some(FrameRecord::Malformed);
        };
        let judged = match rec.tag {
            auth::tag::FR_HEAD => rec
                .pod::<auth::FrameRec>()
                .ok()
                .map(|head| FrameRecord::Head {
                    last: head.flags & auth::FRAME_LAST != 0,
                    known: head.flags & !auth::FRAME_LAST == 0 && head._r == 0,
                }),
            auth::tag::FR_CHAIN => Some(FrameRecord::Chain(rec.body)),
            auth::tag::FR_PAYLOAD => Some(FrameRecord::Payload(rec.body)),
            tag::FACT => {
                rec.pod::<busbar_plugin_sdk::records::FactRec>()
                    .ok()
                    .map(|fact| match fact.value {
                        value if fact.key == auth::F_NOW_S => FrameRecord::Now(value),
                        _ => FrameRecord::Fact,
                    })
            }
            _ => Some(FrameRecord::Other),
        };
        *broken = judged.is_none();
        Some(judged.unwrap_or(FrameRecord::Malformed))
    })
}

fn frame_of(
    env: &impl crate::crypto::Env,
    params: &SigV4Params,
    credential: CredentialView<'_>,
    keys: &DayKeys,
    bytes: &[u8],
) -> Result<Reply, Fail> {
    let frame = eventstream::Frame::parse(frame_records(bytes))?;
    let mut reply = Reply::new();
    eventstream::frame(
        env,
        params,
        credential,
        keys.turn(),
        frame,
        |put| match put {
            eventstream::Put::Out(parts) => reply.put_parts(auth::tag::FR_OUT, parts),
            eventstream::Put::Next(state) => reply.put(auth::tag::FR_CHAIN_NEXT, state),
        },
    )?;
    Ok(reply)
}

fn binding() -> Binding {
    Binding {
        eventstream: false,
        params: SigV4Params {
            service: "svc".into(),
            region: Some("us-east-1".into()),
            ..SigV4Params::default()
        },
        secret: Some(SecretHandle(1)),
        keys: DayKeys::new(),
    }
}

type Fields = Vec<(String, String)>;

fn fields(reply: &Reply) -> (Fields, Vec<(u32, u64)>) {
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
            let fact: busbar_plugin_sdk::records::FactRec = rec.pod().expect("a fact");
            facts.push((fact.key, fact.value));
        }
    }
    (set, facts)
}

fn run(r: &Request<'_>, raw: &str, who: Who) -> Result<Reply, Fail> {
    let encoded = bytes(r);
    let head = parse_head(&encoded, Some(raw.as_bytes()))?;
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
        &crate::recipe::Aws4Request {
            region: "us-east-1",
            service: "svc",
            method: r.method,
            canonical_uri: "/p/q",
            canonical_query: "",
            headers: &signed_over,
            payload_hash: &hash,
            amzdate: "20150830T123600Z",
            datestamp: "20150830",
        },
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
fn outbound_signs_present_content_md5_values_in_request_order() {
    let raw = format!("AKIDEXAMPLE:{SECRET}");
    let first = ("Content-MD5", b"1B2M2Y8AsgTpgAmY7PhCfg==".as_slice());
    let second = ("cOnTeNt-Md5", b"XUFAKrxLKna5cZ2REBfFkg==".as_slice());
    // Reference HMACs over the canonical requests, with repeated values comma-joined.
    for (content_md5, signature) in [
        (
            [].as_slice(),
            "16a8dfdd5083b718abd632c649e739d3e81554173313411d83dd176c366f09cd",
        ),
        (
            [first].as_slice(),
            "d6f043c9dcddb878ae7cf46a885fc381a900010ba73132a7595e90e5e1e288d7",
        ),
        (
            [first, second].as_slice(),
            "41ac0b7b8871db0efabb4bb82ea493b740766f7bfbef5d396d1e8c157d222273",
        ),
        (
            [second, first].as_slice(),
            "da793a7c572467e52f07f5368bf419aebd16440e3fd83676480289fba16ab849",
        ),
    ] {
        let mut r = request();
        r.headers.extend_from_slice(content_md5);
        let reply = run(&r, &raw, Who::Own).expect("signs");
        let (set, _) = fields(&reply);
        assert!(set
            .iter()
            .all(|(name, _)| !name.eq_ignore_ascii_case("content-md5")));
        let auth = parse_authorization_header(&set[0].1).expect("sets SigV4 authorization");
        let signed_headers = if content_md5.is_empty() {
            "content-type;host;x-amz-content-sha256;x-amz-date"
        } else {
            "content-md5;content-type;host;x-amz-content-sha256;x-amz-date"
        };
        assert_eq!(auth.signed_headers, signed_headers, "{content_md5:?}");
        assert_eq!(auth.signature, signature, "{content_md5:?}");
    }
}

#[test]
fn outbound_refuses_non_utf8_content_md5() {
    let mut r = request();
    r.headers.push(("Content-MD5", b"1B2M2Y8AsgTpgAmY7PhCfg=="));
    r.headers.push(("CONTENT-MD5", &[0xff]));
    let err = run(&r, &format!("AKIDEXAMPLE:{SECRET}"), Who::Own)
        .map(|_| ())
        .expect_err("every content-md5 value must be UTF-8");
    assert_eq!(
        (err.code(), err.text()),
        (
            refused::R_INVALID,
            "sigv4 cannot sign: the content-md5 value is not UTF-8",
        )
    );
}

#[test]
fn outbound_authorization_signs_the_canonical_query_and_service_path() {
    let mut r = request();
    r.url = "https://svc.us-east-1.amazonaws.com/p//./q%2Fr?z=two+words&flag&a=%2f&a=%21";
    let encoded = bytes(&r);
    let head = parse_head(&encoded, None).expect("parses");
    let raw = format!("AKIDEXAMPLE:{SECRET}");

    // Both fixture signatures cover the canonical query `a=%21&a=%2F&flag=&z=two%2Bwords`.
    for (service, signature) in [
        // S3 signs `/p//./q%2Fr`.
        (
            "s3",
            "98db5289f8a3ad5ac583e6dd94d0712cd3f4402fc0db660fdb9fb961cae33c83",
        ),
        // Other services sign `/p/q%252Fr`.
        (
            "svc",
            "69b897707302b74371d412770c152635655569af5301063b866f20803f6f1bd4",
        ),
    ] {
        let mut binding = binding();
        binding.params.service = service.into();
        let reply =
            answer(&Reference, NOW, &binding, &head, raw.as_bytes(), Who::Own).expect("signs");
        let (set, _) = fields(&reply);
        let (_, authorization) = set
            .iter()
            .find(|(name, _)| name == "authorization")
            .expect("sets authorization");
        let expected = format!(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/{service}/aws4_request, \
             SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date, Signature={signature}"
        );
        assert_eq!(authorization, &expected, "{service}");
    }
}

#[test]
fn a_caller_credential_signs_the_same_way() {
    let mut r = request();
    r.caller = Some(("authorization", b"Bearer CALLERID:calleR/secret"));
    let encoded = bytes(&r);
    let head = parse_head(&encoded, None).expect("parses");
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
    let head = parse_head(&encoded, None).expect("parses");
    assert_eq!(head.method, "POST");
    assert_eq!(head.authority, "svc.example");
    assert_eq!(head.path, "/p/q");
    assert_eq!(head.query, Some("b=2&a=1"));
    // The signed lines are kept in request order.
    assert_eq!(
        head.signed.as_slice(),
        [
            ("content-type", "application/json"),
            ("X-Amz-Meta-A", "v"),
            ("content-type", "text/plain"),
        ]
    );
    assert_eq!(head.body_sha256, Some(sha256(b"{}")));
}

#[test]
fn the_bare_amz_header_prefix_is_signed() {
    let mut r = request();
    r.headers.push(("X-AmZ-", b"kept"));
    let reply = run(&r, &format!("AKIDEXAMPLE:{SECRET}"), Who::Own).expect("signs");
    let (set, _) = fields(&reply);
    assert!(set[0]
        .1
        .contains("SignedHeaders=content-type;host;x-amz-;x-amz-content-sha256;x-amz-date,"));
}

#[test]
fn signing_uses_only_the_header_values_it_will_send() {
    let raw = format!("AKID:{SECRET}:temporary");
    let expected = fields(&run(&request(), &raw, Who::Own).expect("baseline"));
    for name in ["X-Amz-Date", "x-amz-content-sha256", "X-Amz-Security-Token"] {
        let mut req = request();
        req.headers.push((name, &[0xa3]));
        let result = run(&req, &raw, Who::Own).expect("signer replaces this header");
        assert_eq!(fields(&result), expected, "{name}");
    }
    let mut req = request();
    req.headers.push(("x-amz-security-token", &[0xa3]));
    let err = run(&req, &format!("AKID:{SECRET}"), Who::Own)
        .err()
        .expect("a retained token must be readable");
    assert_eq!(err.text(), AMZ_NOT_UTF8);
}

#[test]
fn signing_keeps_forwarded_security_tokens_in_request_order() {
    let raw = format!("AKID:{SECRET}");
    let mut repeated = request();
    repeated.headers.extend([
        ("X-Amz-Security-Token", b"first".as_slice()),
        ("x-amz-meta-a", b"kept".as_slice()),
        ("x-amz-security-token", b"second".as_slice()),
    ]);
    let mut folded = request();
    folded.headers.extend([
        ("x-amz-meta-a", b"kept".as_slice()),
        ("x-amz-security-token", b"first,second".as_slice()),
    ]);

    let repeated = fields(&run(&repeated, &raw, Who::Own).expect("signs repeated tokens"));
    assert_eq!(
        repeated,
        fields(&run(&folded, &raw, Who::Own).expect("signs combined tokens"))
    );
    let (set, _) = repeated;
    let auth = parse_authorization_header(&set[0].1).expect("sets SigV4 authorization");
    assert!(auth
        .signed_headers
        .split(';')
        .any(|header| header == "x-amz-security-token"));

    folded.headers.last_mut().expect("the folded token").1 = b"first,changed";
    let (changed_set, _) = fields(&run(&folded, &raw, Who::Own).expect("signs the changed token"));
    let changed_auth =
        parse_authorization_header(&changed_set[0].1).expect("sets SigV4 authorization");
    assert_ne!(auth.signature, changed_auth.signature);
}

#[test]
fn the_first_unreadable_retained_header_is_refused() {
    let mut req = request();
    req.headers.push(("x-amz-security-token", &[0xa3]));
    req.headers.push(("content-type", &[0xff]));
    let err = run(&req, &format!("AKID:{SECRET}"), Who::Own)
        .map(|_| ())
        .expect_err("unreadable token comes first");
    assert_eq!(err.text(), AMZ_NOT_UTF8);

    let raw = format!("Bearer AKID:{SECRET}:temporary");
    req.caller = Some(("authorization", raw.as_bytes()));
    let err = parse_head(&bytes(&req), None)
        .map(|_| ())
        .expect_err("the caller credential replaces the token");
    assert_eq!(err.text(), CONTENT_TYPE_NOT_UTF8);
}

#[test]
fn a_head_that_cannot_be_signed_is_refused_with_its_reason() {
    let mut r = request();
    r.method = "";
    assert_eq!(
        parse_head(&bytes(&r), None)
            .map(|_| ())
            .expect_err("refused")
            .text(),
        NO_METHOD
    );
    let mut r = request();
    r.url = "/just/a/path";
    assert_eq!(
        parse_head(&bytes(&r), None)
            .map(|_| ())
            .expect_err("refused")
            .text(),
        NO_AUTHORITY
    );
    let mut r = request();
    r.headers.push(("content-type", &[0xff]));
    r.headers.remove(0);
    assert_eq!(
        parse_head(&bytes(&r), None)
            .map(|_| ())
            .expect_err("refused")
            .text(),
        CONTENT_TYPE_NOT_UTF8
    );
    let mut r = request();
    r.headers.push(("x-amz-meta-a", &[0xff]));
    assert_eq!(
        parse_head(&bytes(&r), None)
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
    let head = parse_head(&encoded, None).expect("parses");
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

#[test]
fn request_method_and_caller_credential_are_borrowed() {
    let mut r = request();
    r.caller = Some(("authorization", b"Bearer CALLERID:secret"));
    let encoded = bytes(&r);
    let head = parse_head(&encoded, None).expect("parses");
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

#[derive(Deserialize)]
struct StreamVector {
    host: String,
    now: u64,
    seed: String,
    frames: Vec<FrameVector>,
    smithy_string_to_sign: String,
}

#[derive(Deserialize)]
struct FrameVector {
    now: u64,
    last: bool,
    payload: String,
    signature: String,
    wire: String,
}

fn stream_vector() -> StreamVector {
    serde_json::from_str(include_str!("../../tests/vectors/eventstream.json")).expect("vector")
}

fn frame_request(chain: &[u8], payload: &[u8], flags: u32, now: u64) -> Reply {
    let mut req = Reply::new();
    req.put_pod(auth::tag::FR_HEAD, &auth::FrameRec { flags, _r: 0 })
        .expect("head");
    req.put(auth::tag::FR_CHAIN, chain).expect("chain");
    req.put(auth::tag::FR_PAYLOAD, payload).expect("payload");
    req.put_fact(auth::F_NOW_S, now).expect("clock");
    req
}

fn record(reply: &Reply, tag: u16) -> &[u8] {
    let mut matching = Records::new(reply.as_bytes())
        .map(|r| r.expect("valid record"))
        .filter(|r| r.tag == tag);
    let body = matching.next().expect("required record").body;
    assert!(matching.next().is_none(), "duplicate record");
    body
}

#[test]
fn stream_fingerprint_keeps_both_separators_inline_and_on_the_heap() {
    let inline_limit = crate::text::Page::INLINE_CAPACITY - b"AKID\0secret\0".len();
    for token_len in [0, inline_limit, inline_limit + 1, 1024] {
        let token = "t".repeat(token_len);
        let raw = if token.is_empty() {
            "AKID:secret".to_string()
        } else {
            format!("AKID:secret:{token}")
        };
        let credential = CredentialView::parse(&raw).expect("credential");
        let fp = eventstream::credential_fingerprint(&Reference, credential).expect("fingerprint");
        let expected = sha256(format!("AKID\0secret\0{token}").as_bytes());
        assert_eq!(fp.as_str(), hex::encode(expected));
    }
}

#[test]
fn signing_requires_a_four_digit_year_for_heads_and_frames() {
    const LAST: u64 = 253_402_300_799;
    let raw = b"AKID:secret";
    let encoded = bytes(&request());
    let head = parse_head(&encoded, Some(raw)).expect("head");
    let mut binding = binding();
    for stream in [false, true] {
        binding.eventstream = stream;
        let sign = |now| answer(&Reference, now, &binding, &head, raw, Who::Own);
        let reply = sign(LAST).expect("last representable second");
        assert_eq!(fields(&reply).0[1].1, "99991231T235959Z");
        for now in [LAST + 1, u64::MAX] {
            let error = sign(now).err().expect("year exceeds 9999");
            assert_eq!(error.code(), refused::R_INVALID);
        }
        if stream {
            let chain = record(&reply, auth::tag::CHAIN_SEED);
            let credential = CredentialView::parse("AKID:secret").expect("credential");
            let frame = |now| {
                frame_of(
                    &Reference,
                    &binding.params,
                    credential,
                    &binding.keys,
                    frame_request(chain, b"x", 0, now).as_bytes(),
                )
            };
            frame(LAST).expect("last representable frame");
            let error = frame(LAST + 1).err().expect("year exceeds 9999");
            assert_eq!(error.code(), refused::R_INVALID);
        }
    }
}

#[test]
fn eventstream_head_three_frames_and_terminator_match_the_wire_vectors() {
    // The AWS SDK's BaseEventStreamAsyncAws4Signer uses this payload marker for the head.
    // https://github.com/aws/aws-sdk-java-v2/blob/master/core/auth/src/main/java/software/amazon/awssdk/auth/signer/internal/BaseEventStreamAsyncAws4Signer.java
    const MARKER: &str = "STREAMING-AWS4-HMAC-SHA256-EVENTS";
    let vector = stream_vector();
    let url = format!("https://{}/", vector.host);
    let req = bytes(&Request {
        method: "POST",
        url: &url,
        headers: Vec::new(),
        body_sha256: None,
        caller: None,
    });
    let seed = &vector.seed;
    let raw = format!("AKIDEXAMPLE:{SECRET}");
    let expected = format!(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/19731129/us-east-1/testservice/aws4_request, \
         SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={seed}"
    );
    for settings in [
        r#"{"service":"testservice","region":"us-east-1"}"#,
        r#"{"service":"testservice"}"#,
    ] {
        let config = format!(
            r#"{{"style":"sigv4-eventstream","credential":{{"$secret":1}},"settings":{settings}}}"#
        );
        let binding = read_ok(&config, true).binding.expect("stream binding");
        let head = parse_head(&req, Some(raw.as_bytes())).expect("streaming head");
        let reply = answer(
            &Reference,
            vector.now,
            &binding,
            &head,
            raw.as_bytes(),
            Who::Own,
        )
        .expect("signed stream head");
        let (headers, _) = fields(&reply);
        assert!(headers
            .iter()
            .any(|(name, value)| name == "x-amz-content-sha256" && value == MARKER));
        assert!(headers
            .iter()
            .any(|(name, value)| name == "authorization" && value == &expected));

        let suffix = if binding.params.region.is_some() {
            ""
        } else {
            "us-east-1"
        };
        let cred_view = CredentialView::parse(&raw).expect("credential");
        let fp = eventstream::credential_fingerprint(&Reference, cred_view)
            .expect("credential fingerprint");
        let mut chain = record(&reply, auth::tag::CHAIN_SEED).to_vec();
        assert_eq!(chain, format!("{seed}{}{suffix}", fp.as_str()).as_bytes());
        for frame in &vector.frames {
            let payload = hex::decode(&frame.payload).expect("inner event");
            let flags = if frame.last { auth::FRAME_LAST } else { 0 };
            let req = frame_request(&chain, &payload, flags, frame.now);
            let signed = frame_of(
                &Reference,
                &binding.params,
                cred_view,
                &binding.keys,
                req.as_bytes(),
            )
            .expect("signed frame");
            assert_eq!(hex::encode(record(&signed, auth::tag::FR_OUT)), frame.wire);
            chain = record(&signed, auth::tag::FR_CHAIN_NEXT).to_vec();
            assert_eq!(
                chain,
                format!("{}{}{suffix}", frame.signature, fp.as_str()).as_bytes()
            );
        }
    }
}

#[test]
fn independent_frame_vectors_match_the_smithy_string_to_sign() {
    // aws-sigv4/src/event_stream.rs::tests::string_to_sign (Apache-2.0).
    // https://github.com/smithy-lang/smithy-rs/blob/main/aws/rust-runtime/aws-sigv4/src/event_stream.rs
    let vector = stream_vector();
    assert_eq!(
        vector.smithy_string_to_sign,
        concat!(
            "AWS4-HMAC-SHA256-PAYLOAD\n",
            "19731129T213309Z\n",
            "19731129/us-east-1/testservice/aws4_request\n",
            "be1f8c7d79ef8e1abc5254a2c70e4da3bfaf4f07328f527444e1fc6ea67273e2\n",
            "0c0e3b3bf66b59b976181bd7d401927bbd624107303c713fd1e5f3d3c8dd1b1e\n",
            "f2eba0f2e95967ee9fbc6db5e678d2fd599229c0d04b11e4fc8e0f2a02a806c6",
        )
    );

    // Sign Smithy's exact input with the opening credential, verify a rotated credential mid-stream
    // is refused, and verify continuing with the opening credential matches Smithy's expected link.
    let params = SigV4Params {
        service: "testservice".into(),
        region: Some("us-east-1".into()),
        ..SigV4Params::default()
    };
    let smithy_prior = hex::encode(sha256(b"last message sts"));
    let opening_raw = format!("AKIDEXAMPLE:{SECRET}");
    let opening_cred = CredentialView::parse(&opening_raw).expect("credential");
    let opening_fp = eventstream::credential_fingerprint(&Reference, opening_cred)
        .expect("opening credential fingerprint");
    let prior = format!("{smithy_prior}{}", opening_fp.as_str());
    let payload = hex::decode(&vector.frames[0].payload).expect("inner event");
    let keys = DayKeys::new();

    let rotated_raw = "AKIDEXAMPLE:rotated-secret";
    let rotated_req = frame_request(prior.as_bytes(), &payload, 0, vector.now);
    let rotated_err = frame_of(
        &Reference,
        &params,
        CredentialView::parse(rotated_raw).expect("rotated credential"),
        &keys,
        rotated_req.as_bytes(),
    )
    .err()
    .expect("rotated credential mid-stream must be refused");
    assert_eq!(rotated_err.code(), refused::R_BAD_CREDENTIAL);
    assert!(
        rotated_err.text().contains("credential changed"),
        "{}",
        rotated_err.text()
    );

    let req = frame_request(prior.as_bytes(), &payload, 0, vector.now);
    let signed = frame_of(&Reference, &params, opening_cred, &keys, req.as_bytes())
        .expect("frame signed with the opening credential");
    let day_key = crate::fixtures::signing_key(SECRET, "19731129", "us-east-1", "testservice");
    let mut expected = crate::crypto::Key32::empty();
    Reference
        .hmac_sha256(
            day_key.as_bytes(),
            vector.smithy_string_to_sign.as_bytes(),
            &mut expected,
        )
        .expect("Smithy input HMAC");
    let next =
        std::str::from_utf8(record(&signed, auth::tag::FR_CHAIN_NEXT)).expect("hex signature");
    assert_eq!(
        next,
        format!(
            "{}{}",
            hex::encode(expected.as_bytes()),
            opening_fp.as_str()
        )
    );
}

#[test]
fn empty_array_is_refused_and_eventstream_reports_settings_and_missing_credential_together() {
    let (code, text) = refusal("[]");
    assert_eq!(code, refused::R_CONFIG);
    assert!(text.starts_with("config: must be"), "{text}");

    let (code, text) = refusal(r#"{"style":"sigv4-eventstream","settings":{}}"#);
    assert_eq!(code, refused::R_CONFIG);
    assert!(
        text.contains("settings.service: required for sigv4 signing"),
        "{text}"
    );
    assert!(
        text.contains("config: style sigv4-eventstream requires a credential"),
        "{text}"
    );
}

#[test]
fn malformed_frame_inputs_are_refused() {
    let binding = binding();
    let credential = CredentialView::parse("AKID:secret").expect("credential");
    let fp = eventstream::credential_fingerprint(&Reference, credential).expect("fp");
    let chain = format!("{}{}", stream_vector().seed, fp.as_str());
    // A valid fingerprint after a prior signature that is not hex.
    let bad_prior = format!("{}{}", "G".repeat(64), fp.as_str());
    let duplicate_clock = {
        let mut req = frame_request(chain.as_bytes(), b"x", 0, NOW);
        req.put_fact(auth::F_NOW_S, NOW).unwrap();
        req
    };
    for req in [
        Reply::new(),
        duplicate_clock,
        frame_request(chain.as_bytes(), b"", 0, NOW),
        frame_request(chain.as_bytes(), b"x", auth::FRAME_LAST, NOW),
        frame_request(chain.as_bytes(), b"x", 2, NOW),
        frame_request(chain.as_bytes(), b"x", 0, u64::MAX),
        frame_request(b"short", b"x", 0, NOW),
        // A prior signature with no fingerprint after it.
        frame_request(stream_vector().seed.as_bytes(), b"x", 0, NOW),
        frame_request(bad_prior.as_bytes(), b"x", 0, NOW),
        // Uppercase hex is no signature this signer wrote.
        frame_request(chain.to_ascii_uppercase().as_bytes(), b"x", 0, NOW),
        // A clock past the event-stream millisecond range.
        frame_request(chain.as_bytes(), b"x", 0, i64::MAX as u64),
        // A frame missing exactly one of its head, chain, payload or clock record.
        {
            let mut req = Reply::new();
            req.put(auth::tag::FR_CHAIN, chain.as_bytes()).unwrap();
            req.put(auth::tag::FR_PAYLOAD, b"x").unwrap();
            req.put_fact(auth::F_NOW_S, NOW).unwrap();
            req
        },
        {
            let mut req = Reply::new();
            req.put_pod(auth::tag::FR_HEAD, &auth::FrameRec { flags: 0, _r: 0 })
                .unwrap();
            req.put(auth::tag::FR_PAYLOAD, b"x").unwrap();
            req.put_fact(auth::F_NOW_S, NOW).unwrap();
            req
        },
        {
            let mut req = Reply::new();
            req.put_pod(auth::tag::FR_HEAD, &auth::FrameRec { flags: 0, _r: 0 })
                .unwrap();
            req.put(auth::tag::FR_CHAIN, chain.as_bytes()).unwrap();
            req.put_fact(auth::F_NOW_S, NOW).unwrap();
            req
        },
        {
            let mut req = Reply::new();
            req.put_pod(auth::tag::FR_HEAD, &auth::FrameRec { flags: 0, _r: 0 })
                .unwrap();
            req.put(auth::tag::FR_CHAIN, chain.as_bytes()).unwrap();
            req.put(auth::tag::FR_PAYLOAD, b"x").unwrap();
            req
        },
        // A nonzero reserved field, a second head, a second chain, a second payload, an unknown tag.
        {
            let mut req = Reply::new();
            req.put_pod(auth::tag::FR_HEAD, &auth::FrameRec { flags: 0, _r: 1 })
                .unwrap();
            req.put(auth::tag::FR_CHAIN, chain.as_bytes()).unwrap();
            req.put(auth::tag::FR_PAYLOAD, b"x").unwrap();
            req.put_fact(auth::F_NOW_S, NOW).unwrap();
            req
        },
        {
            let mut req = frame_request(chain.as_bytes(), b"x", 0, NOW);
            req.put_pod(auth::tag::FR_HEAD, &auth::FrameRec { flags: 0, _r: 0 })
                .unwrap();
            req
        },
        {
            let mut req = frame_request(chain.as_bytes(), b"x", 0, NOW);
            req.put(auth::tag::FR_CHAIN, chain.as_bytes()).unwrap();
            req
        },
        {
            let mut req = frame_request(chain.as_bytes(), b"x", 0, NOW);
            req.put(auth::tag::FR_PAYLOAD, b"y").unwrap();
            req
        },
        {
            let mut req = frame_request(chain.as_bytes(), b"x", 0, NOW);
            req.put(auth::tag::FR_OUT, b"x").unwrap();
            req
        },
    ] {
        let error = frame_of(
            &Reference,
            &binding.params,
            credential,
            &binding.keys,
            req.as_bytes(),
        )
        .err()
        .expect("malformed request");
        assert_eq!(error.code(), refused::R_INVALID);
    }
}

#[test]
fn a_frame_chain_region_suffix_is_checked_against_the_binding() {
    let seed = stream_vector().seed;
    let credential = CredentialView::parse("AKID:secret").expect("credential");
    let fp = eventstream::credential_fingerprint(&Reference, credential).expect("fp");
    let set = binding().params;
    let inferred = SigV4Params {
        region: None,
        ..binding().params
    };
    let after = SigV4Params {
        region_after: vec!["bedrock-runtime".into()],
        ..inferred.clone()
    };
    let default_only = SigV4Params {
        region_default: Some("local-1".into()),
        ..inferred.clone()
    };
    let label_64 = "a".repeat(64);
    let label_65 = "a".repeat(65);
    for (params, suffix, signs) in [
        (&set, "", true),
        (&set, "us-east-1", false),
        (&inferred, "us-east-1", true),
        (&inferred, "", false),
        (&inferred, "custom-9", false),
        (&inferred, "x/other-svc", false),
        (&inferred, "US-EAST-1", false),
        (&after, "custom-9", true),
        // `region_default` may be 64 long, so a 64-byte suffix chains; 65 never does.
        (&after, label_64.as_str(), true),
        (&after, label_65.as_str(), false),
        // A default no AWS region code spells opens a stream, so its frames must sign too.
        (&default_only, "local-1", true),
    ] {
        let chain = format!("{seed}{}{suffix}", fp.as_str());
        let req = frame_request(chain.as_bytes(), b"x", 0, NOW);
        let signed = frame_of(
            &Reference,
            params,
            credential,
            &DayKeys::new(),
            req.as_bytes(),
        );
        match signed {
            Ok(reply) => {
                assert!(signs, "{suffix:?} signed");
                let next = record(&reply, auth::tag::FR_CHAIN_NEXT);
                assert!(next.ends_with(suffix.as_bytes()), "{suffix:?} carried on");
            }
            Err(error) => {
                assert!(!signs, "{suffix:?}: {}", error.text());
                assert_eq!(error.code(), refused::R_INVALID, "{suffix:?}");
            }
        }
    }
}

/// Counts HMAC calls: 4 for day-key derivation plus 1 for signing.
#[derive(Default)]
struct CountingEnv {
    hmacs: std::cell::Cell<usize>,
}

impl crate::crypto::Env for CountingEnv {
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], busbar_plugin_sdk::host::CryptoErr> {
        Reference.sha256(data)
    }

    fn sha256_into(
        &self,
        data: &[u8],
        out: &mut crate::crypto::Key32,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Reference.sha256_into(data, out)
    }

    fn hmac_sha256(
        &self,
        key: &[u8],
        data: &[u8],
        out: &mut crate::crypto::Key32,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        self.hmacs.set(self.hmacs.get() + 1);
        Reference.hmac_sha256(key, data, out)
    }

    fn note(&self, level: u32, msg: &str) {
        Reference.note(level, msg);
    }
}

fn own_signature(
    binding: &Binding,
    env: &CountingEnv,
    url: &str,
    at: u64,
    secret: &str,
) -> (Vec<u8>, usize) {
    let mut r = request();
    r.url = url;
    let encoded = bytes(&r);
    let head = parse_head(&encoded, None).expect("parses");
    let before = env.hmacs.get();
    let reply = answer(
        env,
        at,
        binding,
        &head,
        format!("AKIDEXAMPLE:{secret}").as_bytes(),
        Who::Own,
    )
    .expect("signs");
    (reply.as_bytes().to_vec(), env.hmacs.get() - before)
}

#[test]
fn the_own_day_key_is_derived_once_per_day() {
    const URL: &str = "https://svc.us-east-1.amazonaws.com/p/q";
    let binding = binding();
    let env = CountingEnv::default();
    let (_, first) = own_signature(&binding, &env, URL, NOW, SECRET);
    let (_, second) = own_signature(&binding, &env, URL, NOW + 1, SECRET);
    eprintln!("day-key guard: hmac calls per request, first={first} same-day repeat={second}");
    assert_eq!(second + 4, first, "a same-day repeat reuses the day key");
}

/// Runs `during` once, inside the first digest of secret bytes: after the call began, before it reads the key slot.
struct Interrupted<F: Fn()> {
    during: F,
    ran: std::cell::Cell<bool>,
}

impl<F: Fn()> crate::crypto::Env for Interrupted<F> {
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], busbar_plugin_sdk::host::CryptoErr> {
        Reference.sha256(data)
    }

    fn sha256_into(
        &self,
        data: &[u8],
        out: &mut crate::crypto::Key32,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        if !self.ran.replace(true) {
            (self.during)();
        }
        Reference.sha256_into(data, out)
    }

    fn hmac_sha256(
        &self,
        key: &[u8],
        data: &[u8],
        out: &mut crate::crypto::Key32,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Reference.hmac_sha256(key, data, out)
    }

    fn note(&self, level: u32, msg: &str) {
        Reference.note(level, msg);
    }
}

#[test]
fn a_slower_older_call_never_replaces_the_newer_day_key() {
    const URL: &str = "https://svc.us-east-1.amazonaws.com/p/q";
    const RETIRED: &str = "retiredSECRETretiredSECRETretiredSECRET0";
    for (case, older_secret, older_now) in [
        ("rotation", RETIRED, NOW),
        ("midnight", SECRET, NOW - 86_400),
    ] {
        let binding = binding();
        let encoded = bytes(&request());
        let head = parse_head(&encoded, None).expect("parses");
        let older = Interrupted {
            during: || {
                own_signature(&binding, &CountingEnv::default(), URL, NOW, SECRET);
            },
            ran: std::cell::Cell::new(false),
        };
        let raw = format!("AKIDEXAMPLE:{older_secret}");
        answer(&older, older_now, &binding, &head, raw.as_bytes(), Who::Own)
            .expect("the older call signs");
        assert!(older.ran.get(), "{case}: the newer call ran inside it");
        let (_, hmacs) = own_signature(&binding, &CountingEnv::default(), URL, NOW, SECRET);
        assert_eq!(hmacs, 1, "{case}: the newer day key is still held");
    }
}

/// Fails the `fail_at`-th (1-based) HMAC call.
struct FailingEnv {
    fail_at: usize,
    hmacs: std::cell::Cell<usize>,
}

impl FailingEnv {
    fn at(fail_at: usize) -> Self {
        Self {
            fail_at,
            hmacs: std::cell::Cell::new(0),
        }
    }
}

impl crate::crypto::Env for FailingEnv {
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], busbar_plugin_sdk::host::CryptoErr> {
        Reference.sha256(data)
    }

    fn sha256_into(
        &self,
        data: &[u8],
        out: &mut crate::crypto::Key32,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Reference.sha256_into(data, out)
    }

    fn hmac_sha256(
        &self,
        key: &[u8],
        data: &[u8],
        out: &mut crate::crypto::Key32,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        let call = self.hmacs.get() + 1;
        self.hmacs.set(call);
        if call == self.fail_at {
            return Err(busbar_plugin_sdk::host::CryptoErr::Rng);
        }
        Reference.hmac_sha256(key, data, out)
    }

    fn note(&self, level: u32, msg: &str) {
        Reference.note(level, msg);
    }
}

#[test]
fn a_failed_host_hmac_refuses_the_request_and_holds_no_day_key() {
    const URL: &str = "https://svc.us-east-1.amazonaws.com/p/q";
    let counting = CountingEnv::default();
    let (expected, steps) = own_signature(&binding(), &counting, URL, NOW, SECRET);
    let mut r = request();
    r.url = URL;
    let encoded = bytes(&r);
    let head = parse_head(&encoded, None).expect("parses");
    let raw = format!("AKIDEXAMPLE:{SECRET}");
    for fail_at in 1..=steps {
        let binding = binding();
        let failing = FailingEnv::at(fail_at);
        let refused = answer(&failing, NOW, &binding, &head, raw.as_bytes(), Who::Own);
        assert!(refused.is_err(), "HMAC {fail_at} of {steps}");
        let retried =
            answer(&Reference, NOW, &binding, &head, raw.as_bytes(), Who::Own).expect("signs");
        assert_eq!(retried.as_bytes(), expected.as_slice(), "HMAC {fail_at}");
    }
}

#[test]
fn a_failed_host_hmac_refuses_the_frame_and_holds_no_day_key() {
    const CONFIG: &str = r#"{"style":"sigv4-eventstream","credential":{"$secret":1},"settings":{"service":"testservice","region":"us-east-1"}}"#;
    let vector = stream_vector();
    let frame = &vector.frames[0];
    let payload = hex::decode(&frame.payload).expect("inner event");
    let raw = format!("AKIDEXAMPLE:{SECRET}");
    let cred = CredentialView::parse(&raw).expect("credential");
    let fp = eventstream::credential_fingerprint(&Reference, cred).expect("fp");
    let chain = format!("{}{}", vector.seed, fp.as_str());
    let req = frame_request(chain.as_bytes(), &payload, 0, frame.now);
    let fresh = read_ok(CONFIG, true).binding.expect("stream binding");
    let counting = CountingEnv::default();
    let expected = frame_of(
        &counting,
        &fresh.params,
        CredentialView::parse(&raw).expect("credential"),
        &fresh.keys,
        req.as_bytes(),
    )
    .expect("signed frame");
    let steps = counting.hmacs.get();
    for fail_at in 1..=steps {
        let binding = read_ok(CONFIG, true).binding.expect("stream binding");
        let refused = frame_of(
            &FailingEnv::at(fail_at),
            &binding.params,
            CredentialView::parse(&raw).expect("credential"),
            &binding.keys,
            req.as_bytes(),
        );
        assert!(refused.is_err(), "HMAC {fail_at} of {steps}");
        let retried = frame_of(
            &Reference,
            &binding.params,
            CredentialView::parse(&raw).expect("credential"),
            &binding.keys,
            req.as_bytes(),
        )
        .expect("signed frame");
        assert_eq!(retried.as_bytes(), expected.as_bytes(), "HMAC {fail_at}");
    }
}

#[test]
fn a_kept_day_key_signs_what_a_fresh_derivation_signs() {
    const ROTATED: &str = "rotatedSECRETrotatedSECRETrotatedSECRET0";
    const DAY: u64 = 86_400;
    let env = CountingEnv::default();
    let mut kept = binding();
    kept.params.region = None;
    let steps: [(&str, u64, &str, &str); 9] = [
        (
            "https://svc.us-east-1.amazonaws.com/p/q",
            NOW,
            SECRET,
            "svc",
        ),
        (
            "https://svc.us-east-1.amazonaws.com/p/q",
            NOW + 5,
            SECRET,
            "svc",
        ),
        (
            "https://svc.us-east-1.amazonaws.com/p/q",
            NOW + DAY,
            SECRET,
            "svc",
        ),
        (
            "https://svc.us-east-1.amazonaws.com/p/q",
            NOW + DAY,
            ROTATED,
            "svc",
        ),
        (
            "https://svc.us-east-1.amazonaws.com/p/q",
            NOW + DAY,
            SECRET,
            "svc",
        ),
        (
            "https://svc.eu-west-1.amazonaws.com/p/q",
            NOW + DAY,
            SECRET,
            "svc",
        ),
        (
            "https://svc.eu-west-1.amazonaws.com/p/q",
            NOW + DAY,
            SECRET,
            "other",
        ),
        (
            "https://svc.eu-west-1.amazonaws.com/p/q",
            NOW,
            SECRET,
            "other",
        ),
        (
            "https://svc.us-east-1.amazonaws.com/p/q",
            NOW,
            SECRET,
            "svc",
        ),
    ];
    for (at, (url, now, secret, service)) in steps.into_iter().enumerate() {
        kept.params.service = service.into();
        let mut fresh = binding();
        fresh.params.region = None;
        fresh.params.service = service.into();
        let (want, _) = own_signature(&fresh, &env, url, now, secret);
        let (got, _) = own_signature(&kept, &env, url, now, secret);
        assert_eq!(got, want, "step {at}: {url} at {now} service {service}");
    }
}

#[test]
fn a_lent_credentials_day_key_is_never_kept() {
    const URL: &str = "https://svc.us-east-1.amazonaws.com/p/q";
    let lent_same = format!("Bearer CALLERID:{SECRET}");
    let binding = binding();
    let env = CountingEnv::default();
    let (_, own_first) = own_signature(&binding, &env, URL, NOW, SECRET);
    assert_eq!(own_first, 5, "the own day key is derived on the first call");
    for (call, lent) in [
        b"Bearer CALLERID:calleR/secret".as_slice(),
        b"Bearer CALLERID:calleR/secret".as_slice(),
        lent_same.as_bytes(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut r = request();
        r.url = URL;
        r.caller = Some(("authorization", lent));
        let encoded = bytes(&r);
        let head = parse_head(&encoded, None).expect("parses");
        let token = head.caller.expect("a caller credential");
        let before = env.hmacs.get();
        answer(&env, NOW, &binding, &head, token, Who::Caller).expect("signs");
        assert_eq!(
            env.hmacs.get() - before,
            5,
            "lent call {call} derives its own day key and keeps nothing"
        );
    }
    let (_, own_again) = own_signature(&binding, &env, URL, NOW + 1, SECRET);
    assert_eq!(own_again, 1, "a lent call does not evict the own day key");
}

/// Fails the `fail_on`-th (1-based) HMAC call.
struct FailOnNthHmac {
    fail_on: usize,
    hmacs: std::cell::Cell<usize>,
}

impl FailOnNthHmac {
    fn new(fail_on: usize) -> Self {
        Self {
            fail_on,
            hmacs: std::cell::Cell::new(0),
        }
    }
}

impl crate::crypto::Env for FailOnNthHmac {
    fn sha256(&self, data: &[u8]) -> Result<[u8; 32], busbar_plugin_sdk::host::CryptoErr> {
        Reference.sha256(data)
    }

    fn sha256_into(
        &self,
        data: &[u8],
        out: &mut crate::crypto::Key32,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        Reference.sha256_into(data, out)
    }

    fn hmac_sha256(
        &self,
        key: &[u8],
        data: &[u8],
        out: &mut crate::crypto::Key32,
    ) -> Result<(), busbar_plugin_sdk::host::CryptoErr> {
        let step = self.hmacs.get() + 1;
        self.hmacs.set(step);
        if step == self.fail_on {
            return Err(busbar_plugin_sdk::host::CryptoErr::Rng);
        }
        Reference.hmac_sha256(key, data, out)
    }

    fn note(&self, level: u32, msg: &str) {
        Reference.note(level, msg);
    }
}

#[test]
fn a_host_crypto_error_refuses_outbound_and_frame_with_nothing_emitted_or_held() {
    let raw = format!("AKIDEXAMPLE:{SECRET}");
    let r = request();
    let encoded = bytes(&r);
    let head = parse_head(&encoded, Some(raw.as_bytes())).expect("parses");
    let fresh_outbound =
        answer(&Reference, NOW, &binding(), &head, raw.as_bytes(), Who::Own).expect("signs");

    let credential = CredentialView::parse(&raw).expect("credential");
    let fp = eventstream::credential_fingerprint(&Reference, credential).expect("fp");
    let chain = format!("{}{}", stream_vector().seed, fp.as_str());
    let frame_req = frame_request(chain.as_bytes(), b"event", 0, NOW);
    let fresh_frame = frame_of(
        &Reference,
        &binding().params,
        credential,
        &DayKeys::new(),
        frame_req.as_bytes(),
    )
    .expect("signs frame");

    // Steps 1..=4 are day-key derivation (`derive_day_key`); step 5 is the signature HMAC.
    for fail_on in 1..=5 {
        let env = FailOnNthHmac::new(fail_on);
        let outbound_binding = binding();
        let mut emitted = 0_usize;
        let err = super::answer(
            &env,
            NOW,
            &outbound_binding,
            &head,
            signer(&outbound_binding, raw.as_bytes(), Who::Own),
            |_| {
                emitted += 1;
                Ok(())
            },
        )
        .expect_err("outbound must refuse on crypto error");
        assert_eq!(emitted, 0, "outbound step {fail_on} emitted nothing");
        assert!(!err.text().contains(SECRET), "secret must not leak");

        let counting = CountingEnv::default();
        let (retried, hmacs) = own_signature(&outbound_binding, &counting, r.url, NOW, SECRET);
        assert_eq!(
            retried,
            fresh_outbound.as_bytes(),
            "outbound retry after step {fail_on} matches fresh binding"
        );
        assert_eq!(
            hmacs,
            if fail_on <= 4 { 5 } else { 1 },
            "outbound step {fail_on} kept nothing when derivation failed"
        );

        let env = FailOnNthHmac::new(fail_on);
        let frame_binding = binding();
        let parsed_frame =
            eventstream::Frame::parse(frame_records(frame_req.as_bytes())).expect("parsed frame");
        let mut frame_emitted = 0_usize;
        let frame_err = eventstream::frame(
            &env,
            &frame_binding.params,
            credential,
            frame_binding.keys.turn(),
            parsed_frame,
            |_| {
                frame_emitted += 1;
                Ok(())
            },
        )
        .expect_err("frame must refuse on crypto error");
        assert_eq!(frame_emitted, 0, "frame step {fail_on} emitted nothing");
        assert!(!frame_err.text().contains(SECRET), "secret must not leak");

        let counting = CountingEnv::default();
        let retried_frame = frame_of(
            &counting,
            &frame_binding.params,
            credential,
            &frame_binding.keys,
            frame_req.as_bytes(),
        )
        .expect("frame retry succeeds");
        assert_eq!(
            retried_frame.as_bytes(),
            fresh_frame.as_bytes(),
            "frame retry after step {fail_on} matches fresh binding"
        );
        assert_eq!(
            counting.hmacs.get(),
            if fail_on <= 4 { 5 } else { 1 },
            "frame step {fail_on} kept nothing when derivation failed"
        );
    }
}

#[path = "rc1_promises.rs"]
mod rc1_promises;
