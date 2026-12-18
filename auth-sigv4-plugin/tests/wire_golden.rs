// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every inbound verify and its issued lookup, every outbound signature, every
//! held-stream frame, each refusal) was recorded from the image before its port to the typed interface, and the
//! image must answer exactly it. A changed byte fails here with the transcript. The recorder's host has a fixed
//! clock (2023-11-14T22:13:20Z) and stand-in crypto: a MAC of N bytes is `key ‖ data` cut or zero-padded to N, so
//! every derived key of a 40-byte secret is the first 32 bytes of `AWS4 ‖ secret`, and so is a signature.

mod golden;

use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use golden::{need_res, AuthCall};

// GAP-021-08: the keyless-binding contract shares this file's golden recorder.
#[path = "support/rc1_contract.rs"]
mod rc1_contract;

const NOW: u64 = 1_700_000_000;
const SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const OWN: &str = "XKIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const OWN_TOKEN: &str =
    "XSIAIOSFODNN7EXAMPLE:wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY:FwoGZXIvYXdz";
const URL: &str = "https://s3.eu-west-1.amazonaws.com/bucket/key%20x?b=2&a=1";

fn fixed32(data: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    let n = data.len().min(32);
    out[..n].copy_from_slice(&data[..n]);
    out
}

/// The signature the stand-in crypto makes of any request under `SECRET`.
fn signature() -> String {
    hex::encode(&[b"AWS4".as_slice(), SECRET.as_bytes()].concat()[..32])
}

fn authorization(date: &str, signed: &str, sig: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256 Credential=XKIAIOSFODNN7EXAMPLE/{date}/us-east-1/s3/aws4_request, SignedHeaders={signed}, Signature={sig}"
    )
}

/// One inbound verify of a signed request, as core calls it: `issued` is `None` on the first call.
fn verify<'a>(
    headers: &'a [(&'a str, &'a [u8])],
    body: &'a [u8],
    issued: Option<&'a [u8]>,
) -> AuthCall<'a> {
    AuthCall::Verify {
        method: "POST",
        path: "/bucket/key x",
        authority: "s3.example",
        headers,
        body,
        issued: issued.unwrap_or_default(),
        flags: if issued.is_some() {
            aw::REQ_ISSUED_LOOKED_UP
        } else {
            0
        },
        now_s: NOW,
    }
}

fn inbound() -> String {
    let body = b"hello";
    let hash = hex::encode(fixed32(body));
    let empty = hex::encode(fixed32(b""));
    let date = "20231114T221320Z";
    let stale = "20231114T201320Z";
    let good = authorization(
        "20231114",
        "host;x-amz-content-sha256;x-amz-date",
        &signature(),
    );
    let extra = authorization(
        "20231114",
        "host;x-amz-content-sha256;x-amz-date;x-extra",
        &signature(),
    );
    let nodate = authorization("20231114", "host;x-amz-content-sha256", &signature());
    let (g, h, d) = (good.as_bytes(), hash.as_bytes(), date.as_bytes());
    let signed: &[(&str, &[u8])] = &[
        ("host", b"s3.example"),
        ("x-amz-content-sha256", h),
        ("x-amz-date", d),
        ("authorization", g),
    ];
    let no_host: &[(&str, &[u8])] = &[
        ("x-amz-content-sha256", h),
        ("x-amz-date", d),
        ("authorization", g),
    ];
    let stale_h: &[(&str, &[u8])] = &[
        ("host", b"s3.example"),
        ("x-amz-content-sha256", h),
        ("x-amz-date", stale.as_bytes()),
        ("authorization", g),
    ];
    let unsigned: &[(&str, &[u8])] = &[
        ("host", b"s3.example"),
        ("x-amz-content-sha256", b"UNSIGNED-PAYLOAD"),
        ("x-amz-date", d),
        ("authorization", g),
    ];
    let wrong_hash: &[(&str, &[u8])] = &[
        ("host", b"s3.example"),
        ("x-amz-content-sha256", empty.as_bytes()),
        ("x-amz-date", d),
        ("authorization", g),
    ];
    let no_date: &[(&str, &[u8])] = &[
        ("host", b"s3.example"),
        ("x-amz-content-sha256", h),
        ("authorization", nodate.as_bytes()),
    ];
    let extra_h: &[(&str, &[u8])] = &[
        ("host", b"s3.example"),
        ("x-amz-content-sha256", h),
        ("x-amz-date", d),
        ("authorization", extra.as_bytes()),
    ];
    let garbage: &[(&str, &[u8])] = &[
        ("host", b"s3.example"),
        ("x-amz-content-sha256", h),
        ("x-amz-date", d),
        ("authorization", b"AWS4-HMAC-SHA256 garbage"),
    ];
    let other: &[(&str, &[u8])] = &[("authorization", b"Bearer abc")];
    let wrong = "x".repeat(40);
    let calls = [
        verify(signed, body, None),
        verify(signed, body, Some(SECRET.as_bytes())),
        verify(signed, body, Some(wrong.as_bytes())),
        verify(signed, body, Some(b"")),
        verify(signed, body, Some(b"\xff\xfe")),
        verify(no_host, body, Some(SECRET.as_bytes())),
        verify(stale_h, body, None),
        verify(unsigned, body, None),
        verify(wrong_hash, body, None),
        verify(no_date, body, None),
        verify(extra_h, body, None),
        verify(garbage, body, None),
        verify(other, body, None),
        verify(&[], body, None),
    ];
    golden::auth(&busbar_auth_sigv4::PLUGIN, b"{}", &calls, |_| Vec::new())
}

/// One outbound request as core builds it.
fn request(url: &str, method: &str, lent: Option<(&str, &[u8])>, hash: bool) -> AuthCall<'static> {
    let mut r = Reply::new();
    if !method.is_empty() {
        r.put_text(atag::O_METHOD, method).expect("a record");
    }
    r.put_text(atag::O_URL, url).expect("a record");
    r.put_pair(tag::PAIR, "content-type", b"application/json")
        .expect("a record");
    r.put_pair(tag::PAIR, "x-amz-target", b"Svc.Op")
        .expect("a record");
    r.put_pair(tag::PAIR, "x-amz-date", b"19700101T000000Z")
        .expect("a record");
    r.put_pair(tag::PAIR, "accept", b"*/*").expect("a record");
    if hash {
        r.put(atag::O_BODY_SHA256, &fixed32(b"payload"))
            .expect("a record");
    }
    if let Some((name, value)) = lent {
        r.put_pair(atag::O_CALLER_CRED, name, value)
            .expect("a record");
    }
    r.put_fact(aw::F_NOW_S, NOW).expect("a record");
    AuthCall::Outbound(r.as_bytes().to_vec())
}

fn frame(chain: &[u8], payload: &[u8], last: bool) -> AuthCall<'static> {
    let mut r = Reply::new();
    let flags = if last { aw::FRAME_LAST } else { 0 };
    r.put_pod(atag::FR_HEAD, &aw::FrameRec { flags, _r: 0 })
        .expect("a record");
    r.put(atag::FR_CHAIN, chain).expect("a record");
    r.put(atag::FR_PAYLOAD, payload).expect("a record");
    r.put_fact(aw::F_NOW_S, NOW + 1).expect("a record");
    AuthCall::Frame(r.as_bytes().to_vec())
}

fn secret(value: &'static [u8]) -> impl FnMut(&[u8]) -> Vec<u8> {
    move |_| need_res(op::SECRET, 0, 0, value, &[])
}

fn fixed_credential_fp(raw: &str) -> String {
    let (id, rest) = raw.split_once(':').expect("id:secret");
    let (secret, token) = match rest.split_once(':') {
        Some((s, t)) => (s, t),
        None => (rest, ""),
    };
    let mut packed = Vec::new();
    packed.extend_from_slice(id.as_bytes());
    packed.push(0);
    packed.extend_from_slice(secret.as_bytes());
    packed.push(0);
    packed.extend_from_slice(token.as_bytes());
    hex::encode(fixed32(&packed))
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_auth_sigv4::PLUGIN;
    let fixed = br#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"s3","region":"us-east-1"}}"#;
    let inferred = br#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"s3"}}"#;
    let stream = br#"{"style":"sigv4-eventstream","credential":{"$secret":1},"settings":{"service":"transcribe","region":"us-east-1"}}"#;
    let stream_inferred = br#"{"style":"sigv4-eventstream","credential":{"$secret":1},"settings":{"service":"transcribe","region_default":"us-west-2"}}"#;
    let calls = [
        request(URL, "PUT", None, true),
        request("https://s3.amazonaws.com", "GET", None, true),
        request(
            URL,
            "PUT",
            Some(("authorization", b"Bearer XKIACALLER0000000000:callersecret")),
            true,
        ),
        request(URL, "PUT", Some(("x-api-key", OWN_TOKEN.as_bytes())), true),
        request(URL, "PUT", Some(("x-api-key", b"nocolon")), true),
        request(URL, "PUT", None, false),
        request(URL, "", None, true),
        request("not a url", "GET", None, true),
    ];
    let mut wire = inbound();
    wire += &golden::auth(plugin, fixed, &calls, secret(OWN.as_bytes()));
    // Login (each step) and refresh are not served: each is refused as unsupported.
    wire += &golden::auth(
        plugin,
        fixed,
        &[
            AuthCall::Login(aw::LOGIN_CREDENTIAL, Vec::new()),
            AuthCall::Login(aw::LOGIN_BEGIN, Vec::new()),
            AuthCall::Login(aw::LOGIN_COMPLETE, Vec::new()),
            AuthCall::Refresh,
        ],
        secret(OWN.as_bytes()),
    );
    wire += &golden::auth(plugin, fixed, &calls[..1], secret(OWN_TOKEN.as_bytes()));
    wire += &golden::auth(plugin, fixed, &calls[..1], secret(b"nocolon"));
    wire += &golden::auth(plugin, fixed, &calls[..1], secret(b"\xff"));
    wire += &golden::auth(plugin, fixed, &calls[..1], |_| {
        need_res(op::SECRET, need_status::DENIED, 0, b"", &[])
    });
    wire += &golden::auth(plugin, inferred, &calls, secret(OWN.as_bytes()));
    let zeros = "0".repeat(64);
    let own_fp = fixed_credential_fp(OWN);
    let own_token_fp = fixed_credential_fp(OWN_TOKEN);
    let chain = |fp: &str, suffix: &str| format!("{zeros}{fp}{suffix}").into_bytes();
    let stream_calls = [
        request(URL, "POST", None, false),
        request(URL, "POST", Some(("x-api-key", OWN.as_bytes())), false),
        frame(&chain(&own_fp, ""), b"event-1", false),
        frame(&chain(&own_fp, ""), b"", true),
        frame(&chain(&own_fp, "us-east-1"), b"event-1", false),
        frame(b"short", b"event-1", false),
        frame(&chain(&own_fp, ""), b"", false),
    ];
    wire += &golden::auth(plugin, stream, &stream_calls, secret(OWN.as_bytes()));
    let inferred_frames = [
        frame(&chain(&own_token_fp, "eu-west-1"), b"event-2", false),
        frame(&chain(&own_token_fp, "eu-west-1"), b"", true),
        frame(&chain(&own_token_fp, ""), b"event-2", false),
    ];
    wire += &golden::auth(
        plugin,
        stream_inferred,
        &inferred_frames,
        secret(OWN_TOKEN.as_bytes()),
    );
    wire += &golden::auth(plugin, stream_inferred, &calls[..1], secret(OWN.as_bytes()));
    for config in [
        br#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"s3","region":"us-east-1","region_unread":"x"}}"#.as_slice(),
        br#"{"style":"sigv4","settings":{"service":"s3","region_after":["s3","execute-api"]}}"#,
        br#"{"style":"sigv4"}"#,
        br#"{"credential":{"$secret":1}}"#,
        br#"{"style":"nope"}"#,
        br#"{"style":"sigv4","settings":{"service":"S3"}}"#,
        br#"{"style":"sigv4","settings":{"service":"s3","region":""}}"#,
        br#"[]"#,
    ] {
        wire += &golden::auth(plugin, config, &calls[..2], secret(OWN.as_bytes()));
    }
    wire += &golden::auth(
        plugin,
        br#"{"style":"sigv4","settings":{"service":"s3"}}"#,
        &calls[..1],
        |_| Vec::new(),
    );
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
