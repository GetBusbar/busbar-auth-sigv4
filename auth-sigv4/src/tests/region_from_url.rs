// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for outbound region resolution (`settings.region`, `region_after`, URL host, `region_default`)
//! and legacy `region_unread` migration.

use super::*;
use crate::crypto::reference::{take_lines, Reference};
use busbar_plugin_sdk::auth;
use busbar_plugin_sdk::fail::refused;
use busbar_plugin_sdk::host::level;
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};

use super::tests::{answer, parse_head};

const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
const NOW: u64 = 1_440_938_160;

fn binding_of(config: &str) -> Binding {
    match read(&Reference, config.as_bytes(), true) {
        Ok(SigV4 {
            binding: Some(binding),
            ..
        }) => binding,
        Ok(_) => panic!("{config}: no binding"),
        Err(e) => panic!("{config}: refused: {}", e.text()),
    }
}

fn head_bytes(url: &str) -> Vec<u8> {
    use crate::crypto::Env;
    let mut w = Reply::new();
    w.put_text(auth::tag::O_METHOD, "POST").expect("room");
    w.put_text(auth::tag::O_URL, url).expect("room");
    w.put_pair(tag::PAIR, "content-type", b"application/json")
        .expect("room");
    let sha = Reference.sha256(b"{}").expect("digests");
    w.put(auth::tag::O_BODY_SHA256, &sha).expect("room");
    w.as_bytes().to_vec()
}

fn sign_to(config: &str, url: &str) -> Result<Reply, Fail> {
    let binding = binding_of(config);
    let encoded = head_bytes(url);
    let head = parse_head(&encoded, None)?;
    answer(
        &Reference,
        NOW,
        &binding,
        &head,
        format!("AKIDEXAMPLE:{SECRET}").as_bytes(),
        Who::Own,
    )
}

fn scope_of(reply: &Reply) -> String {
    for rec in Records::new(reply.as_bytes()) {
        let rec = rec.expect("a record");
        if rec.tag == auth::tag::SET_HEADER {
            let (name, value) = rec.pair().expect("a pair");
            if name == "authorization" {
                let value = std::str::from_utf8(value).expect("text");
                let credential = value
                    .split("Credential=")
                    .nth(1)
                    .and_then(|rest| rest.split(',').next())
                    .expect("a credential scope");
                return credential.to_string();
            }
        }
    }
    panic!("no authorization field")
}

const NO_REGION: &str =
    r#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"svc"}}"#;

#[test]
fn a_binding_with_no_region_signs_in_the_region_its_url_names() {
    for (url, region) in [
        ("https://svc.us-west-2.amazonaws.com/p", "us-west-2"),
        (
            "https://svc-fips.us-gov-west-1.amazonaws.com/p",
            "us-gov-west-1",
        ),
        (
            "https://svc.dualstack.eu-central-1.amazonaws.com/p?x=1",
            "eu-central-1",
        ),
        (
            "https://bucket.svc.ap-southeast-2.amazonaws.com:443/k",
            "ap-southeast-2",
        ),
        ("https://svc.cn-north-1.amazonaws.com.cn/p", "cn-north-1"),
        ("https://svc.us-west-2.amazonaws.com:8443/p", "us-west-2"),
        ("https://svc.us-west-2.amazonaws.com./p", "us-west-2"),
        (
            "https://vpce-0abc-de12.svc.eu-west-3.vpce.amazonaws.com/p",
            "eu-west-3",
        ),
    ] {
        let reply = sign_to(NO_REGION, url).unwrap_or_else(|e| panic!("{url}: {}", e.text()));
        assert_eq!(
            scope_of(&reply),
            format!("AKIDEXAMPLE/20150830/{region}/svc/aws4_request"),
            "{url}"
        );
    }
}

#[test]
fn region_inference_accepts_dns_case_variations() {
    for (url, region) in [
        ("https://svc.US-WEST-2.AMAZONAWS.COM/p", "us-west-2"),
        (
            "https://vpce-0abc.svc.Us-West-2.VpCe.AmazonAWS.Com:443/p",
            "us-west-2",
        ),
        ("https://svc.CN-NORTH-1.AMAZONAWS.COM.CN/p", "cn-north-1"),
    ] {
        let reply = sign_to(NO_REGION, url).unwrap_or_else(|e| panic!("{url}: {}", e.text()));
        assert_eq!(
            scope_of(&reply),
            format!("AKIDEXAMPLE/20150830/{region}/svc/aws4_request"),
            "{url}"
        );
    }
}

#[test]
fn the_region_the_settings_name_wins_over_the_url() {
    let config = r#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"svc","region":"eu-west-1"}}"#;
    let reply = sign_to(config, "https://svc.us-west-2.amazonaws.com/p").expect("signs");
    assert_eq!(
        scope_of(&reply),
        "AKIDEXAMPLE/20150830/eu-west-1/svc/aws4_request"
    );
    let reply = sign_to(config, "https://gateway.internal.example/p").expect("signs");
    assert_eq!(
        scope_of(&reply),
        "AKIDEXAMPLE/20150830/eu-west-1/svc/aws4_request"
    );
}

#[test]
fn no_region_anywhere_refuses_the_call() {
    for url in [
        "https://gateway.internal.example/p",
        "https://svc.amazonaws.com/p",
        "https://svc.us-west-2.amazonaws.example/p",
        "https://notaregion.amazonaws.com/p",
        "https://us-west-2.amazonaws.com/p",
        "https://cn-north-1.amazonaws.com.cn/p",
        "https://bucket..us-west-2.amazonaws.com/p",
        "https://us-west-2.vpce.amazonaws.com/p",
        "https://svc.us-west-2.vpce.amazonaws.com/p",
        "https://.svc.us-west-2.vpce.amazonaws.com/p",
        "https://[2001:db8::1]:8443/p",
    ] {
        let e = sign_to(NO_REGION, url)
            .map(|_| ())
            .expect_err("no region: refused");
        assert_eq!(e.code(), refused::R_CONFIG, "{url}");
        assert!(e.text().contains("settings.region"), "{url}: {}", e.text());
        assert!(!e.text().contains(SECRET), "the secret leaked");
    }
}

#[test]
fn a_legacy_region_unread_is_dropped_by_migration() {
    let config = r#"{"style":"sigv4","credential":{"$secret":2},"settings":{"service":"svc","region":"us-east-1","region_unread":"w"}}"#;
    let _ = take_lines();
    let opened = read(&Reference, config.as_bytes(), true).expect("opens");
    let lines = take_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, level::INFO);
    assert_eq!(
        lines[0].1,
        "settings.region_unread: not a setting of the sigv4 style; dropped"
    );
    let canonical = opened.canonical.expect("something was dropped");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&canonical).expect("JSON"),
        serde_json::json!({
            "style": "sigv4",
            "credential": {"$secret": 2},
            "settings": {"service": "svc", "region": "us-east-1"},
        })
    );
    let dry = read(&Reference, config.as_bytes(), false).expect("checks");
    assert!(dry.canonical.is_some());
    assert!(take_lines().is_empty());

    let stream_config = r#"{"style":"sigv4-eventstream","credential":{"$secret":2},"settings":{"service":"svc","region":"us-east-1","region_unread":"w"}}"#;
    let stream_opened = read(&Reference, stream_config.as_bytes(), true).expect("opens");
    let stream_lines = take_lines();
    assert_eq!(stream_lines.len(), 1, "{stream_lines:?}");
    assert_eq!(stream_lines[0].0, level::INFO);
    assert_eq!(
        stream_lines[0].1,
        "settings.region_unread: not a setting of the sigv4-eventstream style; dropped"
    );
    assert!(stream_opened.canonical.is_some());
}

#[test]
fn a_forwarded_provider_key_is_an_unknown_key() {
    for key in ["token_url", "token_uri", "scope", "subject"] {
        let config = format!(
            r#"{{"style":"sigv4","settings":{{"service":"svc","region":"us-east-1","{key}":"v"}}}}"#
        );
        let e = read(&Reference, config.as_bytes(), true)
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(e.code(), refused::R_CONFIG);
        assert_eq!(e.text(), format!("settings: unknown key `{key}`"));
    }
}

#[test]
fn a_refused_config_does_not_report_a_completed_migration() {
    let _ = take_lines();
    let config = br#"{"style":"sigv4","settings":{"region_unread":"legacy"}}"#;
    assert!(read(&Reference, config, true).is_err());
    assert!(take_lines().is_empty());
}

const BEDROCK: &str = r#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"bedrock","region_after":["bedrock-runtime","bedrock-runtime-fips","bedrock","bedrock-fips"],"region_default":"us-east-1"}}"#;
const AFTER_ONLY: &str = r#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"bedrock","region_after":["bedrock-runtime"]}}"#;
const DEFAULT_LOG: &str = "could not derive the signing region from the provider host 'gateway.example.com'; signing with the default region 'us-east-1' (use a host whose label after one of bedrock-runtime, bedrock-runtime-fips, bedrock, bedrock-fips is the region)";

fn scope_region(reply: &Reply) -> String {
    scope_of(reply)
        .split('/')
        .nth(2)
        .expect("a region")
        .to_string()
}

#[test]
fn region_set_wins_over_region_after_and_default() {
    let config = r#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"bedrock","region":"eu-west-1","region_after":["bedrock-runtime"],"region_default":"us-east-1"}}"#;
    let _ = take_lines();
    let reply =
        sign_to(config, "https://bedrock-runtime.ap-south-1.amazonaws.com/p").expect("signs");
    assert_eq!(scope_region(&reply), "eu-west-1");
    assert!(take_lines().is_empty(), "no default, no log line");
}

#[test]
fn region_after_label_found_is_the_region() {
    for (url, region) in [
        (
            "https://bedrock-runtime.us-west-2.amazonaws.com/p",
            "us-west-2",
        ),
        (
            "https://bedrock-runtime-fips.us-gov-east-1.amazonaws.com:443/p",
            "us-gov-east-1",
        ),
        (
            "https://bedrock.eu-central-1.amazonaws.com:8443/p",
            "eu-central-1",
        ),
        (
            "https://bedrock.eu-central-1.amazonaws.com./p",
            "eu-central-1",
        ),
        // The region is the last label, so the port and the dot touch it.
        ("https://proxy.bedrock.custom-9:8443/p", "custom-9"),
        ("https://proxy.bedrock.custom-9./p", "custom-9"),
        (
            "https://bedrock.eu-central-1.amazonaws.com/p",
            "eu-central-1",
        ),
        (
            "https://proxy.bedrock-runtime.custom-9.example.com/p",
            "custom-9",
        ),
    ] {
        let _ = take_lines();
        let reply = sign_to(BEDROCK, url).unwrap_or_else(|e| panic!("{url}: {}", e.text()));
        assert_eq!(scope_region(&reply), region, "{url}");
        assert!(take_lines().is_empty(), "{url}: no log line");
    }
}

#[test]
fn region_after_matches_the_host_in_any_dns_case() {
    for (url, expected) in [
        (
            "https://Bedrock-Runtime.EU-West-1.amazonaws.com/p",
            "eu-west-1",
        ),
        (
            "https://BEDROCK-RUNTIME.eu-west-1.amazonaws.com/p",
            "eu-west-1",
        ),
        (
            "https://proxy.bedrock-runtime.Custom-9.example.com/p",
            "custom-9",
        ),
    ] {
        let _ = take_lines();
        let reply = sign_to(BEDROCK, url).unwrap_or_else(|e| panic!("{url}: {}", e.text()));
        assert_eq!(scope_region(&reply), expected, "{url}");
        assert!(take_lines().is_empty(), "{url}: no default, no log line");
    }
}

#[test]
fn region_after_label_missing_signs_in_the_default_and_logs() {
    for url in ["https://gateway.example.com/p", "https://bedrock-runtime/p"] {
        let _ = take_lines();
        let reply = sign_to(BEDROCK, url).unwrap_or_else(|e| panic!("{url}: {}", e.text()));
        assert_eq!(scope_region(&reply), "us-east-1", "{url}");
        let lines = take_lines();
        assert_eq!(lines.len(), 1, "{url}: one line per signature");
        assert_eq!(lines[0].0, level::WARN);
        let host = url
            .trim_start_matches("https://")
            .split('/')
            .next()
            .unwrap();
        assert_eq!(
            lines[0].1,
            DEFAULT_LOG.replace("gateway.example.com", host),
            "{url}"
        );
    }
    let _ = take_lines();
    sign_to(BEDROCK, "https://gateway.example.com/p").expect("signs");
    sign_to(BEDROCK, "https://gateway.example.com/p").expect("signs");
    assert_eq!(take_lines().len(), 2);
}

#[test]
fn region_default_wins_over_the_aws_endpoint_rule_when_region_after_misses() {
    let host = "svc.eu-west-3.amazonaws.com";
    let _ = take_lines();
    let reply = sign_to(BEDROCK, &format!("https://{host}/p")).expect("signs");
    assert_eq!(scope_region(&reply), "us-east-1");
    let lines = take_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, level::WARN);
    assert_eq!(lines[0].1, DEFAULT_LOG.replace("gateway.example.com", host));
}

#[test]
fn region_default_alone_signs_a_host_that_names_no_region() {
    let config = r#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"svc","region_default":"us-east-1"}}"#;
    let _ = take_lines();
    let reply = sign_to(config, "https://svc.eu-west-3.amazonaws.com/p").expect("signs");
    assert_eq!(scope_region(&reply), "eu-west-3");
    assert!(take_lines().is_empty(), "the host names the region");

    let reply = sign_to(config, "https://gateway.example.com/p").expect("signs");
    assert_eq!(scope_region(&reply), "us-east-1");
    let lines = take_lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0].0, level::WARN);
    assert_eq!(
        lines[0].1,
        "could not derive the signing region from the provider host 'gateway.example.com'; \
         signing with the default region 'us-east-1'"
    );
}

#[test]
fn region_after_without_a_default_is_todays_rule() {
    let reply = sign_to(
        AFTER_ONLY,
        "https://bedrock-runtime.us-west-2.amazonaws.com/p",
    )
    .expect("signs");
    assert_eq!(scope_region(&reply), "us-west-2");
    let reply = sign_to(AFTER_ONLY, "https://svc.eu-west-3.amazonaws.com/p").expect("signs");
    assert_eq!(scope_region(&reply), "eu-west-3");
    let e = sign_to(AFTER_ONLY, "https://gateway.example.com/p")
        .map(|_| ())
        .expect_err("no region: refused");
    assert!(e.text().contains("settings.region"));
}

#[test]
fn neither_key_is_unchanged_and_silent() {
    let _ = take_lines();
    let reply = sign_to(NO_REGION, "https://svc.us-west-2.amazonaws.com/p").expect("signs");
    assert_eq!(scope_region(&reply), "us-west-2");
    assert!(sign_to(NO_REGION, "https://gateway.example.com/p").is_err());
    assert!(take_lines().is_empty());
}

#[test]
fn a_63_byte_region_after_label_is_accepted() {
    let label = "a".repeat(63);
    let config = format!(
        r#"{{"style":"sigv4","credential":{{"$secret":1}},"settings":{{"service":"svc","region_after":["{label}"]}}}}"#
    );
    let url = format!("https://{label}.us-west-2.example.com/p");
    let reply = sign_to(&config, &url).unwrap_or_else(|e| panic!("{}", e.text()));
    assert_eq!(scope_region(&reply), "us-west-2");
}

#[test]
fn the_new_keys_are_checked_at_open() {
    for (settings, finding) in [
        (
            r#""region_after":"bedrock""#,
            "settings.region_after: not a list of DNS labels",
        ),
        (
            r#""region_after":["a b"]"#,
            "settings.region_after: not a list of DNS labels",
        ),
        (
            r#""region_after":[1]"#,
            "settings.region_after: not a list of DNS labels",
        ),
        (
            // A DNS label is at most 63 bytes.
            r#""region_after":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]"#,
            "settings.region_after: not a list of DNS labels",
        ),
        (
            r#""region_default":"US East""#,
            "settings.region_default: not an AWS region",
        ),
        (
            r#""region_default":"  ""#,
            "settings.region_default: must not be blank",
        ),
        (
            r#""region_default":5"#,
            "settings.region_default: expected a string",
        ),
    ] {
        let config = format!(
            r#"{{"style":"sigv4","credential":{{"$secret":1}},"settings":{{"service":"svc",{settings}}}}}"#
        );
        let e = match read(&Reference, config.as_bytes(), true) {
            Err(e) => e,
            Ok(_) => panic!("{settings}: opened"),
        };
        assert!(e.text().contains(finding), "{settings}: {}", e.text());
    }
}

#[test]
fn region_after_rejects_known_non_region_aws_labels() {
    let config = r#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"s3","region_after":["s3"],"region_default":"us-east-1"}}"#;
    for url in [
        "https://bucket.s3.amazonaws.com/k",
        "https://bucket.s3.AMAZONAWS.com/k",
        "https://bucket.s3.dualstack.us-west-2.amazonaws.com/k",
        "https://bucket.s3.DualStack.us-west-2.amazonaws.com/k",
        "https://id.s3.vpce.amazonaws.com/k",
        "https://id.s3.VPCE.amazonaws.com/k",
    ] {
        let _ = take_lines();
        let reply = sign_to(config, url).unwrap_or_else(|e| panic!("{url}: {}", e.text()));
        assert_eq!(scope_region(&reply), "us-east-1", "{url}");
        let lines = take_lines();
        assert_eq!(lines.len(), 1, "{url}: default fallback must warn");
        assert_eq!(lines[0].0, level::WARN);
    }
    let no_default = r#"{"style":"sigv4","credential":{"$secret":1},"settings":{"service":"s3","region_after":["s3"]}}"#;
    let reply = sign_to(
        no_default,
        "https://bucket.s3.dualstack.us-west-2.amazonaws.com/k",
    )
    .expect("falls back to standard AWS endpoint rule");
    assert_eq!(scope_region(&reply), "us-west-2");
    assert!(sign_to(no_default, "https://bucket.s3.amazonaws.com/k").is_err());
}

#[test]
fn region_after_rejects_empty_malformed_or_overlong_following_labels() {
    let overlong = "a".repeat(64);
    for url in [
        "https://bedrock-runtime..amazonaws.com/p".to_string(),
        "https://bedrock-runtime.us_west_2.amazonaws.com/p".to_string(),
        format!("https://bedrock-runtime.{overlong}.amazonaws.com/p"),
    ] {
        let _ = take_lines();
        let reply = sign_to(BEDROCK, &url).unwrap_or_else(|e| panic!("{url}: {}", e.text()));
        assert_eq!(scope_region(&reply), "us-east-1", "{url}");
        assert_eq!(take_lines().len(), 1, "{url}: must fall back to default");
        assert!(
            sign_to(AFTER_ONLY, &url).is_err(),
            "{url}: refused without default"
        );
    }
}
