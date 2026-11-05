// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for `settings_style::params` validation and refusal formatting.

use super::*;

fn bag(settings: &str) -> Bag {
    serde_json::from_slice(settings.as_bytes()).expect("the test settings are a JSON object")
}

fn open(settings: &str) -> Result<SigV4Params, Vec<Refusal>> {
    params(&bag(settings))
}

fn lines(r: Result<SigV4Params, Vec<Refusal>>) -> Vec<String> {
    r.expect_err("the settings are refused")
        .iter()
        .map(Refusal::to_string)
        .collect()
}

#[test]
fn sigv4_needs_its_service_and_may_leave_the_region_out() {
    assert_eq!(
        lines(open(r#"{"region":"us-east-1"}"#)),
        ["settings.service: required for sigv4 signing"]
    );
    let params = open(r#"{"service":"svc"}"#).expect("no region opens");
    assert_eq!(params.region, None);
    let params = open(r#"{"service":"svc","region":null}"#).expect("a null region opens");
    assert_eq!(params.region, None);
    assert!(open(r#"{"service":"svc","region":"us-east-1"}"#).is_ok());
}

#[test]
fn every_refusing_finding_is_answered_together() {
    assert_eq!(
        lines(open("{}")),
        ["settings.service: required for sigv4 signing"]
    );
    assert_eq!(
        lines(open(r#"{"service":"S!","bogus":1}"#)),
        [
            "settings: unknown key `bogus`",
            "settings.service: not an AWS service name (1 to 64 of a-z, 0-9 and -)",
        ]
    );
}

#[test]
fn missing_service_is_reported_between_unknown_and_invalid_scope_settings() {
    assert_eq!(
        lines(open(r#"{"service":null,"region":"BAD","bogus":1}"#)),
        [
            "settings: unknown key `bogus`",
            "settings.service: required for sigv4 signing",
            "settings.region: not an AWS region (1 to 64 of a-z, 0-9 and -)",
        ]
    );
}

#[test]
fn a_blank_service_or_region_is_refused_as_missing() {
    assert_eq!(
        lines(open(r#"{"service":"","region":"us-east-1"}"#)),
        ["settings.service: required for sigv4 signing"]
    );
    assert_eq!(
        lines(open(r#"{"service":"svc","region":"  \t"}"#)),
        ["settings.region: must not be blank (leave it out to sign in the region the host names)"]
    );
}

#[test]
fn a_non_string_service_or_region_is_refused_as_invalid() {
    assert_eq!(
        lines(open(r#"{"service":5,"region":"us-east-1"}"#)),
        ["settings.service: expected a string"]
    );
    assert_eq!(
        lines(open(r#"{"service":"svc","region":["x"]}"#)),
        ["settings.region: expected a string"]
    );
}

#[test]
fn all_invalid_scope_settings_are_reported_together() {
    assert_eq!(
        lines(open(r#"{"service":5,"region":"BAD"}"#)),
        [
            "settings.service: expected a string",
            "settings.region: not an AWS region (1 to 64 of a-z, 0-9 and -)",
        ]
    );
}

#[test]
fn an_unknown_settings_key_is_refused_by_name() {
    assert_eq!(
        lines(open(r#"{"service":"s3","region":"x","regoin":"y"}"#)),
        ["settings: unknown key `regoin`"]
    );
    for value in ["\"application/json\"", "[]", "null"] {
        assert_eq!(
            lines(open(&format!(
                r#"{{"service":"s3","region":"us-east-1","content_type":{value}}}"#
            ))),
            ["settings: unknown key `content_type`"]
        );
    }
}

#[test]
fn only_the_styles_own_keys_are_read() {
    for key in [
        "region_unread",
        "token_url",
        "token_uri",
        "scope",
        "subject",
    ] {
        assert_eq!(
            lines(open(&format!(
                r#"{{"service":"s3","region":"x","{key}":"w"}}"#
            ))),
            [format!("settings: unknown key `{key}`")]
        );
    }
}

#[test]
fn the_service_and_region_are_trimmed_and_checked() {
    let trimmed = open(r#"{"service":" svc ","region":"us-east-1 "}"#)
        .expect("a padded service and region open, trimmed");
    assert_eq!(trimmed.service, "svc");
    assert_eq!(trimmed.region.as_deref(), Some("us-east-1"));
    const SERVICE: &str = "settings.service: not an AWS service name (1 to 64 of a-z, 0-9 and -)";
    const REGION: &str = "settings.region: not an AWS region (1 to 64 of a-z, 0-9 and -)";
    let max = "a".repeat(64);
    open(&format!(r#"{{"service":"{max}","region":"{max}"}}"#))
        .expect("a 64-character service and region are the legal maximum");
    let long = "a".repeat(65);
    for (settings, want) in [
        (
            r#"{"service":"Bedrock","region":"us-east-1"}"#.to_string(),
            vec![SERVICE],
        ),
        (
            r#"{"service":"svc","region":"us east 1"}"#.to_string(),
            vec![REGION],
        ),
        (
            format!(r#"{{"service":"{long}","region":"eu-west-1"}}"#),
            vec![SERVICE],
        ),
        (
            r#"{"service":"s3/x","region":"us-east-1;x"}"#.to_string(),
            vec![SERVICE, REGION],
        ),
    ] {
        assert_eq!(lines(open(&settings)), want, "{settings}");
    }
}

#[test]
fn the_region_labels_and_the_default_region_are_trimmed() {
    let params = open(
        r#"{"service":"svc","region_after":[" bedrock-runtime\t","bedrock "],"region_default":" us-east-1 "}"#,
    )
    .expect("padded labels and a padded default open, trimmed");
    assert_eq!(params.region_after, ["bedrock-runtime", "bedrock"]);
    assert_eq!(params.region_default.as_deref(), Some("us-east-1"));
}

#[test]
fn control_characters_in_unknown_keys_and_unserved_styles_are_escaped() {
    assert_eq!(
        lines(open(r#"{"service":"s3","bad\nkey\r\u0000":1}"#)),
        [r"settings: unknown key `bad\nkey\r\0`"]
    );
    let style = unserved_style("bad\nstyle\r\x1b").to_string();
    assert_eq!(
        style,
        r"settings: outbound auth style `bad\nstyle\r\u{1b}` is not served by this plugin"
    );
}
