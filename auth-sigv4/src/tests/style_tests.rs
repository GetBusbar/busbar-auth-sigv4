// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `params`: the `sigv4` style's settings, and every refusal in 1.5.5's own words in the
//! `settings:` lines core composes. The credential is not judged here: it is a secret handle read
//! per call (`instance_tests`, `signing_tests`).

use super::*;

fn bag(settings: &str) -> Bag {
    sonic_rs::from_slice(settings.as_bytes()).expect("the test settings are a JSON object")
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

/// The service is needed; the region is optional (with none, the request's host names it).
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

/// `params` answers EVERY refusing finding: a config with several faults is told them all at once,
/// not one per redeploy.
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

/// A blank (empty or whitespace) `service` is no value: the same refusal as one absent. A blank
/// `region` is refused too: a region is set with a value or left out.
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

/// A `service` or `region` that is not a string is refused as invalid, not coerced.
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

/// A style setting this plugin does not read is refused by name, not ignored (a typo such as
/// `regoin` would otherwise go unnoticed); `content_type` is never a setting.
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

/// The settings hold only the style's own keys: a 1.5.5 key (`region_unread`, which `migrate`
/// drops before the settings are judged) or a key another configuration once forwarded is refused
/// by name here.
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
