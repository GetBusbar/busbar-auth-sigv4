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
        .map(Refusal::line)
        .collect()
}

/// The two scope params are needed.
#[test]
fn sigv4_needs_its_two_params() {
    assert_eq!(
        lines(open(r#"{"region":"us-east-1"}"#)),
        ["settings.service: required for sigv4 signing"]
    );
    assert_eq!(
        lines(open(r#"{"service":"svc"}"#)),
        ["settings.region: required for sigv4 signing"]
    );
    assert!(open(r#"{"service":"svc","region":"us-east-1"}"#).is_ok());
}

/// `params` answers EVERY refusing finding: a config with several faults is told them all at once,
/// not one per redeploy.
#[test]
fn every_refusing_finding_is_answered_together() {
    assert_eq!(
        lines(open("{}")),
        [
            "settings.service: required for sigv4 signing",
            "settings.region: required for sigv4 signing",
        ]
    );
    assert_eq!(
        lines(open(r#"{"service":"S!","bogus":1}"#)),
        [
            "settings: unknown key `bogus`",
            "settings.region: required for sigv4 signing",
            "settings.service: not an AWS service name (1 to 64 of a-z, 0-9 and -)",
        ]
    );
}

/// A blank (empty or whitespace) `service` or `region` is no value: the same refusal as one absent.
#[test]
fn a_blank_service_or_region_is_refused_as_missing() {
    assert_eq!(
        lines(open(r#"{"service":"","region":"us-east-1"}"#)),
        ["settings.service: required for sigv4 signing"]
    );
    assert_eq!(
        lines(open(r#"{"service":"svc","region":"  \t"}"#)),
        ["settings.region: required for sigv4 signing"]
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

/// `region_unread` is read; every other key this plugin does not read is still refused by name.
#[test]
fn region_unread_is_read_and_other_keys_are_still_refused() {
    assert_eq!(
        lines(open(
            r#"{"service":"s3","region":"x","region_unread":"w","regoin":"y"}"#
        )),
        ["settings: unknown key `regoin`"]
    );
    let params = open(r#"{"service":"s3","region":"x","region_unread":"w"}"#).expect("opens");
    assert_eq!(params.region_unread.as_deref(), Some("w"));
}

#[test]
fn the_service_and_region_are_trimmed_and_checked() {
    let trimmed = open(r#"{"service":" bedrock ","region":"us-east-1 "}"#)
        .expect("a padded service and region open, trimmed");
    assert_eq!(trimmed.service, "bedrock");
    assert_eq!(trimmed.region, "us-east-1");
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
            r#"{"service":"bedrock","region":"us east 1"}"#.to_string(),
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
