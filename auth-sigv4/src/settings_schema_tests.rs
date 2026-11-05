// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Verifies `settings.schema.json` matches `instance::read` across representative configs.

use super::*;
use crate::crypto::reference::Reference;
use serde_json::{json, Value};

fn check(cases: &[(Value, bool, bool)]) {
    let schema: Value = serde_json::from_str(CONFIG_SCHEMA).expect("schema JSON");
    let validator = jsonschema::validator_for(&schema).expect("valid config schema");
    for (config, schema_accepts, read_accepts) in cases {
        let bytes = serde_json::to_vec(config).expect("config JSON");
        assert_eq!(
            validator.is_valid(config),
            *schema_accepts,
            "schema: {config}"
        );
        assert_eq!(
            instance::read(&Reference, &bytes, false).is_ok(),
            *read_accepts,
            "read: {config}"
        );
    }
}

#[test]
fn the_config_schema_matches_the_config_judgement() {
    let scope = json!({"service": "s3", "region": "us-east-1"});
    check(&[
        (json!({}), true, true),
        (json!({"style": "sigv4", "settings": scope}), true, true),
        (
            json!({"style": "sigv4-eventstream", "credential": {"$secret": 1}, "settings": {"service": "svc"}}),
            true,
            true,
        ),
        (
            json!({"style": "sigv4", "credential": {"$secret": 1}, "settings": scope}),
            true,
            true,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "\u{2003} s3 \t", "region": "us-east-1"}}),
            true,
            true,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "s3"}}),
            true,
            true,
        ),
        // Legacy key accepted here and dropped on open.
        (
            json!({"style": "sigv4", "settings": {"service": "s3", "region": "r1", "region_unread": "w"}}),
            true,
            true,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "s3", "region": "r1", "token_url": false}}),
            false,
            false,
        ),
        (
            json!({"style": "sigv4", "settings": {"region": "r1"}}),
            false,
            false,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": null, "region": "r1"}}),
            false,
            false,
        ),
        (json!({"style": "sigv4"}), false, false),
        (
            json!({"style": "sigv4", "settings": {"service": "S3", "region": "us-east-1"}}),
            false,
            false,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "s3", "region": 42}}),
            false,
            false,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "s3", "region": "r1", "access_key": "x"}}),
            false,
            false,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "bedrock", "region_after": ["bedrock-runtime", "bedrock"], "region_default": "us-east-1"}}),
            true,
            true,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "bedrock", "region_after": "bedrock"}}),
            false,
            false,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "bedrock", "region_after": ["Bad_Label"]}}),
            false,
            false,
        ),
        (
            json!({"style": "sigv4", "settings": {"service": "bedrock", "region_default": 7}}),
            false,
            false,
        ),
        (json!({"style": "bearer", "settings": scope}), false, false),
        (
            json!({"style": "sigv4", "credential": {"$secret": 1, "x": 1}, "settings": scope}),
            false,
            false,
        ),
        (json!({"stile": "sigv4"}), false, false),
        (json!([]), false, false),
        (json!([1]), false, false),
        (Value::Null, false, false),
        (json!({"style": null}), true, true),
        (
            json!({"style": null, "credential": null, "settings": null}),
            true,
            true,
        ),
        (
            json!({"style": "sigv4", "credential": null, "settings": {"service": "s3"}}),
            true,
            true,
        ),
        (json!({"style": "sigv4", "settings": null}), false, false),
        (
            json!({"style": "sigv4-eventstream", "settings": {"service": "svc"}}),
            false,
            false,
        ),
        (
            json!({"style": "sigv4-eventstream", "credential": null, "settings": {"service": "svc"}}),
            false,
            false,
        ),
        (json!({"credential": {"$secret": 1}}), false, false),
        (json!({"settings": {}}), false, false),
        (
            json!({"style": null, "settings": {"service": "s3"}}),
            false,
            false,
        ),
    ]);
}
