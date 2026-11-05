// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Config migration on `open`/`check`: strips the legacy `region_unread` key and returns the
//! canonical config via `settled` only when modified.

use busbar_plugin_sdk::host::level;
use serde::Serialize;

use crate::crypto::Env;
use crate::instance::SecretRef;
use crate::settings_style::Bag;

const LEGACY_KEY: &str = "region_unread";

pub(crate) fn drop_legacy(settings: &mut Bag) -> bool {
    settings.remove(LEGACY_KEY).is_some()
}

#[derive(Serialize)]
struct Canonical<'a> {
    style: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<SecretRef>,
    settings: &'a Bag,
}

/// Serializes the migrated config for `settled`, logging the dropped key only after success on open.
pub(crate) fn settle(
    env: &impl Env,
    style: &str,
    settings: &Bag,
    credential: Option<SecretRef>,
    report: bool,
) -> Result<String, serde_json::Error> {
    let canonical = Canonical {
        style,
        credential,
        settings,
    };
    let text = serde_json::to_string(&canonical)?;
    if report {
        env.note(
            level::INFO,
            &format!("settings.{LEGACY_KEY}: not a setting of the {style} style; dropped"),
        );
    }
    Ok(text)
}
