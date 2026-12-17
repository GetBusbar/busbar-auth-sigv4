// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The conversion of an older config on every load path (boot, reload, admin install), called
//! from `open` and `check` (IF round 31, WBS rule 12).
//!
//! This plugin keeps no data and no store, so it has no marker to read or write and nothing
//! newer to refuse. Its one conversion is of a 1.5.5 settings bag: `region_unread` (a warning text
//! the settings once carried beside a defaulted region) is not a setting of this style, and is
//! dropped with one report line on successful open. The region is the settings' own `region`, else
//! the one the request's host names (`signing::region_of_host`). `open` hands the canonical config
//! back through `Open::settled` only when something was dropped.

use busbar_plugin_sdk::host::level;
use serde::Serialize;

use crate::crypto::Env;
use crate::instance::SecretRef;
use crate::settings_style::Bag;

/// The 1.5.5 setting dropped during migration.
const LEGACY_KEY: &str = "region_unread";

/// Drop the legacy key before validating `settings`. Returns whether the settings changed.
pub(crate) fn drop_legacy(settings: &mut Bag) -> bool {
    settings.remove(LEGACY_KEY).is_some()
}

/// The canonical config `settled` hands back.
#[derive(Serialize)]
struct Canonical<'a> {
    style: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<SecretRef>,
    settings: &'a Bag,
}

/// Serialize the validated, migrated config for `settled`. On open, report the dropped key
/// after serialization succeeds.
///
/// # Errors
///
/// The serializer's error, when the converted bag cannot be written.
pub(crate) fn settle(
    env: &impl Env,
    style: &str,
    settings: &Bag,
    credential: Option<SecretRef>,
    report: bool,
) -> Result<String, sonic_rs::Error> {
    let canonical = Canonical {
        style,
        credential,
        settings,
    };
    let text = sonic_rs::to_string(&canonical)?;
    if report {
        env.note(
            level::INFO,
            &format!("settings.{LEGACY_KEY}: not a setting of the {style} style; dropped"),
        );
    }
    Ok(text)
}
