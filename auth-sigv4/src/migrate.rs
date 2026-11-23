// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The conversion of an older config on every load path (boot, reload, admin install), called
//! from `open`, `check` and `settled` only (IF round 31, WBS rule 12): there is no `migrate`
//! method and no `migrate` entry.
//!
//! This plugin keeps no data and no store, so it has no marker to read or write and nothing
//! newer to refuse. Its one conversion is of a 1.5.5 settings bag: `region_unread` (a warning text
//! the settings once carried beside a defaulted region) is not a setting of this style, and is
//! dropped with one report line. The region is the settings' own `region`, else the one the
//! request's host names (`signing::region_of_host`). What remains is the canonical config; `open`
//! hands it back through `Open::settled` only when something was dropped, so a canonical config is
//! a fixed point.

use busbar_plugin_abi::host::level;
use serde::Serialize;

use crate::crypto::Env;
use crate::instance::SecretRef;
use crate::settings_style::Bag;

/// The 1.5.5 settings keys the current style does not hold.
const LEGACY_KEYS: [&str; 1] = ["region_unread"];

/// Drop every 1.5.5 key from `settings`. `report` is `open` (one INFO line per dropped key, naming
/// the key and never the value) as against `check` (a dry run: no report). True when anything was
/// dropped, so the canonical config differs from the one read.
pub(crate) fn drop_legacy(env: &impl Env, settings: &mut Bag, report: bool) -> bool {
    let mut dropped = false;
    for key in LEGACY_KEYS {
        if settings.remove(key).is_some() {
            dropped = true;
            if report {
                env.note(
                    level::INFO,
                    &format!("settings.{key}: not a setting of the sigv4 style; dropped"),
                );
            }
        }
    }
    dropped
}

/// The canonical config `settled` hands back.
#[derive(Serialize)]
struct Canonical<'a> {
    style: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    credential: Option<SecretRef>,
    settings: &'a Bag,
}

/// Convert `settings` (see [`drop_legacy`]) and, when anything was dropped, return the canonical
/// config `settled` hands back; none when the config was already canonical. Once per open or
/// check, never per request, so it lives here with the conversion, outside the request-path marker.
///
/// # Errors
///
/// The serializer's error, when the converted bag cannot be written.
pub(crate) fn settle(
    env: &impl Env,
    style: &str,
    settings: &mut Bag,
    credential: Option<SecretRef>,
    report: bool,
) -> Option<Result<String, sonic_rs::Error>> {
    if !drop_legacy(env, settings, report) {
        return None;
    }
    let canonical = Canonical {
        style,
        credential,
        settings,
    };
    let text = sonic_rs::to_string(&canonical);
    Some(text)
}
