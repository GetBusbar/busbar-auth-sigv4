// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The conversion of an older config on every load path (boot, reload, admin install), called
//! from `open`, `check` and `settled` only (IF round 31, WBS rule 12): there is no `migrate`
//! method and no `migrate` entry.
//!
//! This plugin keeps no data and no store, so it has no marker to read or write and nothing
//! newer to refuse. Its one conversion is of the settings core forwards from its shared provider
//! schema (IF §12.10 item 1e): `token_url`, `token_uri`, `scope` and `subject` mean nothing to
//! the `sigv4` style, and each is dropped with one report line. What remains is the canonical
//! config; `open` hands it back through `Open::settled` only when something was dropped, so a
//! canonical config is a fixed point.

use busbar_plugin_abi::host::level;

use crate::crypto::Env;
use crate::settings_style::{Bag, FORWARDED_KEYS};

/// Drop every forwarded key from `settings`. `report` is `open` (one INFO line per dropped key,
/// naming the key and never the value) as against `check` (a dry run: no report). True when
/// anything was dropped, so the canonical config differs from the one read.
pub(crate) fn drop_forwarded(env: &impl Env, settings: &mut Bag, report: bool) -> bool {
    let mut dropped = false;
    for key in FORWARDED_KEYS {
        if settings.remove(key).is_some() {
            dropped = true;
            if report {
                env.note(
                    level::INFO,
                    &format!("settings.{key}: not read by the sigv4 style; dropped"),
                );
            }
        }
    }
    dropped
}
