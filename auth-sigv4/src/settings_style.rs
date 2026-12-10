// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` and `sigv4-eventstream` styles share `{service, region?, region_after?, region_default?}` ([`params`]). Never touches the
//! network, and never reads a credential: the credential is a secret handle the instance keeps,
//! read through custody on each call (`instance`).
//!
//! The settings schema: `{service, region?, region_after?, region_default?}`; `service`, `region` and
//! `region_default` each trimmed and 1 to 64 of `[a-z0-9-]`, `region_after` a list of 1 to 63 (refused at
//! open otherwise, `settings.<key>: <reason>`). `service` is required; with no `region`, each
//! signature is scoped to the region `signing::resolve_region` finds (`region_after`, the host,
//! `region_default`).
//! The content type a signature covers is the one the request is sent with, never a setting. Any
//! other key is refused by name (``settings: unknown key `<k>` ``), never ignored.
//!
//! The refusals: a config that cannot open answers REFUSED R_CONFIG with one line per finding,
//! each `settings: <text>` or `settings.<key>: <reason>`. No line ever carries a credential's bytes.

use std::collections::BTreeMap;
use std::fmt;

use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::signing::SigV4Params;

/// AWS Signature Version 4.
pub const SIGV4: &str = "sigv4";
/// Per-message signing for a provider or upstream member's held stream.
pub(crate) const EVENTSTREAM: &str = "sigv4-eventstream";

/// The settings object of a config: key to JSON value.
pub(crate) type Bag = BTreeMap<String, Value>;

/// One finding that refuses a config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The settings as a whole: `settings: <text>`.
    Settings(String),
    /// One setting is: `settings.<key>: <reason>`, the contract's instance-relative form.
    Setting {
        /// The setting's key.
        key: &'static str,
        /// What is wrong with it.
        reason: &'static str,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Settings(text) => write!(f, "settings: {text}"),
            Self::Setting { key, reason } => write!(f, "settings.{key}: {reason}"),
        }
    }
}

/// Why a `service` setting is refused.
const SERVICE_SHAPE: &str = "not an AWS service name (1 to 64 of a-z, 0-9 and -)";
/// Why a `region` setting is refused.
const REGION_SHAPE: &str = "not an AWS region (1 to 64 of a-z, 0-9 and -)";
/// Why an absent (missing, null or blank) `service` is refused.
const REQUIRED: &str = "required for sigv4 signing";
/// Why a blank `region` is refused: a region is set with a value, or left out (the request's host
/// then names it).
const REGION_BLANK: &str = "must not be blank (leave it out to sign in the region the host names)";

/// Why a blank `region_default` is refused: set with a value, or left out.
const DEFAULT_BLANK: &str = "must not be blank (leave it out to have no default region)";
/// Why a `region_after` is refused.
const AFTER_SHAPE: &str = "not a list of DNS labels (each 1 to 63 of a-z, 0-9 and -)";

/// Whether `s` (already trimmed) has the shape of an AWS service name or region: 1 to 64 of
/// `[a-z0-9-]`. Both ride verbatim in the credential scope the signature and the `Authorization`
/// value carry.
pub(crate) fn scope_shaped(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The `region_after` labels, each trimmed: absent, null or empty = none; a non-list, or a label of
/// another shape, is the one refusal.
fn region_after(m: &Bag) -> Result<Vec<String>, Refusal> {
    let bad = Refusal::Setting {
        key: "region_after",
        reason: AFTER_SHAPE,
    };
    let Some(v) = m.get("region_after").filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    let list = v.as_array().ok_or_else(|| bad.clone())?;
    let mut labels = Vec::new();
    for item in list.iter() {
        let label = item
            .as_str()
            .map(str::trim)
            .filter(|s| s.len() <= 63 && scope_shaped(s));
        labels.push(label.ok_or_else(|| bad.clone())?.to_string());
    }
    Ok(labels)
}

/// Borrow a trimmed scope setting, validating its shape before it is copied into the binding.
fn text<'a>(
    m: &'a Bag,
    key: &'static str,
    shape: &'static str,
    blank: &'static str,
) -> Result<Option<&'a str>, Refusal> {
    let reason = match m.get(key).filter(|v| !v.is_null()) {
        None => return Ok(None),
        Some(v) => match v.as_str().map(str::trim) {
            None => "expected a string",
            Some("") => blank,
            Some(s) if !scope_shaped(s) => shape,
            Some(s) => return Ok(Some(s)),
        },
    };
    Err(Refusal::Setting { key, reason })
}

/// The style settings this plugin reads.
const KNOWN_KEYS: [&str; 4] = ["service", "region", "region_after", "region_default"];

/// One refusal per key the settings name that this plugin does not read.
pub(crate) fn unknown_keys(m: &Bag) -> Vec<Refusal> {
    m.keys()
        .filter(|k| !KNOWN_KEYS.contains(&k.as_str()))
        .map(|k| Refusal::Settings(format!("unknown key `{}`", k.escape_debug())))
        .collect()
}

/// The refusal of a style word this plugin does not serve.
pub(crate) fn unserved_style(style: &str) -> Refusal {
    Refusal::Settings(format!(
        "outbound auth style `{}` is not served by this plugin",
        style.escape_default()
    ))
}

/// The style's params, or EVERY finding against them: an unknown key, a missing `service`, an
/// invalid `region_after`, then each invalid `service`, `region` and `region_default`. An absent (or
/// null) `region` is no finding: each signature is then scoped to the region the request's host names.
///
/// # Errors
///
/// Every finding, in that order.
pub(crate) fn params(m: &Bag) -> Result<SigV4Params, Vec<Refusal>> {
    let mut findings = unknown_keys(m);
    let service = text(m, "service", SERVICE_SHAPE, REQUIRED);
    if matches!(service, Ok(None)) {
        findings.push(Refusal::Setting {
            key: "service",
            reason: REQUIRED,
        });
    }
    let region_after = region_after(m).unwrap_or_else(|refusal| {
        findings.push(refusal);
        Vec::new()
    });
    let [service, region, region_default] = [
        service,
        text(m, "region", REGION_SHAPE, REGION_BLANK),
        text(m, "region_default", REGION_SHAPE, DEFAULT_BLANK),
    ]
    .map(|result| {
        result.unwrap_or_else(|refusal| {
            findings.push(refusal);
            None
        })
    });
    if !findings.is_empty() {
        return Err(findings);
    }
    Ok(SigV4Params {
        service: service.unwrap_or_default().to_owned(),
        region: region.map(str::to_owned),
        region_after,
        region_default: region_default.map(str::to_owned),
    })
}

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
