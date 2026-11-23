// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` and `sigv4-eventstream` styles share `{service, region?, region_after?, region_default?}` ([`params`]). Never touches the
//! network, and never reads a credential: the credential is a secret handle the instance keeps,
//! read through custody on each call (`instance`).
//!
//! The settings schema: `{service, region?}`, each trimmed and 1 to 64 of `[a-z0-9-]` (refused at
//! open otherwise, `settings.<key>: <reason>`). `service` is required; with no `region`, each
//! signature is scoped to the region the request's own host names (`signing::region_of_host`).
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
/// Why an absent (missing, null or blank) `service` is refused: one reason for both paths,
/// [`scope_findings`] (blank) and [`params`] (missing or null).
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

/// The scope settings, `service` and `region`, wherever they are present in `m`: each a string,
/// trimmed, of [`scope_shaped`]'s shape. One refusal per setting that is not (a non-string one
/// keeps its `expected a string` refusal).
pub(crate) fn scope_findings(m: &Bag) -> Vec<Refusal> {
    let mut findings = Vec::new();
    for (key, shape, blank) in [
        ("service", SERVICE_SHAPE, REQUIRED),
        ("region", REGION_SHAPE, REGION_BLANK),
        ("region_default", REGION_SHAPE, DEFAULT_BLANK),
    ] {
        match text(m, key) {
            Err(r) => findings.push(r),
            Ok(Some(v)) if !scope_shaped(v.trim()) => {
                findings.push(Refusal::Setting { key, reason: shape });
            }
            Ok(None) if is_string(m, key) => findings.push(Refusal::Setting { key, reason: blank }),
            Ok(_) => {}
        }
    }
    findings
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

/// Whether `m` holds `key` as a JSON string (blank or not).
fn is_string(m: &Bag, key: &str) -> bool {
    m.get(key).is_some_and(|v| v.as_str().is_some())
}

/// A non-blank string setting.
fn text(m: &Bag, key: &'static str) -> Result<Option<String>, Refusal> {
    match m.get(key) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => match v.as_str() {
            Some(s) if !s.trim().is_empty() => Ok(Some(s.to_string())),
            Some(_) => Ok(None),
            None => Err(Refusal::Setting {
                key,
                reason: "expected a string",
            }),
        },
    }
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

/// The style's params, or EVERY finding against them: an unknown key, a missing `service`, then
/// each invalid scope setting. An absent (or null) `region` is no finding: each signature is then
/// scoped to the region the request's host names.
///
/// # Errors
///
/// Every finding, in that order.
pub(crate) fn params(m: &Bag) -> Result<SigV4Params, Vec<Refusal>> {
    let mut findings = unknown_keys(m);
    let service = text(m, "service");
    if matches!(&service, Ok(None)) && !is_string(m, "service") {
        findings.push(Refusal::Setting {
            key: "service",
            reason: REQUIRED,
        });
    }
    let service = service.ok().flatten().unwrap_or_default();
    let region = text(m, "region").ok().flatten();
    let region_default = text(m, "region_default").ok().flatten();
    let region_after = region_after(m);
    if let Err(r) = &region_after {
        findings.push(r.clone());
    }
    findings.extend(scope_findings(m));
    if !findings.is_empty() {
        return Err(findings);
    }
    Ok(SigV4Params {
        service: service.trim().to_string(),
        region: region.map(|region| region.trim().to_string()),
        region_after: region_after.unwrap_or_default(),
        region_default: region_default.map(|d| d.trim().to_string()),
    })
}

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
