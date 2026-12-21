// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Settings validation for `sigv4` and `sigv4-eventstream` (`{service, region?, region_after?, region_default?}`).
//! Unknown keys are refused by name; no refusal ever carries credential bytes.

use std::collections::BTreeMap;
use std::fmt;

use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::signing::SigV4Params;

/// Outbound style name for standard AWS Signature Version 4.
pub const SIGV4: &str = "sigv4";
pub(crate) const EVENTSTREAM: &str = "sigv4-eventstream";

pub(crate) type Bag = BTreeMap<String, Value>;

/// Configuration validation finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Whole-settings finding (`settings: <text>`).
    Settings(String),
    /// Per-key finding (`settings.<key>: <reason>`).
    Setting {
        /// Settings key name.
        key: &'static str,
        /// Validation failure reason.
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

const SERVICE_SHAPE: &str = "not an AWS service name (1 to 64 of a-z, 0-9 and -)";
const REGION_SHAPE: &str = "not an AWS region (1 to 64 of a-z, 0-9 and -)";
const REQUIRED: &str = "required for sigv4 signing";
const REGION_BLANK: &str = "must not be blank (leave it out to sign in the region the host names)";
const DEFAULT_BLANK: &str = "must not be blank (leave it out to have no default region)";
const AFTER_SHAPE: &str = "not a list of DNS labels (each 1 to 63 of a-z, 0-9 and -)";

/// Checks the `[a-z0-9-]{1,64}` shape required for values embedded verbatim in the SigV4 credential scope.
pub(crate) fn scope_shaped(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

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

const KNOWN_KEYS: [&str; 4] = ["service", "region", "region_after", "region_default"];

pub(crate) fn unknown_keys(m: &Bag) -> Vec<Refusal> {
    m.keys()
        .filter(|k| !KNOWN_KEYS.contains(&k.as_str()))
        .map(|k| Refusal::Settings(format!("unknown key `{}`", k.escape_debug())))
        .collect()
}

pub(crate) fn unserved_style(style: &str) -> Refusal {
    Refusal::Settings(format!(
        "outbound auth style `{}` is not served by this plugin",
        style.escape_default()
    ))
}

/// Validates all settings keys and returns every refusal in order (unknown keys, missing `service`,
/// invalid `region_after`, then invalid `service`/`region`/`region_default`).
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
