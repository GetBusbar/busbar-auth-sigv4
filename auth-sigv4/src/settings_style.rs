// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` style's settings: judge `{service, region?}` ([`params`]). Never touches the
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

use sonic_rs::{JsonValueTrait, Value};

use crate::signing::SigV4Params;

/// AWS Signature Version 4.
pub const SIGV4: &str = "sigv4";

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

/// Whether `s` (already trimmed) has the shape of an AWS service name or region: 1 to 64 of
/// `[a-z0-9-]`. Both ride verbatim in the credential scope the signature and the `Authorization`
/// value carry.
fn scope_shaped(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Borrow a trimmed scope setting, validating its shape before it is copied into the binding.
fn text<'a>(
    m: &'a Bag,
    key: &'static str,
    shape: &'static str,
    blank: &'static str,
    required: bool,
) -> Result<Option<&'a str>, Refusal> {
    let reason = match m.get(key).filter(|v| !v.is_null()) {
        None if required => blank,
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
const KNOWN_KEYS: [&str; 2] = ["service", "region"];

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
    let [service, region] = [
        text(m, "service", SERVICE_SHAPE, REQUIRED, true),
        text(m, "region", REGION_SHAPE, REGION_BLANK, false),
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
    })
}

#[cfg(test)]
#[path = "tests/style_tests.rs"]
mod tests;
