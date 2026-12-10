// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! # busbar-auth-sigv4 — AWS SigV4, outbound and inbound, one auth-kind plugin
//!
//! AWS Signature Version 4 is its own mechanism — a per-request signature over the request, not a
//! credential carried verbatim — and lives in its own plugin, loaded when some outbound auth binding names `sigv4` or `sigv4-eventstream`
//! or an inbound chain names this plugin. It is an `auth` plugin on the MIN-3 interface (IF §8.3): the SDK's `Auth` kind
//! trait, `Open`, and one `plugin!` line.
//!
//! * **Outbound** (`outbound`): one instance is one binding, `{style: sigv4, credential:
//!   {"$secret": n}, settings: {service, region?, region_after?,
//!   region_default?}}` (IF §12.18). Each call signs the upstream
//!   request core built (`O_METHOD`, `O_URL`, `PAIR*`, `O_BODY_SHA256`) and answers the
//!   `SET_HEADER` fields to set: `authorization`, `x-amz-date`, `x-amz-content-sha256` and, for a
//!   credential carrying one, `x-amz-security-token`. It serves BOTH credential modes: the
//!   operator's own credential, read through custody on every call, and the caller's verified
//!   credential core lends with `O_CALLER_CRED` (`FB_PASSTHROUGH`); a credential source is not a
//!   mechanism, so there is no separate style. The style declares `STYLE_PER_REQUEST`: a signature
//!   is bound to one request, so core never caches or shares it.
//!   The plugin holds no secret between calls and caches no signature. What it holds is one
//!   day key: the operator's own credential's (`signing::DayKeys`; this replaces round 23's
//!   "no cache"). The key is scoped to one date, region and service and is matched by a SHA-256
//!   fingerprint of the secret, never a copy of it. It signs for at most one UTC day, and it is
//!   wiped when a request for another day, a rotated secret, or another region or service
//!   replaces it, and when the instance drops. A lent credential's day key is derived for its
//!   one request and never held. A credential that cannot sign, a request the head makes
//!   unsignable and a signature no header may carry each REFUSE the call with the reason: the
//!   request is never sent unsigned.
//! * **Held stream** (`sigv4-eventstream`): the opening signature seeds the chain. Each
//!   `frame` reads the binding's credential and signs the inner event, or an empty terminator
//!   at orderly close, using the date from the kernel's frame clock.
//! * **Inbound** (`verify`): the SigV4 check of a client's request, moved from the kernel. The
//!   plugin claims the first `authorization` line when it opens with the whole ASCII
//!   case-insensitive `AWS4-HMAC-SHA256` scheme token. Other requests get `NOT_MINE`. A request
//!   that passes the prefilter makes the plugin answer `ISSUED_WANTED` with the AccessKeyId.
//!   Core looks up the credential it issued under `D_ISSUED_KIND` `sigv4` and calls `verify` again
//!   with it in `issued`. For a request that passes the prefilter on that call, the verifier
//!   recomputes the signature and compares it in constant time. It uses its own dummy secret
//!   for an unknown, disabled or revoked key. A verified signature over a live credential
//!   admits with an `ID_SUBJECT` of the AccessKeyId, `F_CACHE_S` 0
//!   (never cached), no replay claim. Every failure is `BAD_CREDENTIAL`; the plugin's own log names
//!   the reason, never the signature, the secret or a token. The `authorization` and
//!   `x-amz-security-token` lines are declared `D_CARRIER`, so core strips them upstream
//!   whatever the verdict. The credential core issues has the AWS long-term key shape
//!   (`D_ISSUED_SHAPE`: `AKIA` then 16 of `[A-Z0-9]`, 20 in all, and a 40-character secret over
//!   the base64 alphabet).
//!
//! All crypto is the host's (`HostExt::digest_into`, `HostExt::hmac_into`, IF §5.1); the plugin is
//! `#![forbid(unsafe_code)]`, the one exported symbol is the sibling `-plugin` cdylib's, and the
//! crate holds no process-global state.
//!
//! `open` is the migration (round 31): it judges the config on every load path and drops the
//! 1.5.5 settings key the style does not hold (`region_unread`) with one report line, handing the
//! canonical config back through `Open::settled`. With no `region` setting, each signature is
//! scoped to the region the request's own host (`O_URL`) names: by the `region_after` rule when one is
//! set, else by the standard AWS endpoint rule. Failing that, `region_default` applies, and after it (with
//! `region_after` set) the standard AWS endpoint rule; with none of these, the call is refused.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

// The cold sibling of the marked modules (LR-157): refusal and diagnostic text only.
mod cold;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod crypto;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod inbound;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod instance;
// Config conversion, reachable only from `open`, `check` and `settled` (round 31); never per request.
mod migrate;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod recipe;
// Binding-open work (once per instance, never per request), outside the marker.
mod settings_style;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod signing;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod sigv4;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod text;

/// JSON Schema of the instance config (`{style, credential, settings}`, or `{}` for an inbound
/// verifier), declared in `describe`. It covers every shape `check` accepts, the 1.5.5 key
/// `open` converts included.
const CONFIG_SCHEMA: &str = include_str!("../settings.schema.json");

// The one `typed_plugin!` line: this plugin's header, its stamp and its kind table. `former_names` is the
// 1.5.5 `module:` word `sigv4` (IF §12.10 item 2).
busbar_plugin_sdk::typed_plugin!(Auth, instance::SigV4, former_names: "sigv4");

#[cfg(test)]
#[path = "tests/diagnostics.rs"]
mod diagnostics;

#[cfg(test)]
#[path = "tests/fixtures.rs"]
mod fixtures;

#[cfg(test)]
mod settings_schema_tests;
