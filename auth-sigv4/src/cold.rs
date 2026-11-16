// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one sanctioned cold module: text and lists built only for a credential that cannot sign.
//! Every fn is out of line and holds no loop.

use crate::signing::Findings;

/// The reason a credential cannot sign: one `<prefix>: <finding>` per finding, joined by `sep`.
/// Never the credential's bytes.
#[cold]
#[inline(never)]
pub(crate) fn refusal(prefix: &str, sep: &str, findings: Findings) -> String {
    let Findings([a, b, c]) = findings;
    let mut out = String::new();
    push_finding(&mut out, prefix, sep, a);
    push_finding(&mut out, prefix, sep, b);
    push_finding(&mut out, prefix, sep, c);
    out
}

#[cold]
#[inline(never)]
fn push_finding(out: &mut String, prefix: &str, sep: &str, finding: Option<&str>) {
    if let Some(finding) = finding {
        if !out.is_empty() {
            out.push_str(sep);
        }
        out.push_str(prefix);
        out.push_str(": ");
        out.push_str(finding);
    }
}

/// The line logged with each signature scoped to the default region: core's own words, naming the
/// host the request goes to.
#[cold]
#[inline(never)]
pub(crate) fn unread_line(host: &str, unread: &str) -> String {
    format!("sigv4: host={host}: {unread}")
}
