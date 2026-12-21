// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold out-of-line refusal formatting (no loops).

use crate::signing::Findings;

/// Formats `<prefix>: <finding>` lines joined by `sep`; never includes credential bytes.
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
