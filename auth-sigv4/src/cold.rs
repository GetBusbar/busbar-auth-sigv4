//! The one sanctioned cold module: text and lists built only for a credential that cannot sign.
//! Every fn is out of line and holds no loop.

use crate::signing::Findings;

/// The reason a caller's credential cannot sign: one `caller credential: <finding>` per finding,
/// joined by `; `.
#[cold]
#[inline(never)]
pub(crate) fn caller_refusal(findings: Findings) -> String {
    let Findings([a, b, c]) = findings;
    let mut out = String::new();
    push_finding(&mut out, a);
    push_finding(&mut out, b);
    push_finding(&mut out, c);
    out
}

#[cold]
#[inline(never)]
fn push_finding(out: &mut String, finding: Option<&str>) {
    if let Some(finding) = finding {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str("caller credential: ");
        out.push_str(finding);
    }
}

/// `findings` as the list `SigningCredential::parse` answers.
#[cold]
#[inline(never)]
pub(crate) fn findings_list(findings: Findings) -> Vec<&'static str> {
    let Findings([a, b, c]) = findings;
    let mut list = Vec::with_capacity(3);
    list.extend(a);
    list.extend(b);
    list.extend(c);
    list
}

/// An owned copy of `text`.
#[cold]
#[inline(never)]
pub(crate) fn owned_text(text: &str) -> String {
    text.to_string()
}

/// A credential holding a copy of `bytes`, wiped on drop.
#[cold]
#[inline(never)]
pub(crate) fn captured(bytes: &[u8]) -> busbar_contract::abi::sdk::cred::Cred {
    busbar_contract::abi::sdk::cred::Cred::captured(busbar_contract::secure::SecureVec::from(bytes))
}
