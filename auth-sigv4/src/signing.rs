// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` style: per-request AWS Signature Version 4 over the request, the credential being
//! `ACCESS_KEY_ID:SECRET[:SESSION_TOKEN]`. The checks run before signing, the signed set is SET
//! never appended, and the `Authorization` value and field order are fixed.
//!
//! The credential is read through custody on every call (a rotation applies at once). The operator's
//! own credential's day key is held between calls in [`DayKeys`] (one slot, matched by the secret's
//! SHA-256 fingerprint, never the secret; wiped on rollover, rotation and drop); a lent
//! credential's is derived for its one request and wiped. The same code signs with the
//! operator's own credential and with the credential a caller lent for the call.
//!
//! The request it signs: the method, the query and the content type are the walked request's own,
//! as the head lends them; the canonical URI is `sigv4::push_canonical_uri`'s for the configured
//! service (the wire path encoded once more, or for an S3 signing name encoded once).

use std::fmt::{self, Write as _};
use std::sync::{Mutex, MutexGuard, PoisonError};

use busbar_plugin_sdk::host::{ct_eq, level, CryptoErr};
#[cfg(test)]
use busbar_plugin_sdk::secure::SecureVec;
use smallvec::SmallVec;

use crate::crypto::{Env, Key32};
use crate::inbound::{AUTHORIZATION, X_AMZ_CONTENT_SHA256, X_AMZ_DATE, X_AMZ_SECURITY_TOKEN};
use crate::recipe::{self, Aws4Request};
use crate::sigv4::{self, Hex64};
use crate::text::{Page, Stamp, Wide};

/// A `sigv4` binding's settings: the service and, when the operator sets one, the region the
/// signature is scoped to. With no region set, each signature is scoped to the region
/// [`resolve_region`] finds (`region_after`, the request's own host ([`region_of_host`]), then
/// `region_default`); with none, nothing is signed. The content type the signature covers is the
/// one the request is sent with, never a setting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigV4Params {
    /// The AWS service name.
    pub service: String,
    /// The AWS region the settings name; `None` = the region the request's host names.
    pub region: Option<String>,
    /// DNS labels after one of which a host names its region (`bedrock-runtime.<region>.…`); empty = none.
    pub region_after: Vec<String>,
    /// The region signed in when no other rule names one; `None` = none.
    pub region_default: Option<String>,
}

/// The request facts a signature covers: the walked request's own. No `Debug`: `headers` can carry
/// a forwarded `x-amz-security-token` value.
#[derive(Clone, Copy)]
pub struct SignFacts<'a> {
    /// The method.
    pub method: &'a str,
    /// The host the request is sent to (the `host` field the signature covers).
    pub host: &'a str,
    /// The path as sent, already percent-encoded once. For S3 signing names, the canonical URI
    /// uses single encoding and preserves the path structure. For other services, it normalizes
    /// the path and encodes it once more.
    pub path: &'a str,
    /// The query as it is sent, without `?`; `None` = none.
    pub query: Option<&'a str>,
    /// The request's `content-type`, `content-md5` and `x-amz-*` lines (name, value), in order.
    /// The signer uses its own date and payload hash, and replaces the session token if the
    /// credential supplies one.
    pub headers: &'a [(&'a str, &'a str)],
    /// Lowercase hex SHA-256 of the body or the signed streaming marker.
    pub payload_hash: &'a str,
    /// Seconds since the epoch (1970-01-01 UTC).
    pub timestamp_epoch: u64,
}

/// The credential is not `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]` (no `:` at all).
pub(crate) const CREDENTIAL_SHAPE: &str =
    "expected ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]";
/// The access key id is empty.
pub(crate) const ACCESS_KEY_ID_EMPTY: &str = "the access key id is empty";
/// The access key id cannot ride in the `Authorization` value.
pub(crate) const ACCESS_KEY_ID_UNSENDABLE: &str =
    "the access key id holds a byte no header value may carry";
/// A delimiter or leading whitespace prevents the `Authorization` parser from recovering the id.
pub(crate) const ACCESS_KEY_ID_SCOPE: &str =
    "the access key id contains a scope delimiter or begins with whitespace";
/// The secret access key is empty.
pub(crate) const SECRET_EMPTY: &str = "the secret access key is empty";
/// A session token is present but empty.
pub(crate) const SESSION_TOKEN_EMPTY: &str = "the session token is empty";
/// The session token cannot ride in `x-amz-security-token`.
pub(crate) const SESSION_TOKEN_UNSENDABLE: &str =
    "the session token holds a byte no header value may carry";
/// What `outbound` refuses with on a binding that holds no credential of its own and was lent no
/// caller credential.
pub(crate) const NO_OWN_CREDENTIAL: &str = "sigv4: this binding holds no credential of its own \
     (passthrough-only); the request is not sent unsigned";

/// What `outbound` refuses with when the signed `Authorization` value is no legal header value: the
/// one input the credential checks do not cover is the service and region the scope names.
pub(crate) const AUTHORIZATION_UNSENDABLE: &str = "sigv4: the signed Authorization value holds a \
     byte no header value may carry (check the service and region settings); the request is not \
     sent unsigned";

/// What `outbound` refuses with when the settings name no region and the request's host names
/// none: nothing is signed in a guessed region, and the request is not sent unsigned.
pub(crate) const NO_REGION: &str = "sigv4: the request's host names no AWS region and the \
     binding sets none (set settings.region); the request is not sent unsigned";

/// Whether `label` has the shape of an AWS region code: three or more `-`-joined parts, each
/// ASCII letters but the last, which is digits (`us-east-1`, `us-gov-west-1`, `cn-north-1`).
pub(crate) fn is_region_code(label: &str) -> bool {
    let mut parts = label.rsplit('-');
    let number = parts.next().unwrap_or("");
    let mut words = 0_usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphabetic()) {
            return false;
        }
        words += 1;
    }
    words >= 2 && !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
}

/// Strip a DNS suffix using ASCII case-insensitive matching.
fn strip_dns_suffix<'a>(host: &'a str, suffix: &str) -> Option<&'a str> {
    let (prefix, tail) = host.split_at_checked(host.len().checked_sub(suffix.len())?)?;
    tail.eq_ignore_ascii_case(suffix).then_some(prefix)
}

/// The region an AWS endpoint host names: in `<service>.<region>.amazonaws.com` (and its `.cn`
/// partition), the label before `amazonaws`, or before `vpce` for an interface endpoint's
/// `<id>.<service>.<region>.vpce.amazonaws.com`. `authority` may carry a port. `None` for any other
/// host, and for a label that is no region code. The returned label retains its DNS spelling.
pub(crate) fn region_of_host(authority: &str) -> Option<&str> {
    // An IP literal names no region.
    if authority.starts_with('[') {
        return None;
    }
    let host = authority.split(':').next().unwrap_or(authority);
    let host = host.strip_suffix('.').unwrap_or(host);
    let rest = strip_dns_suffix(host, ".amazonaws.com")
        .or_else(|| strip_dns_suffix(host, ".amazonaws.com.cn"))?;
    let vpce = strip_dns_suffix(rest, ".vpce");
    let mut labels = vpce.unwrap_or(rest).rsplit('.');
    let region = labels.next()?;
    let service = labels.next()?;
    if service.is_empty() || (vpce.is_some() && labels.next().is_none_or(str::is_empty)) {
        return None;
    }
    is_region_code(region).then_some(region)
}

/// The DNS label right after the first host label equal to one of `labels`; `None` when no label
/// matches, nothing follows it, or the label is no `[A-Za-z0-9-]{1,63}` label (labels match ASCII
/// case-insensitively; the signer lowercases the region). `authority` may carry a port.
fn label_after<'a>(authority: &'a str, labels: &[String]) -> Option<&'a str> {
    if authority.starts_with('[') {
        return None;
    }
    let host = authority.split(':').next().unwrap_or(authority);
    let host = host.strip_suffix('.').unwrap_or(host);
    let mut parts = host.split('.');
    // DNS is case-insensitive: the labels match whatever case the host is spelled in, and the
    // region label is lowercased by the signer as `region_of_host`'s is.
    parts.find(|p| labels.iter().any(|l| l.eq_ignore_ascii_case(p)))?;
    let next = parts.next()?;
    (!next.is_empty()
        && next.len() <= 63
        && next.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
    .then_some(next)
}

/// The region a signature is scoped to: the settings' own `region`; else, with `region_after` set,
/// the label after the first host label equal to one of them; else (no `region_after`) the one the
/// host names (`region_of_host`); else `region_default`, logged per signature; else the one the host
/// names; else nothing (`NoRegion`).
fn resolve_region<'a>(
    env: &impl Env,
    params: &'a SigV4Params,
    host: &'a str,
) -> Result<&'a str, SignError> {
    if let Some(region) = params.region.as_deref() {
        return Ok(region);
    }
    if params.region_after.is_empty() {
        if let Some(region) = region_of_host(host) {
            return Ok(region);
        }
    } else if let Some(region) = label_after(host, &params.region_after) {
        return Ok(region);
    }
    if let Some(default) = params.region_default.as_deref() {
        // Written into one stack line, as every other text on this path is.
        let mut line = Wide::new();
        let _ = write!(
            line,
            "could not derive the signing region from the provider host '{host}'; signing with the default region '{default}'"
        );
        for (at, label) in params.region_after.iter().enumerate() {
            let _ = write!(
                line,
                "{}{label}",
                if at == 0 {
                    " (use a host whose label after one of "
                } else {
                    ", "
                }
            );
        }
        if !params.region_after.is_empty() {
            line.push_str(" is the region)");
        }
        env.note(level::WARN, line.as_str());
        return Ok(default);
    }
    region_of_host(host).ok_or(SignError::NoRegion)
}

/// Whether `value` may ride in a header line: no control character but a tab, and no DEL.
pub(crate) fn is_legal_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// One field the signer sets: its name and its value, wiped on drop (a session token rides in
/// one).
#[cfg(test)]
pub type Field = (&'static str, SecureVec);

/// Why nothing is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignError {
    /// The settings name no region and the request's host names none.
    NoRegion,
    /// The signed `Authorization` value would be no legal header value.
    Unsendable,
    /// The host's crypto failed.
    Crypto(CryptoErr),
}

impl From<CryptoErr> for SignError {
    fn from(e: CryptoErr) -> Self {
        SignError::Crypto(e)
    }
}

/// The findings against a credential that cannot sign, in the order they are reported: at most one
/// each for the access key id, the secret and the session token, or the shape alone.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Findings(pub(crate) [Option<&'static str>; 3]);

impl Findings {
    /// One finding.
    pub(crate) fn one(finding: &'static str) -> Self {
        Self([Some(finding), None, None])
    }

    /// The findings, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().flatten().copied()
    }
}

/// A credential split for signing, borrowed from the text it was read from: the access key id,
/// the secret and the session token (the part after the second `:`).
#[derive(Clone, Copy)]
pub(crate) struct CredentialView<'a> {
    pub(crate) access_key_id: &'a str,
    pub(crate) secret: &'a str,
    pub(crate) session_token: Option<&'a str>,
}

impl<'a> CredentialView<'a> {
    /// Split `raw`, `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`, checking that it can sign.
    ///
    /// # Errors
    ///
    /// Every finding, in order ([`CREDENTIAL_SHAPE`] alone when there is no `:` at all), each
    /// naming what is wrong and never the credential's bytes.
    pub(crate) fn parse(raw: &'a str) -> Result<Self, Findings> {
        let mut parts = raw.splitn(3, ':');
        let (Some(access), Some(secret), token) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Findings::one(CREDENTIAL_SHAPE));
        };
        let access_finding = if access.is_empty() {
            Some(ACCESS_KEY_ID_EMPTY)
        } else if !is_legal_header_value(access) {
            Some(ACCESS_KEY_ID_UNSENDABLE)
        } else if access.contains(['/', ',']) || access.starts_with(char::is_whitespace) {
            Some(ACCESS_KEY_ID_SCOPE)
        } else {
            None
        };
        let secret_finding = secret.is_empty().then_some(SECRET_EMPTY);
        let token_finding = match token {
            Some("") => Some(SESSION_TOKEN_EMPTY),
            Some(t) if !is_legal_header_value(t) => Some(SESSION_TOKEN_UNSENDABLE),
            _ => None,
        };
        let findings = Findings([access_finding, secret_finding, token_finding]);
        if findings.iter().next().is_some() {
            return Err(findings);
        }
        Ok(Self {
            access_key_id: access,
            secret,
            session_token: token,
        })
    }
}

/// The day key of the binding's own credential, held between calls so a same-day request derives
/// nothing (the AWS SDKs' own practice). One slot, in memory only, refilled in place under its lock.
/// It holds the day key and what the key was derived for: the secret's SHA-256 fingerprint (never
/// the secret: the plugin holds no long-term secret between calls), the date, the region and the
/// service. A request matches it by the fingerprint (constant time) and by date, region and service;
/// any difference (a rollover, a rotated secret, another region or service) overwrites it, so a
/// held key signs for at most one UTC day. Every byte of it is wiped when overwritten and when the
/// instance drops. It is never logged, printed or serialized, and a lent credential never touches it.
pub(crate) struct DayKeys {
    held: Mutex<Held>,
}

/// The one held day key, and what it was derived for. Only ever refilled in place
/// ([`Held::refill`]): no key is built elsewhere and moved in, so no moved copy is left unwiped.
struct Held {
    /// Whether `key` is a derived key: false while empty and while a refill is under way.
    filled: bool,
    /// Monotonic generation incremented on every refill so concurrent misses never overwrite newer entries.
    generation: u64,
    /// SHA-256 of the secret the key was derived from (wiped on drop).
    fingerprint: Key32,
    date: Stamp,
    region: Page,
    service: Page,
    key: Key32,
}

impl Held {
    /// Whether this key is the one for exactly these inputs.
    fn is_for(&self, fingerprint: &Key32, date: &str, region: &str, service: &str) -> bool {
        self.filled
            && self.date.as_str() == date
            && self.region.as_str() == region
            && self.service.as_str() == service
            && ct_eq(self.fingerprint.as_bytes(), fingerprint.as_bytes())
    }

    /// Overwrite the slot in place with `key` for these inputs; the old bytes are wiped as they
    /// are overwritten (a cut text tail is wiped, a key is overwritten whole). A panic part way
    /// (an allocation failure in a text that outgrew its inline room) leaves `filled` false.
    fn refill(
        &mut self,
        fingerprint: &Key32,
        date: &str,
        region: &str,
        service: &str,
        key: &Key32,
    ) {
        self.filled = false;
        self.fingerprint.copy_from(fingerprint);
        self.date.truncate(0);
        self.date.push_str(date);
        self.region.truncate(0);
        self.region.push_str(region);
        self.service.truncate(0);
        self.service.push_str(service);
        self.key.copy_from(key);
        self.generation = self.generation.wrapping_add(1);
        self.filled = true;
    }
}

impl DayKeys {
    /// An empty slot.
    pub(crate) fn new() -> Self {
        Self {
            held: Mutex::new(Held {
                filled: false,
                generation: 0,
                fingerprint: Key32::empty(),
                date: Stamp::new(),
                region: Page::new(),
                service: Page::new(),
                key: Key32::empty(),
            }),
        }
    }

    /// The slot, locked. A poisoned lock is taken as is: a refill sets `filled` last, so a slot a
    /// panic interrupted is simply empty, and is wiped by the next refill or the drop.
    fn slot(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The day key for these inputs, written to `out`: the held one on a match, else derived
    /// (and, with `keys`, held in place of the old one). With no `keys` it is always derived. The
    /// lock is never held across a host call.
    ///
    /// # Errors
    ///
    /// The host's crypto error; nothing is held then.
    pub(crate) fn derive(
        keys: Option<&Self>,
        env: &impl Env,
        secret: &str,
        date: &str,
        region: &str,
        service: &str,
        out: &mut Key32,
    ) -> Result<(), CryptoErr> {
        let Some(keys) = keys else {
            return recipe::derive_day_key(env, secret, date, region, service, out);
        };
        let mut fingerprint = Key32::empty();
        env.sha256_into(secret.as_bytes(), &mut fingerprint)?;
        let observed_gen = {
            let held = keys.slot();
            if held.is_for(&fingerprint, date, region, service) {
                out.copy_from(&held.key);
                return Ok(());
            }
            held.generation
        };
        recipe::derive_day_key(env, secret, date, region, service, out)?;
        let mut held = keys.slot();
        if held.generation == observed_gen {
            held.refill(&fingerprint, date, region, service, out);
        }
        Ok(())
    }
}

impl fmt::Debug for DayKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DayKeys").finish_non_exhaustive()
    }
}

/// Sign one request with `credential` under `params`: the fields to set, in order. The day key is
/// the one `keys` holds for this secret, date, region and service, else derived and wiped when it
/// returns (`keys` is `None` for a lent credential: nothing of it is kept).
///
/// # Errors
///
/// [`SignError::NoRegion`] when the settings name no region and the request's host names none,
/// [`SignError::Unsendable`] when the `Authorization` value would be no legal header value, and
/// the host's crypto error: nothing is signed, so the request is refused, never sent unsigned.
pub(crate) fn with_fields<T>(
    env: &impl Env,
    params: &SigV4Params,
    credential: CredentialView<'_>,
    facts: &SignFacts<'_>,
    keys: Option<&DayKeys>,
    emit: impl FnOnce(&[(&'static str, &[u8])], &Hex64, &str) -> T,
) -> Result<T, SignError> {
    let region = resolve_region(env, params, facts.host)?;
    let mut normalized_region;
    let region = if params.region.is_none() && region.bytes().any(|b| b.is_ascii_uppercase()) {
        normalized_region = Page::new();
        normalized_region.push_lower(region);
        normalized_region.as_str()
    } else {
        region
    };
    let service = params.service.as_str();
    let token = credential.session_token;
    let (amzdate, datestamp) = sigv4::amz_stamps(facts.timestamp_epoch);

    // The signer's own date and payload hash are signed in place of any sent (and `recipe` signs
    // the credential's session token in place of any sent).
    let mut headers: SmallVec<[(&str, &str); 16]> = SmallVec::new();
    headers.push(("host", facts.host));
    for &(name, value) in facts.headers {
        if !name.eq_ignore_ascii_case(X_AMZ_DATE)
            && !name.eq_ignore_ascii_case(X_AMZ_CONTENT_SHA256)
        {
            headers.push((name, value));
        }
    }
    headers.push((X_AMZ_DATE, amzdate.as_str()));
    headers.push((X_AMZ_CONTENT_SHA256, facts.payload_hash));
    let mut canonical_uri = Page::new();
    sigv4::push_canonical_uri(&mut canonical_uri, facts.path, service);
    let mut canonical_query = Page::new();
    sigv4::push_canonical_query(&mut canonical_query, facts.query);
    let request = Aws4Request {
        region,
        service,
        method: facts.method,
        canonical_uri: &canonical_uri,
        canonical_query: &canonical_query,
        headers: headers.as_slice(),
        payload_hash: facts.payload_hash,
        amzdate: &amzdate,
        datestamp: &datestamp,
    };
    let mut key = Key32::empty();
    DayKeys::derive(
        keys,
        env,
        credential.secret,
        &datestamp,
        region,
        service,
        &mut key,
    )?;
    let mut signed_headers = Page::new();
    let signature = recipe::sign_into(env, &key, &request, token, &mut signed_headers)?;

    let mut authorization = Wide::new();
    let _ = write!(
        authorization,
        "{} Credential={}/{datestamp}/{region}/{service}/{}, SignedHeaders={}, Signature={}",
        sigv4::SIGV4_ALGORITHM,
        credential.access_key_id,
        sigv4::SIGNATURE_TERMINATION,
        signed_headers.as_str(),
        signature.as_str(),
    );
    if !is_legal_header_value(authorization.as_str()) {
        return Err(SignError::Unsendable);
    }
    let mut fields = [
        (AUTHORIZATION, authorization.as_bytes()),
        (X_AMZ_DATE, amzdate.as_bytes()),
        (X_AMZ_CONTENT_SHA256, facts.payload_hash.as_bytes()),
        (X_AMZ_SECURITY_TOKEN, b"".as_slice()),
    ];
    let count = if let Some(token) = token {
        fields[3].1 = token.as_bytes();
        4
    } else {
        3
    };
    Ok(emit(&fields[..count], &signature, region))
}

#[cfg(test)]
#[path = "tests/signing_tests.rs"]
mod tests;

/// The test oracle retains owned fields; production writes them directly into its terminal reply.
#[cfg(test)]
pub(crate) fn sign(
    env: &impl Env,
    params: &SigV4Params,
    credential: CredentialView<'_>,
    facts: &SignFacts<'_>,
) -> Result<Vec<Field>, SignError> {
    with_fields(env, params, credential, facts, None, |fields, _, _| {
        fields
            .iter()
            .map(|(name, value)| (*name, SecureVec::from(*value)))
            .collect()
    })
}
