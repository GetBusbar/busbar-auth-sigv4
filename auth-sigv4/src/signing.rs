// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Outbound AWS SigV4 signing (`ACCESS_KEY_ID:SECRET[:SESSION_TOKEN]`) and day-key cache.
//! Own credentials cache one day key by secret SHA-256 fingerprint (wiped on replacement/drop);
//! lent caller credentials are never cached.

use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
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

/// Outbound SigV4 binding parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SigV4Params {
    /// AWS service signing name.
    pub service: String,
    /// Explicit AWS region; `None` infers the region per request.
    pub region: Option<String>,
    /// DNS labels after which the next host label is used as the region.
    pub region_after: Vec<String>,
    /// Fallback region when host inference finds none.
    pub region_default: Option<String>,
}

/// Request facts covered by an outbound signature (`Debug` omitted because `headers` may hold tokens).
#[derive(Clone, Copy)]
pub struct SignFacts<'a> {
    /// HTTP method.
    pub method: &'a str,
    /// Upstream `host` authority.
    pub host: &'a str,
    /// Wire request path (encoded once for S3 services, normalized and double-encoded otherwise).
    pub path: &'a str,
    /// Raw query string without `?`.
    pub query: Option<&'a str>,
    /// Request `content-type`, `content-md5`, and `x-amz-*` headers in wire order.
    pub headers: &'a [(&'a str, &'a str)],
    /// Lowercase hex SHA-256 of the body or streaming payload marker.
    pub payload_hash: &'a str,
    /// Unix timestamp in seconds.
    pub timestamp_epoch: u64,
}

pub(crate) const CREDENTIAL_SHAPE: &str =
    "expected ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]";
pub(crate) const ACCESS_KEY_ID_EMPTY: &str = "the access key id is empty";
pub(crate) const ACCESS_KEY_ID_UNSENDABLE: &str =
    "the access key id holds a byte no header value may carry";
pub(crate) const ACCESS_KEY_ID_SCOPE: &str =
    "the access key id contains a scope delimiter or begins with whitespace";
pub(crate) const SECRET_EMPTY: &str = "the secret access key is empty";
// AWS secrets use the base64 alphabet; a trailing newline from a file would sign every request wrongly.
pub(crate) const SECRET_UNUSABLE: &str = "the secret access key holds whitespace or a control byte";
pub(crate) const SESSION_TOKEN_EMPTY: &str = "the session token is empty";
pub(crate) const SESSION_TOKEN_UNSENDABLE: &str =
    "the session token holds a byte no header value may carry";
pub(crate) const NO_OWN_CREDENTIAL: &str = "sigv4: this binding holds no credential of its own \
     (passthrough-only); the request is not sent unsigned";
pub(crate) const AUTHORIZATION_UNSENDABLE: &str = "sigv4: the signed Authorization value holds a \
     byte no header value may carry (check the service and region settings); the request is not \
     sent unsigned";
pub(crate) const NO_REGION: &str = "sigv4: the request's host names no AWS region and the \
     binding sets none (set settings.region); the request is not sent unsigned";

/// Matches AWS region codes: at least two alpha parts followed by a numeric part (e.g. `us-east-1`, `us-gov-west-1`).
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

/// Checks the `[a-z0-9-]{1,64}` shape required for values embedded verbatim in the SigV4 credential scope.
pub(crate) fn scope_shaped(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn strip_dns_suffix<'a>(host: &'a str, suffix: &str) -> Option<&'a str> {
    let (prefix, tail) = host.split_at_checked(host.len().checked_sub(suffix.len())?)?;
    tail.eq_ignore_ascii_case(suffix).then_some(prefix)
}

/// Extracts the region label from `<service>.<region>[.vpce].amazonaws.com[.cn]` (retaining DNS case).
pub(crate) fn region_of_host(authority: &str) -> Option<&str> {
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

/// AWS host labels that follow a service label without naming a region.
const NON_REGION_LABELS: [&str; 3] = ["amazonaws", "dualstack", "vpce"];

/// Returns the DNS label immediately following the first host label matching `labels` (ASCII case-insensitive),
/// rejecting known non-region AWS endpoint labels.
fn label_after<'a>(authority: &'a str, labels: &[String]) -> Option<&'a str> {
    if authority.starts_with('[') {
        return None;
    }
    let host = authority.split(':').next().unwrap_or(authority);
    let host = host.strip_suffix('.').unwrap_or(host);
    let mut parts = host.split('.');
    parts.find(|p| labels.iter().any(|l| l.eq_ignore_ascii_case(p)))?;
    let next = parts.next()?;
    (!next.is_empty()
        && next.len() <= 63
        && next.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !NON_REGION_LABELS
            .iter()
            .any(|reserved| next.eq_ignore_ascii_case(reserved)))
    .then_some(next)
}

/// Precedence: `settings.region` -> `region_after` (or `region_of_host` if empty) -> `region_default` (logged) -> `region_of_host` -> `NoRegion`.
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

/// Checks RFC 9110 header-value byte validity (HTAB or visible/obs-text bytes, no CTL/DEL).
pub(crate) fn is_legal_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

/// Signed header name and self-wiping value (used in tests).
#[cfg(test)]
pub type Field = (&'static str, SecureVec);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SignError {
    NoRegion,
    Unsendable,
    Crypto(CryptoErr),
}

impl From<CryptoErr> for SignError {
    fn from(e: CryptoErr) -> Self {
        SignError::Crypto(e)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Findings(pub(crate) [Option<&'static str>; 3]);

impl Findings {
    pub(crate) fn one(finding: &'static str) -> Self {
        Self([Some(finding), None, None])
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.0.iter().flatten().copied()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CredentialView<'a> {
    pub(crate) access_key_id: &'a str,
    pub(crate) secret: &'a str,
    pub(crate) session_token: Option<&'a str>,
}

impl<'a> CredentialView<'a> {
    /// Parses `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`, returning all findings without echoing credential bytes.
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
        let secret_finding = if secret.is_empty() {
            Some(SECRET_EMPTY)
        } else if secret
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            Some(SECRET_UNUSABLE)
        } else {
            None
        };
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

/// Single-slot in-place day-key cache for the binding's own credential.
/// Matches by constant-time SHA-256 fingerprint (never stores the raw secret) and wipes on refill/drop.
pub(crate) struct DayKeys {
    held: Mutex<Held>,
    turns: AtomicU64,
}

/// One call's place in line for the slot, taken before the call reads its credential or its clock.
#[derive(Clone, Copy)]
pub(crate) struct Turn<'a> {
    keys: &'a DayKeys,
    number: u64,
}

/// Refilled in place under lock so no key material is moved out unwiped.
struct Held {
    /// Set last by `refill` so an interrupted refill leaves the slot logically empty.
    filled: bool,
    /// The latest turn that stored or used this key: an earlier turn may hold a retired credential or a past day.
    turn: u64,
    fingerprint: Key32,
    date: Stamp,
    region: Page,
    service: Page,
    key: Key32,
}

impl Held {
    fn is_for(&self, fingerprint: &Key32, date: &str, region: &str, service: &str) -> bool {
        self.filled
            && self.date.as_str() == date
            && self.region.as_str() == region
            && self.service.as_str() == service
            && ct_eq(self.fingerprint.as_bytes(), fingerprint.as_bytes())
    }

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
        self.filled = true;
    }
}

impl DayKeys {
    pub(crate) fn new() -> Self {
        Self {
            held: Mutex::new(Held {
                filled: false,
                turn: 0,
                fingerprint: Key32::empty(),
                date: Stamp::new(),
                region: Page::new(),
                service: Page::new(),
                key: Key32::empty(),
            }),
            turns: AtomicU64::new(1),
        }
    }

    /// Take this before reading the credential and the clock the call will sign with.
    pub(crate) fn turn(&self) -> Turn<'_> {
        Turn {
            keys: self,
            number: self.turns.fetch_add(1, AtomicOrdering::Relaxed),
        }
    }

    // Recover poisoned locks: `refill` sets `filled` last, so a panicked refill leaves the slot empty.
    fn slot(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Writes the day key into `out`, reusing the held key on a hit. Never holds the mutex across host crypto calls.
    pub(crate) fn derive(
        turn: Option<Turn<'_>>,
        env: &impl Env,
        secret: &str,
        date: &str,
        region: &str,
        service: &str,
        out: &mut Key32,
    ) -> Result<(), CryptoErr> {
        let Some(Turn { keys, number }) = turn else {
            return recipe::derive_day_key(env, secret, date, region, service, out);
        };
        let mut fingerprint = Key32::empty();
        env.sha256_into(secret.as_bytes(), &mut fingerprint)?;
        {
            let mut held = keys.slot();
            if held.is_for(&fingerprint, date, region, service) {
                out.copy_from(&held.key);
                held.turn = held.turn.max(number);
                return Ok(());
            }
        }
        recipe::derive_day_key(env, secret, date, region, service, out)?;
        let mut held = keys.slot();
        if number > held.turn && (!held.filled || date >= held.date.as_str()) {
            held.refill(&fingerprint, date, region, service, out);
            held.turn = number;
        }
        Ok(())
    }
}

impl fmt::Debug for DayKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DayKeys").finish_non_exhaustive()
    }
}

/// Signs `facts` and passes the generated headers, signature hex, and resolved region to `emit`.
/// Pass `turn = None` for lent caller credentials so their day key is never cached.
pub(crate) fn with_fields<T>(
    env: &impl Env,
    params: &SigV4Params,
    credential: CredentialView<'_>,
    facts: &SignFacts<'_>,
    turn: Option<Turn<'_>>,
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

    // Replace any caller-supplied date/payload hash with the signer's own (`recipe` handles session token).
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
        turn,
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
