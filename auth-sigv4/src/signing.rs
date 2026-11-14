// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` style: per-request AWS Signature Version 4 over the request, the credential being
//! `ACCESS_KEY_ID:SECRET[:SESSION_TOKEN]`. The checks run before signing, the signed set is SET
//! never appended, and the `Authorization` value and field order are fixed.
//!
//! The daily key: the HMAC chain over date, region and service is derived once per
//! UTC day and held here, wiped on drop; `tick` derives the next day's key ahead of midnight
//! ([`SigV4Binding::prederive`]), so a request signs with a key already in hand. A binding built for
//! the CALLER's credential (`STYLE_CALLER_CREDENTIAL` passthrough mode) is instead read in place per request
//! ([`SigV4Binding::sign_lent`]) and never enters this cache — the caller's key varies request to
//! request, so there is nothing to hold ahead of time.
//!
//! The request it signs: the method, the query and the content type are the walked request's own,
//! as the host lends them; the canonical URI is `sigv4::push_canonical_uri`'s for the configured
//! service (the wire path encoded once more, or for an S3 signing name encoded once).

use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::RwLock;

use busbar_contract::abi::sdk::chip::{Refused, SealedValue};
use busbar_contract::abi::sdk::cred::{Cred, Parts};
use busbar_contract::header::is_legal_header_value;
use smallvec::SmallVec;
use zeroize::Zeroizing;

use crate::inbound::{AUTHORIZATION, X_AMZ_CONTENT_SHA256, X_AMZ_DATE, X_AMZ_SECURITY_TOKEN};
use crate::recipe::{self, Aws4Request, Secret, Token};
use crate::sigv4;
use crate::sigv4::{SECS_PER_DAY, SECS_PER_HOUR};
use crate::text::{Page, Short, Stamp, Wide};

/// How long before UTC midnight `tick` derives the next day's key.
const PREDERIVE_AHEAD_SECS: u64 = SECS_PER_HOUR;

/// A `sigv4` binding's settings: the service and region the signature is scoped to. The kernel
/// resolves them at seal (the region from the provider's host through the plane's declared
/// function). The content type the signature covers is the one the
/// request is sent with ([`SignFacts::content_type`]), never a setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigV4Params {
    /// The AWS service name.
    pub service: String,
    /// The AWS region.
    pub region: String,
    /// The warning to log with each signature, set when the kernel resolved [`Self::region`] at seal
    /// to the dialect's default because the provider's host names none (its `region_unread`): the
    /// dialect's own words. `None`: the host
    /// named the region, and nothing is logged.
    pub region_unread: Option<String>,
}

/// The request facts a signature covers: the walked request's own. No `Debug`: `amz_headers` can carry
/// a forwarded `x-amz-security-token` value.
#[derive(Clone, Copy)]
pub struct SignFacts<'a> {
    /// The method.
    pub method: &'a str,
    /// The host the request is sent to (the `host` field the signature covers).
    pub host: &'a str,
    /// The path exactly as it is sent (already percent-encoded once); the canonical URI is it
    /// encoded once more.
    pub path: &'a str,
    /// The query as it is sent, without `?`; `None` = none.
    pub query: Option<&'a str>,
    /// The first `content-type` the request is sent with; `None` = none is sent.
    pub content_type: Option<&'a str>,
    /// Every `x-amz-*` line the request is sent with (name, value), in order: each is signed
    /// (AWS signs every `x-amz-*` header sent), but for the date, the payload hash and (when the
    /// credential carries one) the session token, which the signer SETS over any sent. Also
    /// carries any additional `content-type` values, in their original order.
    pub amz_headers: &'a [(&'a str, &'a str)],
    /// Lowercase hex SHA-256 of the body.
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
/// The secret access key is empty.
pub(crate) const SECRET_EMPTY: &str = "the secret access key is empty";
/// A session token is present but empty.
pub(crate) const SESSION_TOKEN_EMPTY: &str = "the session token is empty";
/// The session token cannot ride in `x-amz-security-token`.
pub(crate) const SESSION_TOKEN_UNSENDABLE: &str =
    "the session token holds a byte no header value may carry";
/// What `fields` answers in own mode on a binding opened with no credential of its own.
pub(crate) const NO_OWN_CREDENTIAL: &str = "sigv4: this binding holds no credential of its own \
     (passthrough-only); the request is not sent unsigned";
/// The longest `Authorization` prefix built on the stack (a typical one is about 200 bytes).
const AUTHORIZATION_STACK: usize = 512;

/// What `fields` answers when the signed `Authorization` value is no legal header value: the one
/// input the credential checks do not cover is the service and region the scope names.
const AUTHORIZATION_UNSENDABLE: &str = "sigv4: the signed Authorization value holds a byte no \
     header value may carry (check the service and region settings); the request is not sent \
     unsigned";

/// One field the signer sets: its name and its value, the value wiped on drop (a session token
/// rides in one).
pub type Field = (&'static str, FieldValue);

/// Public request metadata or opaque credential-derived field pieces.
pub enum FieldValue {
    /// A public date or payload hash, held inline.
    Public(Short),
    /// An authorization value or session token, kept sealed until the SDK writes it.
    Sealed(Parts),
}

/// A public field value: the request's own text, or the signing time (held on the stack).
pub enum Text<'a> {
    /// Text the request facts lent (the payload hash).
    Lent(&'a str),
    /// The `x-amz-date` the signer sets.
    Time(sigv4::AmzTime),
}

impl Text<'_> {
    /// The value.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Lent(s) => s,
            Self::Time(t) => t.amzdate(),
        }
    }
}

impl Default for FieldValue<'_> {
    /// A placeholder slot of an inline list (never written).
    fn default() -> Self {
        Self::Public(Text::Lent(""))
    }
}

impl std::fmt::Debug for FieldValue<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The findings against a credential that cannot sign, in the order they are reported: at most one
/// each for the access key id, the secret and the session token, or the shape alone.
#[derive(Clone, Copy)]
pub(crate) struct Findings([Option<&'static str>; 3]);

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
    access_key_id: &'a str,
    secret: &'a str,
    session_token: Option<&'a str>,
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

/// `findings` as the list `SigningCredential::parse` answers.
fn findings_list(findings: Findings) -> Vec<&'static str> {
    // busbar:expect(bp::fresh_buffer, reason = "error: only a refused credential builds its finding list")
    let mut list = Vec::with_capacity(3);
    list.extend(findings.iter());
    list
}

/// A credential split for signing: the secret and the session token are each held redacted
/// by the shared SDK and wiped on drop.
pub struct SigningCredential<'a> {
    access_key_id: Cow<'a, str>,
    secret: Cred,
    session_token: Option<Cred>,
}

impl std::fmt::Debug for SigningCredential<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningCredential")
            .field("access_key_id", &self.access_key_id)
            .field("secret", &"<redacted>")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl SigningCredential<'static> {
    /// Parse `raw`, `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`, into a credential that can
    /// sign (a credential that cannot is refused, never bound to sign nothing).
    ///
    /// # Errors
    ///
    /// Every finding, in order ([`CREDENTIAL_SHAPE`] alone when there is no `:` at all), each
    /// naming what is wrong and never the credential's bytes.
    pub fn parse(raw: &str) -> Result<Self, Vec<&'static str>> {
        let view = CredentialView::parse(raw).map_err(findings_list)?;
        #[expect(
            clippy::disallowed_methods,
            reason = "config: an operator's credential is copied into sealed custody once, when its binding opens"
        )]
        let owned = Self {
            access_key_id: view.access_key_id.to_string(),
            secret: Cred::captured(Zeroizing::new(view.secret.as_bytes().to_vec())),
            session_token: view
                .session_token
                .map(|t| Cred::captured(Zeroizing::new(t.as_bytes().to_vec()))),
        };
        Ok(owned)
    }
}

/// One day's derived key.
struct DayKey {
    datestamp: Stamp,
    key: SealedValue,
}

/// The day keys a binding holds: today's and, ahead of midnight, tomorrow's. At most two days are
/// kept, the later two derived.
#[derive(Default)]
struct DayKeys {
    first: Option<DayKey>,
    second: Option<DayKey>,
}

impl DayKeys {
    /// The key held for `datestamp`.
    fn get(&self, datestamp: &str) -> Option<&SealedValue> {
        match (&self.first, &self.second) {
            (Some(held), _) if *held.datestamp == *datestamp => Some(&held.key),
            (_, Some(held)) if *held.datestamp == *datestamp => Some(&held.key),
            _ => None,
        }
    }

    /// Keep `new`, dropping the earliest of the two held and `new` when all three are held.
    fn keep(&mut self, new: DayKey) {
        if self.first.is_none() {
            self.first = Some(new);
            return;
        }
        if self.second.is_none() {
            self.second = Some(new);
            return;
        }
        let first_is_earlier = self
            .first
            .as_ref()
            .zip(self.second.as_ref())
            .is_some_and(|(first, second)| *first.datestamp <= *second.datestamp);
        let earlier = if first_is_earlier {
            &mut self.first
        } else {
            &mut self.second
        };
        if earlier
            .as_ref()
            .is_some_and(|held| *held.datestamp < *new.datestamp)
        {
            *earlier = Some(new);
        }
    }
}

/// A `sigv4` binding: the params, the credential, and the day keys derived for it.
pub struct SigV4Binding {
    params: SigV4Params,
    credential: Option<SigningCredential<'static>>,
    /// Today's key and, ahead of midnight, tomorrow's.
    keys: RwLock<VecDeque<DayKey>>,
}

impl std::fmt::Debug for SigV4Binding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigV4Binding")
            .field("params", &self.params)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

/// Whose credential one signature is made with, and where its day keys are held.
struct Signer<'a> {
    params: &'a SigV4Params,
    access_key_id: &'a str,
    secret: Secret<'a>,
    token: Option<Token<'a>>,
    /// The binding's day keys; `None` signs with a key derived for this one request (a credential
    /// lent for the call has nothing to hold ahead of time).
    keys: Option<&'a RwLock<DayKeys>>,
}

impl SigV4Binding {
    /// A binding of `params` to `credential` (`None`: a passthrough-only binding, which signs only
    /// with a caller's credential).
    pub fn new(params: SigV4Params, credential: Option<SigningCredential<'static>>) -> Self {
        Self {
            params,
            credential,
            keys: RwLock::new(VecDeque::new()),
        }
    }

    /// The params this binding signs under.
    #[cfg(test)]
    pub fn params(&self) -> &SigV4Params {
        &self.params
    }

    /// Derive (and keep) the key for `datestamp` unless held; at most two days are kept.
    fn derive(&self, datestamp: &str) {
        let Some(cred) = &self.credential else {
            return;
        };
        let held = self
            .keys
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(datestamp)
            .is_some();
        if held {
            return;
        }
        let key = recipe::derive_day_key(
            Secret::Own(&cred.secret),
            datestamp,
            &self.params.region,
            &self.params.service,
        );
        let mut keys = self
            .keys
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if keys.get(datestamp).is_some() {
            return;
        }
        // Kept oldest first as they are added (no two hold one date); the oldest past two goes.
        let at = keys
            .iter()
            .take_while(|k| k.datestamp.as_str() < datestamp)
            .count();
        keys.insert(
            at,
            DayKey {
                datestamp: datestamp.to_string(),
                key,
            },
        );
        while keys.len() > 2 {
            keys.pop_front();
        }
    }

    /// `tick`: hold today's key, and tomorrow's once within [`PREDERIVE_AHEAD_SECS`] of midnight.
    pub fn prederive(&self, now_epoch: u64) {
        let (_, today) = sigv4::amz_stamps(now_epoch);
        self.derive(&today);
        if SECS_PER_DAY - now_epoch % SECS_PER_DAY <= PREDERIVE_AHEAD_SECS {
            let (_, tomorrow) = sigv4::amz_stamps(now_epoch.saturating_add(SECS_PER_DAY));
            self.derive(&tomorrow);
        }
    }

    /// Sign one request with the binding's own credential: the fields to set, in order. Every
    /// per-request copy of the session token is wiped on drop. The credential was checked when it
    /// was parsed ([`SigningCredential::parse`]): an empty part or a token the wire cannot carry
    /// never gets here.
    ///
    /// # Errors
    ///
    /// The reason nothing is signed — the binding holds no credential of its own, or the
    /// `Authorization` value would be no legal header value — so the request is FAILED, never sent
    /// unsigned.
    pub fn sign<'f>(&self, facts: &SignFacts<'f>) -> Result<Fields<'f>, &'static str> {
        let Some(cred) = &self.credential else {
            return Err(NO_OWN_CREDENTIAL);
        };
        Signer {
            params: &self.params,
            access_key_id: &cred.access_key_id,
            secret: Secret::Own(&cred.secret),
            token: cred.session_token.as_ref().map(Token::Own),
            keys: Some(&self.keys),
        }
        .sign(facts, |datestamp| self.derive(datestamp))
    }

    /// Sign one request with the credential a caller lent for it (passthrough mode), under this
    /// binding's params. The credential is read in place and no day key is kept.
    ///
    /// # Errors
    ///
    /// As [`Self::sign`].
    pub(crate) fn sign_lent(
        &self,
        credential: CredentialView<'_>,
        facts: &SignFacts<'_>,
    ) -> Result<Vec<Field>, &'static str> {
        Signer {
            params: &self.params,
            access_key_id: credential.access_key_id,
            secret: Secret::Lent(credential.secret.as_bytes()),
            token: credential.session_token.map(Token::Lent),
            keys: None,
        }
        .sign(facts, |_| {})
    }
}

impl Signer<'_> {
    /// Sign one request: the fields to set, in order. `derive` holds the day key for a datestamp
    /// ahead of the signature, when the signer keeps day keys.
    fn sign(
        &self,
        facts: &SignFacts<'_>,
        derive: impl FnOnce(&str),
    ) -> Result<Vec<Field>, &'static str> {
        if let Some(unread) = &self.params.region_unread {
            // Warn on every signature scoped to the default region (after the credential split,
            // before signing), naming the host the request goes to. The line goes to this plugin's
            // own log, and the host copies a WARN line to busbar's.
            tracing::warn!(module = "sigv4", host = %facts.host, "{unread}");
        }
        let region = self.params.region.as_str();
        let service = self.params.service.as_str();
        let (amzdate, datestamp) = sigv4::amz_stamps(facts.timestamp_epoch);

        let (signature, authorization) = {
            let mut headers: SmallVec<[(&str, &str); 16]> = SmallVec::new();
            if let Some(content_type) = facts.content_type {
                headers.push(("content-type", content_type));
            }
        }
        // The sent date and payload hash lines were left out above: the signer's own are signed.
        headers.push((X_AMZ_DATE, amzdate));
        headers.push((X_AMZ_CONTENT_SHA256, payload_hash));
        let canonical_uri = sigv4::canonical_uri(facts.path, service);
        let canonical_query = Zeroizing::new(sigv4::canonical_query(facts.query));
        let request = Aws4Request {
            region,
            service,
            method: facts.method,
            canonical_uri: &canonical_uri,
            canonical_query: &canonical_query,
            headers: headers.as_slice(),
            payload_hash,
            amzdate,
            datestamp,
        };
        let sign_with =
            |key: &SealedValue| recipe::sign(key, &request, cred.session_token.as_ref());
        let signed = if cached {
            self.with_day_key(cred, datestamp, sign_with)
        } else {
            sign_with(&recipe::day_key(&cred.secret, datestamp, region, service))
        }
        .map_err(|Refused(reason)| reason)?;

        // `AWS4-HMAC-SHA256 Credential=<id>/<scope>, SignedHeaders=<names>, Signature=`, built on
        // the stack (the SDK copies it into the field), or, when it is longer than
        // [`AUTHORIZATION_STACK`], handed to the SDK piece by piece (it copies each into the field,
        // in order: the same bytes), never joined here first.
        let pieces: [&str; 14] = [
            sigv4::SIGV4_ALGORITHM,
            " Credential=",
            &cred.access_key_id,
            "/",
            datestamp,
            "/",
            region,
            "/",
            service,
            "/",
            sigv4::SIGNATURE_TERMINATION,
            ", SignedHeaders=",
            &signed.signed_headers,
            ", Signature=",
        ];
        let total: usize = pieces.iter().map(|p| p.len()).sum();
        // A legal header value is one whose every byte is legal: the pieces are checked as the
        // joined value would be.
        if !pieces.iter().all(|piece| is_legal_header_value(piece)) {
            return Err(AUTHORIZATION_UNSENDABLE);
        }
        let mut stack = [0_u8; AUTHORIZATION_STACK];
        let prefix = if total <= stack.len() {
            let mut at = 0;
            for piece in pieces {
                stack[at..at + piece.len()].copy_from_slice(piece.as_bytes());
                at += piece.len();
            }
            Parts::new().public(&stack[..total])
        } else {
            pieces
                .iter()
                .fold(Parts::new(), |parts, piece| parts.public(piece.as_bytes()))
        };
        let mut fields: Fields<'f> =
            Small::with_capacity(3 + usize::from(cred.session_token.is_some()));
        fields.push((
            AUTHORIZATION,
            FieldValue::Sealed(prefix.sealed(signed.signature.field())),
        ));
        fields.push((X_AMZ_DATE, FieldValue::Public(Text::Time(time))));
        fields.push((
            X_AMZ_CONTENT_SHA256,
            FieldValue::Public(Text::Lent(payload_hash)),
        ));
        if let Some(t) = &cred.session_token {
            fields.push((
                X_AMZ_SECURITY_TOKEN,
                FieldValue::Sealed(Parts::new().sealed(token.field())),
            )),
            Some(Token::Lent(token)) => fields.push((
                X_AMZ_SECURITY_TOKEN,
                FieldValue::Sealed(Parts::new().public(token.as_bytes())),
            )),
            None => {}
        }
        Ok(fields)
    }
}

#[cfg(test)]
#[path = "tests/signing_tests.rs"]
mod tests;
