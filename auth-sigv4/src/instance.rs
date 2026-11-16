// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin instance for an outbound `sigv4`/`sigv4-eventstream` binding or inbound verifier (`{}`).
//! Holds only params, a secret handle (fetched via custody per call), and a single day-key cache.

use std::fmt;

use busbar_plugin_sdk::host::HostExt;
use busbar_plugin_sdk::typed::auth::{
    Answer, Auth, Deny, DescribeAuth, Facts, FrameIn, Framed, Input, Methods, Now, Outbound,
    OutboundIn, Request, Style, Verdict,
};
use busbar_plugin_sdk::typed::{
    refused, Ctx, Describe, Endpoints, Fail, Full, Plugin, SecretHandle, Settled,
};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::crypto::Env;
use crate::inbound::{self, Issued, Judgement, Payload};
use crate::settings_style::{self, Bag, Refusal};
use crate::signing::{self, CredentialView, DayKeys, SigV4Params, SignError, SignFacts, Turn};
use crate::sigv4::Hex64;
use crate::{cold, migrate};

mod eventstream;

#[derive(Debug, Clone, Copy, Serialize)]
pub(crate) struct SecretRef {
    #[serde(rename = "$secret")]
    pub(crate) n: u32,
}

// A derived struct also accepts the positional sequence [n]. Only the object binds a secret.
impl<'de> Deserialize<'de> for SecretRef {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{Error, MapAccess, Visitor};

        #[derive(Deserialize)]
        #[serde(field_identifier)]
        enum Field {
            #[serde(rename = "$secret")]
            Secret,
        }

        struct SecretObject;

        impl<'de> Visitor<'de> for SecretObject {
            type Value = SecretRef;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object with one $secret position")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<SecretRef, A::Error> {
                let Some(Field::Secret) = map.next_key()? else {
                    return Err(A::Error::missing_field("$secret"));
                };
                let n = map.next_value()?;
                if map.next_key::<Field>()?.is_some() {
                    return Err(A::Error::duplicate_field("$secret"));
                }
                Ok(SecretRef { n })
            }
        }

        deserializer.deserialize_map(SecretObject)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    style: Option<String>,
    #[serde(default)]
    credential: Option<SecretRef>,
    #[serde(default)]
    settings: Option<Bag>,
}

const CONFIG_SHAPE: &str =
    "config: must be {\"style\": \"sigv4\" | \"sigv4-eventstream\", \"credential\": {\"$secret\": n}, \
     \"settings\": {\"service\": .., \"region\"?: .., \"region_after\"?: [..], \"region_default\"?: ..}}, or {} for an inbound verifier (the value is \
     not echoed)";
const NO_STYLE: &str = "config: credential and settings need a style (an inbound verifier \
     takes neither)";
const EVENTSTREAM_REQUIRES_CREDENTIAL: &str =
    "config: style sigv4-eventstream requires a credential";
const INVALID_SECRET_POSITION: &str = "credential: $secret must be an integer from 1 to 65535";
const NOT_A_BINDING: &str = "sigv4: this instance is an inbound verifier, not an outbound binding";

struct Lines<'a>(&'a [Refusal]);
impl fmt::Display for Lines<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (at, refusal) in self.0.iter().enumerate() {
            if at > 0 {
                f.write_str("\n")?;
            }
            write!(f, "{refusal}")?;
        }
        Ok(())
    }
}

struct ConfigLines<'a> {
    refusals: &'a [Refusal],
    extra: Option<&'a str>,
}
impl fmt::Display for ConfigLines<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Lines(self.refusals).fmt(f)?;
        if let Some(extra) = self.extra {
            if !self.refusals.is_empty() {
                f.write_str("\n")?;
            }
            f.write_str(extra)?;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct Binding {
    eventstream: bool,
    params: SigV4Params,
    secret: Option<SecretHandle>,
    keys: DayKeys,
}

/// SigV4 auth plugin instance (outbound binding or inbound-only verifier).
pub struct SigV4 {
    binding: Option<Binding>,
    canonical: Option<String>,
}

impl fmt::Debug for SigV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4").finish_non_exhaustive()
    }
}

/// Validates and parses config for both `check` (`opening == false`) and `open`.
pub(crate) fn read(env: &impl Env, config: &[u8], opening: bool) -> Result<SigV4, Fail> {
    if config.trim_ascii_start().first() != Some(&b'{') {
        return Err(Fail::refused_because(refused::R_CONFIG, CONFIG_SHAPE));
    }
    let parsed: Config = serde_json::from_slice(config)
        .map_err(|err| cold::config_parse_refusal(CONFIG_SHAPE, &err))?;
    let Some(style) = parsed.style else {
        if parsed.credential.is_some() || parsed.settings.is_some() {
            return Err(Fail::refused_because(refused::R_CONFIG, NO_STYLE));
        }
        return Ok(SigV4 {
            binding: None,
            canonical: None,
        });
    };
    let eventstream = style == settings_style::EVENTSTREAM;
    if !eventstream && style != settings_style::SIGV4 {
        return Err(Fail::refused_format(
            refused::R_CONFIG,
            format_args!("{}", Lines(&[settings_style::unserved_style(&style)])),
        ));
    }
    let mut bag = parsed.settings.unwrap_or_default();
    let dropped_legacy = migrate::drop_legacy(&mut bag);
    let (params, refusals) = match settings_style::params(&bag) {
        Ok(params) => (Some(params), Vec::new()),
        Err(refusals) => (None, refusals),
    };
    let credential_error = match parsed.credential {
        Some(c) if !(1..=65_535).contains(&c.n) => Some(INVALID_SECRET_POSITION),
        None if eventstream => Some(EVENTSTREAM_REQUIRES_CREDENTIAL),
        _ => None,
    };
    if !refusals.is_empty() || credential_error.is_some() {
        return Err(Fail::refused_format(
            refused::R_CONFIG,
            format_args!(
                "{}",
                ConfigLines {
                    refusals: &refusals,
                    extra: credential_error,
                }
            ),
        ));
    }
    let params = params.ok_or_else(|| Fail::refused_because(refused::R_CONFIG, CONFIG_SHAPE))?;
    let canonical = if dropped_legacy {
        Some(
            migrate::settle(env, &style, &bag, parsed.credential, opening)
                .map_err(|_| Fail::refused_because(refused::R_CONFIG, CONFIG_SHAPE))?,
        )
    } else {
        None
    };
    Ok(SigV4 {
        binding: Some(Binding {
            eventstream,
            params,
            secret: parsed.credential.map(|c| SecretHandle(c.n)),
            keys: DayKeys::new(),
        }),
        canonical,
    })
}

const NO_METHOD: &str = "sigv4 cannot sign: the host lent no method";
const NO_AUTHORITY: &str = "sigv4 cannot sign: the host lent no authority";
const CONTENT_TYPE_NOT_UTF8: &str = "sigv4 cannot sign: the content-type value is not UTF-8";
const CONTENT_MD5_NOT_UTF8: &str = "sigv4 cannot sign: the content-md5 value is not UTF-8";
const AMZ_NOT_UTF8: &str = "sigv4 cannot sign: an x-amz-* line's value is not UTF-8";
const NO_BODY_HASH: &str = "sigv4 cannot sign: the host lent no body hash";

struct Head<'a> {
    method: &'a str,
    authority: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    signed: SmallVec<[(&'a str, &'a str); 16]>,
    body_sha256: Option<[u8; 32]>,
    caller: Option<&'a [u8]>,
}

/// Splits `scheme://authority/path?query#fragment`, stripping userinfo (RFC 3986 §3.2, RFC 9110 §7.2)
/// and default ports (`:443`/`:80`) to match the wire `Host` header.
fn split_url(url: &str) -> Option<(&str, &str, Option<&str>)> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let default_port = if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("wss")
    {
        Some(":443")
    } else if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("ws") {
        Some(":80")
    } else {
        None
    };
    let authority = match default_port {
        Some(port) => authority.strip_suffix(port).unwrap_or(authority),
        None => authority,
    };
    let rest = rest.split('#').next().unwrap_or("");
    let (path, query) = match rest.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (rest, None),
    };
    let path = if path.is_empty() { "/" } else { path };
    (!authority.is_empty()).then_some((authority, path, query.filter(|q| !q.is_empty())))
}

fn is_amz(name: &str) -> bool {
    const PREFIX: &[u8] = b"x-amz-";
    name.as_bytes()
        .get(..PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(PREFIX))
}

fn invalid(text: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, text)
}

/// SigV4 requires a four-digit UTC year in both the date header and the credential scope.
fn check_signing_time(now: u64) -> Result<(), Fail> {
    const LAST_SECOND_OF_9999: u64 = 253_402_300_799;
    if now > LAST_SECOND_OF_9999 {
        return Err(invalid("sigv4: signing date exceeds year 9999"));
    }
    Ok(())
}

pub(crate) trait Lent<'a> {
    fn method(&self) -> &'a str;
    fn url(&self) -> &'a str;
    fn lines(&self) -> impl Iterator<Item = (&'a str, &'a [u8])>;
    fn body_sha256(&self) -> Option<&'a [u8]>;
    fn callers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])>;
}

impl<'a> Lent<'a> for OutboundIn<'a> {
    fn method(&self) -> &'a str {
        OutboundIn::method(self)
    }
    fn url(&self) -> &'a str {
        OutboundIn::url(self)
    }
    fn lines(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.headers().map(|line| (line.name, line.value))
    }
    fn body_sha256(&self) -> Option<&'a [u8]> {
        OutboundIn::body_sha256(self)
    }
    fn callers(&self) -> impl Iterator<Item = (&'a str, &'a [u8])> {
        self.caller_credentials()
            .map(|line| (line.name, line.value))
    }
}

fn parse_head<'a>(req: &impl Lent<'a>, own: Option<&[u8]>) -> Result<Head<'a>, Fail> {
    let (method, url) = (req.method(), req.url());
    let mut signed = SmallVec::new();
    let mut replaces_token = false;
    let body_sha256 = req.body_sha256().and_then(|b| <[u8; 32]>::try_from(b).ok());
    let caller = req.callers().last().map(|(h, v)| caller_token(h, v));
    for (name, value) in req.lines() {
        if name.eq_ignore_ascii_case(inbound::X_AMZ_DATE)
            || name.eq_ignore_ascii_case(inbound::X_AMZ_CONTENT_SHA256)
        {
            continue;
        }
        let not_utf8 = if name.eq_ignore_ascii_case("content-type") {
            CONTENT_TYPE_NOT_UTF8
        } else if name.eq_ignore_ascii_case("content-md5") {
            CONTENT_MD5_NOT_UTF8
        } else if is_amz(name) {
            AMZ_NOT_UTF8
        } else {
            continue;
        };
        match std::str::from_utf8(value) {
            Ok(value) => signed.push((name, value)),
            Err(_)
                if name.eq_ignore_ascii_case(inbound::X_AMZ_SECURITY_TOKEN)
                    && (replaces_token || has_replacement_token(caller, own)) =>
            {
                replaces_token = true;
            }
            Err(_) => return Err(invalid(not_utf8)),
        }
    }
    if method.is_empty() {
        return Err(invalid(NO_METHOD));
    }
    let Some((authority, path, query)) = split_url(url) else {
        return Err(invalid(NO_AUTHORITY));
    };
    Ok(Head {
        method,
        authority,
        path,
        query,
        signed,
        body_sha256,
        caller,
    })
}

const BEARER_SCHEME: &[u8] = b"bearer ";

/// Strips a leading ASCII case-insensitive `Bearer ` scheme prefix from `authorization`
/// caller credentials; leaves all other headers verbatim.
fn caller_token<'a>(header: &str, value: &'a [u8]) -> &'a [u8] {
    if header.eq_ignore_ascii_case("authorization") {
        if let Some((scheme, token)) = value.split_at_checked(BEARER_SCHEME.len()) {
            if scheme.eq_ignore_ascii_case(BEARER_SCHEME) {
                return token;
            }
        }
    }
    value
}

/// Checks whether the active signing credential supplies a session token that will replace an unreadable incoming one.
fn has_replacement_token(caller: Option<&[u8]>, own: Option<&[u8]>) -> bool {
    caller
        .or(own)
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(|text| CredentialView::parse(text).ok())
        .is_some_and(|credential| credential.session_token.is_some())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    Own,
    Caller,
}

impl Who {
    fn refusal(self, text: String) -> Fail {
        match self {
            Who::Own => Fail::refused_because(refused::R_CONFIG, text),
            Who::Caller => Fail::refused_because(refused::R_BAD_CREDENTIAL, text),
        }
    }

    fn style(self) -> (&'static str, &'static str) {
        match self {
            Who::Own => ("credential", "\n"),
            Who::Caller => ("caller credential", "; "),
        }
    }
}

fn credential(raw: &[u8], who: Who) -> Result<CredentialView<'_>, Fail> {
    let (prefix, sep) = who.style();
    let Ok(text) = std::str::from_utf8(raw) else {
        return Err(who.refusal(cold::refusal(
            prefix,
            sep,
            signing::Findings::one("the credential is not UTF-8"),
        )));
    };
    CredentialView::parse(text)
        .map_err(|findings| who.refusal(cold::refusal(prefix, sep, findings)))
}

pub(crate) enum Put<'a> {
    /// At least what every write after it takes; always the first.
    Reserve(usize),
    Header(&'a str, &'a [u8]),
    ChainSeed(&'a [u8]),
    CacheS(u64),
}

/// The credential one call signs with: the binding's own, read after its turn was taken, or the caller's.
#[derive(Clone, Copy)]
enum Signer<'a> {
    Own(&'a [u8], Turn<'a>),
    Caller(&'a [u8]),
}

/// More than one answer record's head, fixed fields and padding.
const RECORD_OVERHEAD: usize = 32;

fn answer(
    env: &impl Env,
    now: u64,
    binding: &Binding,
    head: &Head<'_>,
    signer: Signer<'_>,
    mut put: impl FnMut(Put<'_>) -> Result<(), Full>,
) -> Result<(), Fail> {
    let (raw, who, turn) = match signer {
        Signer::Own(raw, turn) => (raw, Who::Own, Some(turn)),
        Signer::Caller(raw) => (raw, Who::Caller, None),
    };
    check_signing_time(now)?;
    let credential = credential(raw, who)?;
    let hash;
    let payload_hash = if binding.eventstream {
        eventstream::MARKER
    } else {
        hash = Hex64::of(&head.body_sha256.ok_or_else(|| invalid(NO_BODY_HASH))?);
        hash.as_str()
    };
    let facts = SignFacts {
        method: head.method,
        host: head.authority,
        path: head.path,
        query: head.query,
        headers: &head.signed,
        payload_hash,
        timestamp_epoch: now,
    };
    let credential_fp = if binding.eventstream {
        Some(eventstream::credential_fingerprint(env, credential)?)
    } else {
        None
    };
    signing::with_fields(
        env,
        &binding.params,
        credential,
        &facts,
        turn,
        |fields, signature, region| {
            let seed = credential_fp
                .as_ref()
                .map(|fp| eventstream::chain_state(signature, fp, &binding.params, region))
                .transpose()?;
            let seed = seed.as_ref().map(eventstream::ChainState::as_bytes);
            // One size before the first write: an answer that outgrows its block copies and wipes the credential.
            let written = fields
                .iter()
                .fold(seed.map_or(0, <[u8]>::len), |sum, (name, value)| {
                    sum + name.len() + value.len()
                });
            // The fields, the chain seed and the cache fact.
            let records = fields.len() + 2;
            put(Put::Reserve(written + records * RECORD_OVERHEAD))?;
            for (name, value) in fields {
                put(Put::Header(name, value))?;
            }
            if let Some(seed) = seed {
                put(Put::ChainSeed(seed))?;
            }
            Ok::<(), Fail>(())
        },
    )
    .map_err(|e| match e {
        SignError::NoRegion => Fail::refused_because(refused::R_CONFIG, signing::NO_REGION),
        SignError::Unsendable => {
            Fail::refused_because(refused::R_CONFIG, signing::AUTHORIZATION_UNSENDABLE)
        }
        SignError::Crypto(e) => Fail::from(e),
    })??;
    put(Put::CacheS(0))?;
    Ok(())
}

// AWS long-term credential shape declared for core-issued SigV4 credentials.
pub(crate) const ISSUED_ID_PREFIX: &str = "AKIA";
pub(crate) const ISSUED_ID_LEN: u32 = 20;
pub(crate) const ISSUED_ID_ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
pub(crate) const ISSUED_SECRET_LEN: u32 = 40;
pub(crate) const ISSUED_SECRET_ALPHABET: &str =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

impl Plugin for SigV4 {
    const SCHEMA: &'static str = crate::CONFIG_SCHEMA;

    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        read(cx.services(), settings, true)
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => out.config(bag.as_bytes()),
            None => Ok(()),
        }
    }

    fn check(cx: Ctx<'static>, settings: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        read(cx.services(), settings, false).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        // Declared carriers are stripped upstream by core regardless of verification verdict.
        d.secret_path("/credential")
            .carrier(
                inbound::AUTHORIZATION,
                Some(crate::sigv4::SIGV4_ALGORITHM),
                false,
            )
            .carrier(inbound::X_AMZ_SECURITY_TOKEN, None, false)
            .issued(
                inbound::CREDENTIAL_KIND,
                ISSUED_ID_LEN,
                ISSUED_SECRET_LEN,
                [ISSUED_ID_PREFIX, ISSUED_ID_ALPHABET, ISSUED_SECRET_ALPHABET],
            );
        for style in [settings_style::SIGV4, settings_style::EVENTSTREAM] {
            let framed = style == settings_style::EVENTSTREAM;
            let flags = if framed {
                Style::PER_REQUEST.and(Style::FRAME)
            } else {
                Style::PER_REQUEST
            };
            d.outbound_style(style).style_flags(style, flags);
        }
    }
}

impl Auth for SigV4 {
    const METHODS: Methods = Methods::VERIFY.and(Methods::OUTBOUND).and(Methods::FRAME);
    const FACTS: Facts = Facts::NEEDS_BODY
        .and(Facts::NEEDS_BODY_HASH)
        .and(Facts::PASSTHROUGH);

    fn verify<'w>(
        &self,
        cx: Ctx<'_>,
        req: &Request<'_>,
        v: Verdict<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        let mut lines = SmallVec::new();
        for line in req.headers() {
            lines.push((line.name.as_bytes(), line.value));
        }
        let request = inbound::Request {
            method: req.method.as_bytes(),
            path: req.path.as_bytes(),
            query: (!req.query.is_empty()).then_some(req.query.as_bytes()),
            lines,
            body: Some(req.body),
            now: req.now_s,
            authority: req.authority.as_bytes(),
        };
        // Core retains an immutable request snapshot across `Verdict::lookup`, so only this
        // continuation can skip re-hashing the body.
        let (issued, payload) = if req.looked_up {
            (Issued::Looked(req.issued), Payload::CheckedBeforeLookup)
        } else {
            (Issued::Asked, Payload::Check)
        };
        match inbound::judge(cx.services(), &request, issued, payload) {
            Judgement::Pass => Err(Deny::NotMine.into()),
            Judgement::Reject => Err(Deny::BadCredential.into()),
            Judgement::Wanted(id) => v.lookup(id),
            Judgement::Identity(subject) => {
                let mut id = v.allow(subject)?;
                id.cache_s(0)?;
                Ok(id.done())
            }
        }
    }

    async fn outbound(
        &self,
        cx: Ctx<'static>,
        req: Input<OutboundIn<'_>>,
        out: &mut Outbound<'_>,
    ) -> Result<(), Fail> {
        let Some(binding) = &self.binding else {
            return Err(Fail::refused_because(refused::R_CONFIG, NOT_A_BINDING));
        };
        // Check for a caller credential before awaiting custody, since `req.read` cannot span `.await`.
        let lent = req.read(|r| r.caller_credentials().next().is_some());
        if binding.eventstream && lent {
            return Err(invalid(
                "sigv4-eventstream requires the binding's own credential",
            ));
        }
        let own = match binding.secret {
            _ if lent => None,
            Some(handle) => {
                let turn = binding.keys.turn();
                Some((cx.need(handle).await?, turn))
            }
            None => {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    signing::NO_OWN_CREDENTIAL,
                ))
            }
        };
        let h = cx.services();
        let mut put = |put: Put<'_>| match put {
            Put::Reserve(bytes) => {
                out.reserve(bytes);
                Ok(())
            }
            Put::Header(name, value) => out.header(name, value),
            Put::ChainSeed(seed) => out.chain_seed(seed),
            Put::CacheS(seconds) => out.cache_s(seconds),
        };
        req.read(|r| {
            let head = parse_head(&r, own.as_ref().map(|(secret, _)| &**secret))?;
            let signer = match (head.caller, &own) {
                (Some(caller), _) => Signer::Caller(caller),
                (None, Some((secret, turn))) => Signer::Own(secret, *turn),
                (None, None) => {
                    return Err(Fail::refused_because(
                        refused::R_CONFIG,
                        signing::NO_OWN_CREDENTIAL,
                    ))
                }
            };
            answer(h, h.now_s(), binding, &head, signer, &mut put)
        })
    }

    async fn frame(
        &self,
        cx: Ctx<'static>,
        req: Input<FrameIn<'_>>,
        out: &mut Framed<'_>,
    ) -> Result<(), Fail> {
        let binding = self
            .binding
            .as_ref()
            .filter(|b| b.eventstream)
            .ok_or_else(Fail::unsupported)?;
        let handle = binding
            .secret
            .ok_or_else(|| Fail::refused_because(refused::R_CONFIG, signing::NO_OWN_CREDENTIAL))?;
        let turn = binding.keys.turn();
        let secret = cx.need(handle).await?;
        let credential = credential(&secret, Who::Own)?;
        let mut put = |put: eventstream::Put<'_>| match put {
            eventstream::Put::Out(parts) => out.out(parts),
            eventstream::Put::Next(state) => out.chain_next(state),
        };
        req.read(|r| {
            let frame = eventstream::Frame::parse(r.records())?;
            eventstream::frame(
                cx.services(),
                &binding.params,
                credential,
                turn,
                frame,
                &mut put,
            )
        })
    }
}

#[cfg(test)]
#[path = "tests/instance_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/region_from_url.rs"]
mod region_from_url;
