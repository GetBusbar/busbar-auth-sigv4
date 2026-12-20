// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin: one instance is one outbound `sigv4` binding (IF §12.18) or one inbound verifier.
//!
//! A binding's config is `{style, credential: {"$secret": n}, settings}`. The instance keeps the
//! style's params and the credential's HANDLE, never the credential: the own credential is read
//! through custody on every call. A rotation takes effect on the next request and requires
//! reopening any held stream.
//! Its one cache is the own credential's day key, matched by the secret's SHA-256 fingerprint
//! ([`crate::signing::DayKeys`]). A config with no `style` is an inbound verifier (`verify` only).
//!
//! `open` is the migration (round 31): [`read`] judges the config on every load path, drops the
//! 1.5.5 settings keys the style does not hold ([`crate::migrate`]) and `settled` hands the canonical
//! config back when anything was dropped.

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
use crate::signing::{self, CredentialView, DayKeys, SigV4Params, SignError, SignFacts};
use crate::sigv4::Hex64;
use crate::{cold, migrate};

mod eventstream;

/// The config's `credential`: `{"$secret": n}`, the position core wrote (IF §6.3, §12.7).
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

/// The instance's config as core bound it. Unknown keys are refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    /// The outbound style; absent = an inbound verifier.
    #[serde(default)]
    style: Option<String>,
    /// The credential's secret position (absent: a passthrough-only binding).
    #[serde(default)]
    credential: Option<SecretRef>,
    /// The style's settings.
    #[serde(default)]
    settings: Option<Bag>,
}

/// The text of a config that is not the `{style, credential, settings}` shape. It never echoes
/// what it was given.
const CONFIG_SHAPE: &str =
    "config: must be {\"style\": \"sigv4\" | \"sigv4-eventstream\", \"credential\": {\"$secret\": n}, \
     \"settings\": {\"service\": .., \"region\"?: .., \"region_after\"?: [..], \"region_default\"?: ..}}, or {} for an inbound verifier (the value is \
     not echoed)";
/// The refusal of a credential or settings with no style.
const NO_STYLE: &str = "config: credential and settings need a style (an inbound verifier \
     takes neither)";
/// The refusal of a `sigv4-eventstream` config without a credential.
const EVENTSTREAM_REQUIRES_CREDENTIAL: &str =
    "config: style sigv4-eventstream requires a credential";
const INVALID_SECRET_POSITION: &str = "credential: $secret must be an integer from 1 to 65535";
/// The refusal of an `outbound` call on an instance that is not a binding.
const NOT_A_BINDING: &str = "sigv4: this instance is an inbound verifier, not an outbound binding";

/// Formats findings directly into the final diagnostic owner, without per-line/join staging.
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

/// One outbound binding: the style's params and the credential's handle.
#[derive(Debug)]
pub(crate) struct Binding {
    eventstream: bool,
    params: SigV4Params,
    secret: Option<SecretHandle>,
    keys: DayKeys,
}

/// One plugin instance: what its config comes to. The binding (none for an inbound verifier) and,
/// when `read` dropped anything, the canonical config `settled` hands back.
pub struct SigV4 {
    binding: Option<Binding>,
    canonical: Option<String>,
}

impl fmt::Debug for SigV4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4").finish_non_exhaustive()
    }
}

/// Judge a config and build the instance it names. The same judgement serves `check` (`opening`
/// false: a dry run) and `open`. Report a migration only on successful open.
///
/// # Errors
///
/// REFUSED R_CONFIG naming each finding, never a value.
pub(crate) fn read(env: &impl Env, config: &[u8], opening: bool) -> Result<SigV4, Fail> {
    if config.trim_ascii_start().first() != Some(&b'{') {
        return Err(Fail::refused_because(refused::R_CONFIG, CONFIG_SHAPE));
    }
    let parsed: Config = sonic_rs::from_slice(config)
        .map_err(|_| Fail::refused_because(refused::R_CONFIG, CONFIG_SHAPE))?;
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

/// The reasons `outbound` refuses with when a request fact the head lent cannot be signed, one
/// per fact and fault: the request is never sent unsigned, nor signed over facts it is not sent
/// with.
const NO_METHOD: &str = "sigv4 cannot sign: the host lent no method";
const NO_AUTHORITY: &str = "sigv4 cannot sign: the host lent no authority";
const CONTENT_TYPE_NOT_UTF8: &str = "sigv4 cannot sign: the content-type value is not UTF-8";
const CONTENT_MD5_NOT_UTF8: &str = "sigv4 cannot sign: the content-md5 value is not UTF-8";
const AMZ_NOT_UTF8: &str = "sigv4 cannot sign: an x-amz-* line's value is not UTF-8";
const NO_BODY_HASH: &str = "sigv4 cannot sign: the host lent no body hash";

/// Request facts lent only during the synchronous ChainBytes closure that signs them.
struct Head<'a> {
    method: &'a str,
    authority: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    /// The text headers a signature can cover, borrowed from the head in request order.
    signed: SmallVec<[(&'a str, &'a str); 16]>,
    body_sha256: Option<[u8; 32]>,
    caller: Option<&'a [u8]>,
}

/// The authority, path and query of `url` (`scheme://authority/path?query#fragment`): an empty
/// path is `/`. Strips userinfo and the scheme's default port (`:443` for `https`/`wss`, `:80`
/// for `http`/`ws`) to match the `Host` header core sends on the wire.
fn split_url(url: &str) -> Option<(&str, &str, Option<&str>)> {
    let (scheme, rest) = url.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    // The `host` a request is sent with is `host[:port]`: any userinfo is never part of it
    // (RFC 3986 §3.2, RFC 9110 §7.2), and is never signed or logged.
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

/// Whether `name` is an `x-amz-*` line.
fn is_amz(name: &str) -> bool {
    const PREFIX: &[u8] = b"x-amz-";
    name.as_bytes()
        .get(..PREFIX.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(PREFIX))
}

/// A refusal of a request the head makes unsignable.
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

/// The outbound request as `parse_head` reads it: the typed `OutboundIn` in the plugin, a parsed record
/// list in the unit tests.
pub(crate) trait Lent<'a> {
    fn method(&self) -> &'a str;
    fn url(&self) -> &'a str;
    /// The request lines core built, in request order.
    fn lines(&self) -> impl Iterator<Item = (&'a str, &'a [u8])>;
    fn body_sha256(&self) -> Option<&'a [u8]>;
    /// The caller's credential lines core lent: the header it came in and its raw value.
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

/// The head `outbound` was called with: the method, the URL, the request lines, the body hash and the
/// caller's credential; every other fact (a scope, a grant) is not this style's.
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

/// The bearer scheme a caller's `authorization` value may carry: the credential is the token after
/// it.
const BEARER_SCHEME: &[u8] = b"bearer ";

/// The credential inside the lent value: an `authorization` value loses its `Bearer ` scheme word,
/// any other header's value is the credential as it came.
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

/// Whether the credential an unreadable security token is replaced by (the last caller credential in the head, or
/// the own credential if none was lent) carries a usable one.
fn has_replacement_token(caller: Option<&[u8]>, own: Option<&[u8]>) -> bool {
    caller
        .or(own)
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .and_then(|text| CredentialView::parse(text).ok())
        .is_some_and(|credential| credential.session_token.is_some())
}

/// Whose credential a signature is made with.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Who {
    /// The binding's own, read through custody.
    Own,
    /// The caller's, lent for this call.
    Caller,
}

impl Who {
    /// The refusal of a credential no signature can be made with.
    fn refusal(self, text: String) -> Fail {
        match self {
            Who::Own => Fail::refused_because(refused::R_CONFIG, text),
            Who::Caller => Fail::refused_because(refused::R_BAD_CREDENTIAL, text),
        }
    }

    /// The prefix and separator of the refusal's lines.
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

/// What a signed head puts, in order: the fields to set, a held stream's first chain state, then the cache fact.
pub(crate) enum Put<'a> {
    Header(&'a str, &'a [u8]),
    ChainSeed(&'a [u8]),
    CacheS(u64),
}

/// Sign the head and, for a held stream, seed its first frame.
fn answer(
    env: &impl Env,
    now: u64,
    binding: &Binding,
    head: &Head<'_>,
    raw: &[u8],
    who: Who,
    mut put: impl FnMut(Put<'_>) -> Result<(), Full>,
) -> Result<(), Fail> {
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
        (who == Who::Own).then_some(&binding.keys),
        |fields, signature, region| {
            for (name, value) in fields {
                put(Put::Header(name, value))?;
            }
            if let Some(fp) = credential_fp.as_ref() {
                put(Put::ChainSeed(
                    eventstream::chain_state(signature, fp, &binding.params, region)?.as_bytes(),
                ))?;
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
    // A per-request credential is never cached (`STYLE_PER_REQUEST`): core ignores the fact.
    put(Put::CacheS(0))?;
    Ok(())
}

/// The id prefix of a credential this plugin's `D_ISSUED_KIND` issues (the AWS long-term key shape).
pub(crate) const ISSUED_ID_PREFIX: &str = "AKIA";
/// The whole AccessKeyId's length, prefix included.
pub(crate) const ISSUED_ID_LEN: u32 = 20;
/// The symbols of an AccessKeyId after its prefix.
pub(crate) const ISSUED_ID_ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
/// The secret access key's length.
pub(crate) const ISSUED_SECRET_LEN: u32 = 40;
/// The symbols of the secret access key (the base64 alphabet).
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

    /// Judge the config only. This plugin names no endpoint: it never opens or fetches anything.
    fn check(cx: Ctx<'static>, settings: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        read(cx.services(), settings, false).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        // The credential lines `verify` reads: core strips them upstream whatever the verdict.
        d.secret_path("/credential")
            .carrier(
                inbound::AUTHORIZATION,
                Some(crate::sigv4::SIGV4_ALGORITHM),
                false,
            )
            .carrier(inbound::X_AMZ_SECURITY_TOKEN, None, false)
            // The credential core issues for this plugin, and its shape.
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

    /// The inbound SigV4 check (`inbound::judge`), in its order. Once the request is well formed
    /// the plugin asks core for the credential it issued under the AccessKeyId (`ISSUED_WANTED`)
    /// and is called again with it; the verdict is never cached and carries no replay claim.
    fn verify<'w>(
        &self,
        cx: Ctx<'_>,
        req: &Request<'_>,
        v: Verdict<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        // The lines as the check reads them, borrowed: on the stack for a request of up to 32.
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
        // Core's auth chain retains one immutable snapshot across Verdict::lookup. Only
        // this SDK continuation can reuse its already checked x-amz-content-sha256 line.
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

    /// THE ONE PER-REQUEST CALL, both credential modes: a caller's credential lent with the call
    /// signs the request at once; otherwise the own credential is read through custody and signs
    /// it. A credential that cannot sign refuses the call, never sends the request unsigned.
    async fn outbound(
        &self,
        cx: Ctx<'static>,
        req: Input<OutboundIn<'_>>,
        out: &mut Outbound<'_>,
    ) -> Result<(), Fail> {
        let Some(binding) = &self.binding else {
            return Err(Fail::refused_because(refused::R_CONFIG, NOT_A_BINDING));
        };
        // The head is lent only inside `read`, and the own credential is read across an await: so
        // the first look only asks whether a caller's credential was lent, and the head is parsed
        // once, by the call that signs it.
        let lent = req.read(|r| r.caller_credentials().next().is_some());
        if binding.eventstream && lent {
            return Err(invalid(
                "sigv4-eventstream requires the binding's own credential",
            ));
        }
        let own = match binding.secret {
            _ if lent => None,
            Some(handle) => Some(cx.need(handle).await?),
            None => {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    signing::NO_OWN_CREDENTIAL,
                ))
            }
        };
        let h = cx.services();
        let mut put = |put: Put<'_>| match put {
            Put::Header(name, value) => out.header(name, value),
            Put::ChainSeed(seed) => out.chain_seed(seed),
            Put::CacheS(seconds) => out.cache_s(seconds),
        };
        req.read(|r| {
            let head = parse_head(&r, own.as_deref())?;
            match (head.caller, &own) {
                (Some(caller), _) => {
                    answer(h, h.now_s(), binding, &head, caller, Who::Caller, &mut put)
                }
                (None, Some(secret)) => {
                    answer(h, h.now_s(), binding, &head, secret, Who::Own, &mut put)
                }
                (None, None) => Err(Fail::refused_because(
                    refused::R_CONFIG,
                    signing::NO_OWN_CREDENTIAL,
                )),
            }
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
                &binding.keys,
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
