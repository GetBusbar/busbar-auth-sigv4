// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin: one instance is one outbound `sigv4` binding (IF §12.18) or one inbound verifier.
//!
//! A binding's config is `{style, credential: {"$secret": n}, settings}`. The instance keeps the
//! style's params and the credential's HANDLE, never the credential: the own credential is read
//! through custody on every call (a rotation applies at once), so the instance holds no secret, no
//! derived key and no cache. A config with no `style` is an inbound verifier (`verify` only).
//!
//! `open` is the migration (round 31): [`read`] judges the config on every load path, drops the
//! 1.5.5 settings keys the style does not hold ([`crate::migrate`]) and `settled` hands the canonical
//! config back when anything was dropped.

use std::fmt;

use busbar_plugin_abi::fail::{refused, Fail};
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::need::need as needs;
use busbar_plugin_abi::need::{ChainBytes, SecretHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{settled, tag, Full, Out, Records, Reply, Writer};
use busbar_plugin_abi::{auth, Auth};
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;

use crate::crypto::Env;
use crate::inbound::{self, Issued, Judgement};
use crate::settings_style::{self, Bag, Refusal};
use crate::signing::{self, CredentialView, SigV4Params, SignError, SignFacts};
use crate::sigv4::Hex64;
use crate::{cold, migrate};

mod eventstream;

/// The config's `credential`: `{"$secret": n}`, the position core wrote (IF §6.3, §12.7).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SecretRef {
    #[serde(rename = "$secret")]
    pub(crate) n: u32,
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
    "config: must be {\"style\": \"sigv4\", \"credential\": {\"$secret\": n}, \
     \"settings\": {\"service\": .., \"region\"?: .., \"region_after\"?: [..], \"region_default\"?: ..}}, or {} for an inbound verifier (the value is \
     not echoed)";
/// The refusal of a credential or settings with no style.
const NO_STYLE: &str = "config: credential and settings need a style (an inbound verifier \
     takes neither)";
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

/// One outbound binding: the style's params and the credential's handle.
#[derive(Debug)]
pub(crate) struct Binding {
    eventstream: bool,
    params: SigV4Params,
    secret: Option<SecretHandle>,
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
    let params = settings_style::params(&bag).map_err(|refusals| {
        Fail::refused_format(refused::R_CONFIG, format_args!("{}", Lines(&refusals)))
    })?;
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
/// path is `/`.
fn split_url(url: &str) -> Option<(&str, &str, Option<&str>)> {
    let rest = url.split_once("://")?.1;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    // The `host` a request is sent with is `host[:port]`: any userinfo is never part of it
    // (RFC 3986 §3.2, RFC 9110 §7.2), and is never signed or logged.
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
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

/// The head `outbound` was called with, read in request order: `O_METHOD`, `O_URL`, `PAIR*`,
/// `O_BODY_SHA256?`, `O_CALLER_CRED*`; every other record (the facts, a scope, a grant) is not this
/// style's.
fn parse_head<'a>(bytes: &'a [u8], own: Option<&[u8]>) -> Result<Head<'a>, Fail> {
    let mut method = "";
    let mut url = "";
    let mut signed = SmallVec::new();
    let mut replaces_token = false;
    let mut body_sha256 = None;
    let mut caller = None;
    let mut records = Records::new(bytes);
    while let Some(next) = records.next_rec() {
        let rec = next.map_err(Fail::from)?;
        match rec.tag {
            auth::tag::O_METHOD => method = rec.text().map_err(Fail::from)?,
            auth::tag::O_URL => url = rec.text().map_err(Fail::from)?,
            tag::PAIR => {
                let (name, value) = rec.pair().map_err(Fail::from)?;
                if name.eq_ignore_ascii_case(inbound::X_AMZ_DATE)
                    || name.eq_ignore_ascii_case(inbound::X_AMZ_CONTENT_SHA256)
                {
                    continue;
                }
                let not_utf8 = if name.eq_ignore_ascii_case("content-type") {
                    CONTENT_TYPE_NOT_UTF8
                } else if is_amz(name) {
                    AMZ_NOT_UTF8
                } else {
                    continue;
                };
                match std::str::from_utf8(value) {
                    Ok(value) => signed.push((name, value)),
                    Err(_)
                        if name.eq_ignore_ascii_case(inbound::X_AMZ_SECURITY_TOKEN)
                            && (replaces_token || has_replacement_token(records, caller, own)) =>
                    {
                        replaces_token = true;
                    }
                    Err(_) => return Err(invalid(not_utf8)),
                }
            }
            auth::tag::O_BODY_SHA256 => {
                body_sha256 = <[u8; 32]>::try_from(rec.body).ok();
            }
            auth::tag::O_CALLER_CRED => {
                let (header, value) = rec.pair().map_err(Fail::from)?;
                caller = Some(caller_token(header, value));
            }
            _ => {}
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

/// Look ahead only for an unreadable security token. The last caller credential in the head, or
/// the own credential if none was lent, must provide a usable replacement.
fn has_replacement_token<'a>(
    records: Records<'a>,
    mut caller: Option<&'a [u8]>,
    own: Option<&[u8]>,
) -> bool {
    for rec in records
        .flatten()
        .filter(|rec| rec.tag == auth::tag::O_CALLER_CRED)
    {
        let Ok((header, value)) = rec.pair() else {
            return false;
        };
        caller = Some(caller_token(header, value));
    }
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

/// Sign the head and, for a held stream, seed its first frame.
fn answer(
    env: &impl Env,
    now: u64,
    binding: &Binding,
    head: &Head<'_>,
    raw: &[u8],
    who: Who,
) -> Result<Reply, Fail> {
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
    let mut reply = Reply::new();
    signing::with_fields(
        env,
        &binding.params,
        credential,
        &facts,
        |fields, signature, region| {
            for (name, value) in fields {
                reply.put_pair(auth::tag::SET_HEADER, name, value)?;
            }
            if binding.eventstream {
                eventstream::put_chain(
                    &mut reply,
                    auth::tag::CHAIN_SEED,
                    signature,
                    &binding.params,
                    region,
                )?;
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
    reply.put_fact(auth::F_CACHE_S, 0)?;
    Ok(reply)
}

/// Borrowed STYLE_PER_REQUEST prefix and style word for the terminal description record.
fn style_parts(style: &'static str) -> [&'static [u8]; 2] {
    const REQUEST: [u8; 8] = auth::STYLE_PER_REQUEST.to_le_bytes();
    const FRAMED: [u8; 8] = (auth::STYLE_PER_REQUEST | auth::STYLE_FRAME).to_le_bytes();
    [
        if style == settings_style::EVENTSTREAM {
            &FRAMED
        } else {
            &REQUEST
        },
        style.as_bytes(),
    ]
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

/// The head of one D_CARRIER item: a request header that carries the credential itself (no proof flag).
fn header_carrier() -> auth::CarrierRec {
    auth::CarrierRec {
        place: auth::CF_HEADER,
        flags: 0,
    }
}

/// The existing fixed prefix, followed directly by its three nested TEXT records.
fn issued_prefix() -> auth::IssuedShapeRec {
    auth::IssuedShapeRec {
        id_len: ISSUED_ID_LEN,
        secret_len: ISSUED_SECRET_LEN,
    }
}

fn issued_texts(w: &mut busbar_plugin_abi::records::Nested<'_>) -> Result<(), Full> {
    for text in [ISSUED_ID_PREFIX, ISSUED_ID_ALPHABET, ISSUED_SECRET_ALPHABET] {
        w.put_text(tag::TEXT, text)?;
    }
    Ok(())
}

impl Open for SigV4 {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        config.with(|bytes| read(h, bytes, true))
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        match &self.canonical {
            Some(bag) => settled::config(w, bag.as_bytes()),
            None => Ok(()),
        }
    }

    /// Judge the config only. This plugin names no endpoint: it never opens or fetches anything.
    fn check(h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        read(h, config, false).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_VERIFY | auth::M_OUTBOUND | auth::M_FRAME)
            .facts(auth::FB_NEEDS_BODY | auth::FB_NEEDS_BODY_HASH | auth::FB_PASSTHROUGH)
            .schema(crate::CONFIG_SCHEMA)
            .secret_path("/credential");
        // The credential lines `verify` reads (D_CARRIER): core strips them upstream whatever the verdict.
        d.item_pod_nested(auth::tag::D_CARRIER, &header_carrier(), |carrier| {
            carrier.put_text(auth::tag::DC_FIELD, inbound::AUTHORIZATION)?;
            carrier.put_text(auth::tag::DC_SCHEME, crate::sigv4::SIGV4_ALGORITHM)
        });
        d.item_pod_nested(auth::tag::D_CARRIER, &header_carrier(), |carrier| {
            carrier.put_text(auth::tag::DC_FIELD, inbound::X_AMZ_SECURITY_TOKEN)
        });
        // The credential core issues for this plugin, and its shape.
        d.item_text(auth::tag::D_ISSUED_KIND, inbound::CREDENTIAL_KIND);
        d.item_pod_nested(auth::tag::D_ISSUED_SHAPE, &issued_prefix(), issued_texts);
        for style in [settings_style::SIGV4, settings_style::EVENTSTREAM] {
            d.item_text(auth::tag::D_OUTBOUND_STYLE, style);
            d.item_parts(auth::tag::D_STYLE_FLAGS, &style_parts(style));
        }
    }
}

impl Auth for SigV4 {
    /// The inbound SigV4 check (`inbound::judge`), in its order. Once the request is well formed
    /// the plugin asks core for the credential it issued under the AccessKeyId (`ISSUED_WANTED`)
    /// and is called again with it; the verdict is never cached and carries no replay claim.
    fn verify(&self, h: &Host, req: &auth::AuthReq<'_>, out: &mut Out<'_>) -> Result<(), Fail> {
        // The lines as the check reads them, borrowed: on the stack for a request of up to 32.
        let mut lines = SmallVec::new();
        for pair in req.headers.get() {
            lines.push((pair.name.get().as_bytes(), pair.value.get()));
        }
        let query = req.query.get();
        let request = inbound::Request {
            method: req.method.get().as_bytes(),
            path: req.path.get().as_bytes(),
            query: (!query.is_empty()).then_some(query.as_bytes()),
            lines,
            body: Some(req.body.get()),
            now: req.now_s,
            authority: req.authority.get().as_bytes(),
        };
        let issued = if req.flags & auth::REQ_ISSUED_LOOKED_UP != 0 {
            Issued::Looked(req.issued.get())
        } else {
            Issued::Asked
        };
        match inbound::judge(h, &request, issued) {
            Judgement::Pass => Err(Fail::refused(auth::NOT_MINE)),
            Judgement::Reject => Err(Fail::refused(auth::BAD_CREDENTIAL)),
            Judgement::Wanted(id) => {
                out.put_text(auth::tag::ISSUED_WANTED, id)?;
                Ok(())
            }
            Judgement::Identity(subject) => {
                out.put_text(tag::ID_SUBJECT, subject)?;
                out.put_fact(auth::F_CACHE_S, 0)?;
                Ok(())
            }
        }
    }

    /// THE ONE PER-REQUEST CALL, both credential modes: a caller's credential lent with the call
    /// signs the request at once; otherwise the own credential is read through custody and signs
    /// it. A credential that cannot sign refuses the call, never sends the request unsigned.
    async fn outbound(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let Some(binding) = &self.binding else {
            return Err(Fail::refused_because(refused::R_CONFIG, NOT_A_BINDING));
        };
        // The head is lent only inside `with`, and the own credential is read across an await: so
        // the first look only asks whether a caller's credential was lent, and the head is parsed
        // once, by the call that signs it.
        let lent = req.with(|bytes| {
            Records::new(bytes).any(|rec| rec.is_ok_and(|r| r.tag == auth::tag::O_CALLER_CRED))
        });
        if binding.eventstream && lent {
            return Err(invalid(
                "sigv4-eventstream requires the binding's own credential",
            ));
        }
        let own = match binding.secret {
            _ if lent => None,
            Some(handle) => Some(needs::secret(handle).await.map_err(Fail::from)?),
            None => {
                return Err(Fail::refused_because(
                    refused::R_CONFIG,
                    signing::NO_OWN_CREDENTIAL,
                ))
            }
        };
        req.with(|bytes| {
            let head = parse_head(bytes, own.as_deref())?;
            match (head.caller, &own) {
                (Some(caller), _) => answer(h, h.now_s(), binding, &head, caller, Who::Caller),
                (None, Some(secret)) => answer(h, h.now_s(), binding, &head, secret, Who::Own),
                (None, None) => Err(Fail::refused_because(
                    refused::R_CONFIG,
                    signing::NO_OWN_CREDENTIAL,
                )),
            }
        })
    }

    async fn frame(&self, h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
        let binding = self
            .binding
            .as_ref()
            .filter(|b| b.eventstream)
            .ok_or_else(Fail::unsupported)?;
        let handle = binding
            .secret
            .ok_or_else(|| Fail::refused_because(refused::R_CONFIG, signing::NO_OWN_CREDENTIAL))?;
        let secret = needs::secret(handle).await?;
        let credential = credential(&secret, Who::Own)?;
        req.with(|bytes| eventstream::frame(h, &binding.params, credential, bytes))
    }
}

#[cfg(test)]
#[path = "tests/instance_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/region_from_url.rs"]
mod region_from_url;
