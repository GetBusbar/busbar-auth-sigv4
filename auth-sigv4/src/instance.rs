// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE INSTANCE: the handles (generation data). No token cache, no waker: a sigv4 binding never
//! mints and never pends — `tick` only pre-derives day keys ahead of midnight. Nothing of `verify`'s is kept here: no secret, no
//! verdict, no per-ticket state (the kernel never cached a SigV4 verdict, and the secret is the
//! host's `records.secret` answer, read on every call). The answers' memory, the instance pointer
//! and the host tables are the contract kit's (`busbar_contract::auth_door!`), so this crate holds
//! no per-thread or process-global store.

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use foldhash::HashMap;
use smallvec::SmallVec;

use crate::signing::{CredentialView, Field, Findings, SigV4Binding, SignFacts};

/// How often `tick` re-checks the SigV4 day keys while a binding is open.
const PREDERIVE_TICK_NS: u64 = 60 * 1_000_000_000;

/// One handle: its generation and its binding.
type Handle = (u64, Arc<SigV4Binding>);

/// The handles an instance holds: each with its binding, and the handles of each generation, so
/// that `retire` drops a generation's handles without a sweep of every other generation's.
#[derive(Default)]
struct Handles {
    by_handle: HashMap<u64, Handle>,
    by_generation: HashMap<u64, Vec<u64>>,
}

/// What `fields` answers in passthrough mode when the host lent no caller credential.
pub(crate) const NO_CALLER_CREDENTIAL: &str =
    "sigv4 passthrough: the caller presented no credential; the request is not sent unsigned";

/// Whose credential one `fields` call signs with. No `Debug`: it carries the caller's credential.
#[derive(Clone, Copy)]
pub(crate) enum Who<'a> {
    /// The operator's own bound credential (`MODE_OWN`).
    Own,
    /// The caller's verified credential, passed per request (`MODE_PASSTHROUGH`); `None` when the
    /// host lent none.
    Caller(Option<&'a [u8]>),
}

/// What one `fields` call on a held handle answers. No `Debug`: its fields carry credential
/// material.
// The fields are held inline (no allocation per request) and the answer is moved once, from the
// signer to the writer, on the stack: boxing the large variant would put the allocation back.
#[allow(clippy::large_enum_variant)]
pub(crate) enum Signed<'a> {
    /// The fields to set, in order (never none: a request with nothing to sign with FAILS).
    Fields(Fields<'a>),
    /// Nothing can be signed, for this reason: a request fact the host lent that cannot be signed,
    /// no credential of the binding's own (own mode), no caller credential or a malformed one
    /// (passthrough), or an `Authorization` value no header may carry. The request FAILS; it is
    /// never sent unsigned.
    Failed(Cow<'static, str>),
}

/// The reason a caller's credential cannot sign: one `caller credential: <finding>` per finding, joined
/// by `; `.
fn caller_refusal(findings: Findings) -> String {
    // busbar:expect(bp::fresh_buffer, reason = "error: only a refused caller credential builds its reason")
    let mut reason = String::new();
    for (i, finding) in findings.iter().enumerate() {
        if i > 0 {
            reason.push_str("; ");
        }
        reason.push_str("caller credential: ");
        reason.push_str(finding);
    }
    reason
}

/// One plugin instance: the `VerifyPlugin` and `OutboundPlugin` the door kit serves.
pub struct SigV4 {
    generation: AtomicU64,
    next_handle: AtomicU64,
    /// Each handle: its generation and its binding (kept until retire).
    handles: RwLock<Handles>,
    /// Whether `tick` has warned that the wall clock cannot be read (once per outage: re-armed by
    /// the next tick that reads it).
    clock_warned: AtomicBool,
}

impl SigV4 {
    /// An instance at `generation`.
    pub(crate) fn new(generation: u64) -> Self {
        Self {
            generation: AtomicU64::new(generation),
            next_handle: AtomicU64::new(1),
            handles: RwLock::new(Handles::default()),
            clock_warned: AtomicBool::new(false),
        }
    }

    /// `refresh`: the generation later handles belong to, stored under the handles write lock
    /// (the lock rule, see [`Self::keep`]).
    pub(crate) fn set_generation(&self, generation: u64) {
        let _handles = self.handles.write().unwrap_or_else(PoisonError::into_inner);
        self.generation.store(generation, Ordering::Release);
    }

    /// Keep `binding` under a new handle of the current generation.
    ///
    /// THE LOCK RULE: the generation is read, and the handle stored, under the handles WRITE lock;
    /// [`Self::set_generation`] (`refresh`) stores the new generation under that same lock and
    /// [`Self::retire`] sweeps under it. The three are therefore ordered: a handle can never be
    /// stored under a generation a retire has already swept (it would then never drop).
    pub(crate) fn keep(&self, binding: SigV4Binding) -> u64 {
        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let binding = Arc::new(binding);
        let mut handles = self.handles.write().unwrap_or_else(PoisonError::into_inner);
        let generation = self.generation.load(Ordering::Acquire);
        handles.by_handle.insert(handle, (generation, binding));
        handles
            .by_generation
            .entry(generation)
            .or_default()
            .push(handle);
        handle
    }

    /// The binding behind `handle`.
    #[cfg(test)]
    pub(crate) fn binding(&self, handle: u64) -> Option<Arc<SigV4Binding>> {
        self.handles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .by_handle
            .get(&handle)
            .map(|(_, b)| b.clone())
    }

    /// `f` over the binding behind `handle`, borrowed under the handles read lock (no `Arc`
    /// clone and drop on the request path). `f` takes no handles lock.
    fn with_binding<T>(&self, handle: u64, f: impl FnOnce(&SigV4Binding) -> T) -> Option<T> {
        self.handles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&handle)
            .map(|(_, b)| f(b))
    }

    /// Whether a binding for `handle` is held (no `Arc` clone).
    pub(crate) fn has_binding(&self, handle: u64) -> bool {
        self.handles
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .by_handle
            .contains_key(&handle)
    }

    /// `fields`' body: sign one request on `handle` for `who` over `facts` (`Err`: why the facts
    /// the host lent cannot be signed). `None` when this generation holds no such handle (REFUSED).
    pub(crate) fn sign<'f>(
        &self,
        handle: u64,
        who: Who<'_>,
        facts: Result<SignFacts<'f>, &'static str>,
    ) -> Option<Signed<'f>> {
        let signed = self.sign_unlogged(handle, who, facts);
        let reason = match &signed {
            Some(Signed::Failed(reason)) => reason.as_ref(),
            Some(Signed::Fields(_)) => return signed,
            None => {
                tracing::info!(
                    module = "sigv4",
                    handle,
                    "sigv4 request not signed: REFUSED, no such handle (never opened, or retired)"
                );
                return signed;
            }
        };
        tracing::info!(module = "sigv4", reason, "sigv4 request not signed: FAILED");
        signed
    }

    /// [`Self::sign`]'s answer, unlogged.
    fn sign_unlogged<'f>(
        &self,
        handle: u64,
        who: Who<'_>,
        facts: Result<SignFacts<'f>, &'static str>,
    ) -> Option<Signed<'f>> {
        self.with_binding(handle, |binding| {
            let facts = match facts {
                Ok(facts) => facts,
                Err(reason) => return Signed::Failed(Cow::Borrowed(reason)),
            };
            let signed = match who {
                Who::Own => binding.sign(&facts),
                Who::Caller(None) => {
                    return Signed::Failed(Cow::Borrowed(NO_CALLER_CREDENTIAL));
                }
                Who::Caller(Some(caller)) => {
                    let parsed = std::str::from_utf8(caller)
                        .map_err(|_| vec!["the credential is not UTF-8"])
                        .and_then(SigningCredential::parse_lent);
                    let credential = match parsed {
                        Ok(c) => c,
                        Err(findings) => {
                            // TODO(cold): a refused caller credential's reason, built on the
                            // failure that reports it.
                            let reason = findings
                                .iter()
                                .map(|f| format!("caller credential: {f}"))
                                .collect::<Vec<_>>()
                                .join("; ");
                            return Signed::Failed(Cow::Owned(reason));
                        }
                    };
                    // The caller's key varies request to request: it signs under this binding's
                    // params with a day key derived for this request alone, never cached.
                    binding.sign_caller(&credential, &facts)
                }
            };
            match signed {
                Ok(fields) => Signed::Fields(fields),
                Err(reason) => Signed::Failed(Cow::Borrowed(reason)),
            }
            Who::Caller(Some(caller)) => {
                let parsed = std::str::from_utf8(caller)
                    .map_err(|_| Findings::one("the credential is not UTF-8"))
                    .and_then(CredentialView::parse);
                match parsed {
                    Ok(credential) => binding.sign_lent(credential, &facts),
                    Err(findings) => {
                        return Some(Signed::Failed(Cow::Owned(caller_refusal(findings))));
                    }
                }
            }
        };
        Some(match signed {
            Ok(fields) => Signed::Fields(fields),
            Err(reason) => Signed::Failed(Cow::Borrowed(reason)),
        })
    }

    /// `retire`: drop the handles opened at `generation`.
    pub(crate) fn retire(&self, generation: u64) {
        let mut handles = self.handles.write().unwrap_or_else(PoisonError::into_inner);
        let Some(opened) = handles.by_generation.remove(&generation) else {
            return;
        };
        for handle in opened {
            handles.by_handle.remove(&handle);
        }
    }

    /// `tick`: pre-derive every live binding's day keys ahead of midnight, at the host's wall-clock
    /// `now` (seconds since the epoch). `None`: the clock cannot be read, so no key is derived
    /// (never 1970's), and the first such tick of each outage warns.
    ///
    /// Answers the next tick (`now_ns` plus the tick interval) ALWAYS, on both paths: the schedule
    /// runs from the instance's open, before any binding exists, and a `0` would end it for good
    /// (`TickOut::next_tick_ns`), leaving a later binding's day keys to be derived on the request
    /// path.
    pub(crate) fn tick_at(&self, now_ns: u64, now: Option<u64>) -> u64 {
        let next = now_ns.saturating_add(PREDERIVE_TICK_NS);
        let Some(now) = now else {
            if !self.clock_warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    module = "sigv4",
                    "the host wall clock is unavailable: the SigV4 day keys are not \
                     pre-derived (each request derives its own)"
                );
            }
            return next;
        };
        self.clock_warned.store(false, Ordering::Relaxed);
        let mut bindings: SmallVec<[Arc<SigV4Binding>; 16]> = SmallVec::new();
        bindings.extend(
            self.handles
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .by_handle
                .values()
                .map(|(_, b)| b.clone()),
        );
        for b in &bindings {
            b.prederive(now);
        }
        next
    }
}

#[cfg(test)]
#[path = "tests/instance_tests.rs"]
mod tests;
