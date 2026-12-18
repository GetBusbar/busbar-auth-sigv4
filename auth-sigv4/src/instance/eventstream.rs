// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AWS event-stream signing. Core owns the prior signature for one attempt. If the
//! head inferred the region (from its URL or `region_default`), the state also carries it,
//! since the frame request carries no URL. Neither form contains a signing key.

use std::fmt::Write as _;

use busbar_plugin_sdk::host::ct_eq;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::FrameRecord;
use busbar_plugin_sdk::typed::{refused, Fail, Full};

use super::{check_signing_time, invalid};
use crate::crypto::{Env, Key32};
use crate::settings_style::scope_shaped;
use crate::signing::{is_region_code, CredentialView, DayKeys, SigV4Params};
use crate::sigv4::{amz_stamps, Hex64, SIGNATURE_TERMINATION};
use crate::text::{Page, Wide};

pub(super) const MARKER: &str = "STREAMING-AWS4-HMAC-SHA256-EVENTS";
const SIGNATURE_HEX_LEN: usize = 64;
const CREDENTIAL_FP_HEX_LEN: usize = 64;
const BAD_CHAIN: &str = "sigv4-eventstream: invalid signature chain state";
const BAD_FRAME: &str = "sigv4-eventstream: invalid frame records";
const CREDENTIAL_CHANGED: &str = "sigv4-eventstream: stream credential changed; reopen the stream";

/// The longest region suffix a chain state carries.
const REGION_MAX: usize = 64;

/// A held stream's chain state, on the stack: the signature as hex, the opening credential's
/// fingerprint as hex, then the inferred region (none when the settings set one).
pub(super) struct ChainState {
    bytes: [u8; SIGNATURE_HEX_LEN + CREDENTIAL_FP_HEX_LEN + REGION_MAX],
    len: usize,
}

impl ChainState {
    /// The state's bytes.
    pub(super) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// A constant-length SHA-256 fingerprint binding an event stream to the credential that opened it.
pub(super) fn credential_fingerprint(
    env: &impl Env,
    credential: CredentialView<'_>,
) -> Result<Hex64, Fail> {
    let parts = [
        credential.access_key_id,
        "\0",
        credential.secret,
        "\0",
        credential.session_token.unwrap_or(""),
    ];
    let cap = parts.iter().fold(0usize, |n, s| n.saturating_add(s.len()));
    let mut fp = Key32::empty();
    if cap <= Page::INLINE_CAPACITY {
        let mut raw = Page::new();
        for part in parts {
            raw.push_str(part);
        }
        env.sha256_into(raw.as_bytes(), &mut fp)?;
    } else {
        let mut raw = SecureVec::with_capacity(cap).map_err(|_| {
            Fail::refused_because(
                refused::R_BAD_CREDENTIAL,
                "sigv4-eventstream: credential exceeds secure buffer limit",
            )
        })?;
        for part in parts {
            raw.extend_from_slice(part.as_bytes());
        }
        env.sha256_into(raw.as_slice(), &mut fp)?;
    }
    Ok(Hex64::of(fp.as_bytes()))
}

/// A held stream's chain state: the signature as hex, the credential fingerprint as hex, then the
/// inferred region (none when the settings set one).
pub(super) fn chain_state(
    signature: &Hex64,
    credential_fp: &Hex64,
    params: &SigV4Params,
    region: &str,
) -> Result<ChainState, Fail> {
    let suffix = if params.region.is_none() { region } else { "" };
    // An inferred region is a DNS label (at most 63) or `region_default` (at most 64, the
    // `settings_style::scope_shaped` bound the settings were checked against).
    if suffix.len() > REGION_MAX {
        return Err(invalid(BAD_CHAIN));
    }
    let mut state = ChainState {
        bytes: [0; SIGNATURE_HEX_LEN + CREDENTIAL_FP_HEX_LEN + REGION_MAX],
        len: 0,
    };
    for part in [
        signature.as_str().as_bytes(),
        credential_fp.as_str().as_bytes(),
        suffix.as_bytes(),
    ] {
        let end = state.len + part.len();
        state
            .bytes
            .get_mut(state.len..end)
            .ok_or_else(|| invalid(BAD_CHAIN))?
            .copy_from_slice(part);
        state.len = end;
    }
    Ok(state)
}

/// What a signed frame puts: the wrapped message (as parts), then the next chain state.
pub(super) enum Put<'a> {
    Out(&'a [&'a [u8]]),
    Next(&'a [u8]),
}

/// One frame request, judged as the legacy parse judged it.
#[derive(Clone, Copy)]
pub(super) struct Frame<'a> {
    chain: &'a [u8],
    payload: &'a [u8],
    now: u64,
}

impl<'a> Frame<'a> {
    /// The frame head, chain, payload and clock, each once and in no other record: a head with a flag or reserved
    /// bit core does not define, a repeated or unnamed record, or a missing one is `BAD_FRAME`; a broken framing
    /// is `R_INVALID`; only the final frame has an empty payload.
    pub(super) fn parse(records: impl Iterator<Item = FrameRecord<'a>>) -> Result<Self, Fail> {
        let (mut last, mut chain, mut payload, mut now) = (None, None, None, None);
        for rec in records {
            match rec {
                FrameRecord::Head {
                    last: l,
                    known: true,
                } if last.is_none() => last = Some(l),
                FrameRecord::Chain(c) if chain.is_none() => chain = Some(c),
                FrameRecord::Payload(p) if payload.is_none() => payload = Some(p),
                FrameRecord::Now(n) if now.is_none() => now = Some(n),
                FrameRecord::Fact => {}
                FrameRecord::Malformed => return Err(Fail::refused(refused::R_INVALID)),
                _ => return Err(invalid(BAD_FRAME)),
            }
        }
        let (Some(last), Some(chain), Some(payload), Some(now)) = (last, chain, payload, now)
        else {
            return Err(invalid(BAD_FRAME));
        };
        if last != payload.is_empty() {
            return Err(invalid(
                "sigv4-eventstream: only the final frame has an empty payload",
            ));
        }
        Ok(Self {
            chain,
            payload,
            now,
        })
    }
}

// The event-stream header prefixes include the name length and type. The byte
// array (type 6) also has a big-endian u16 length. The timestamp (type 8) is i64 ms.
const MAC_HEADER: &[u8] = b"\x10:chunk-signature\x06\x00\x20";
const DATE_HEADER: &[u8] = b"\x05:date\x08";

pub(super) fn frame(
    env: &impl Env,
    params: &SigV4Params,
    credential: CredentialView<'_>,
    keys: &DayKeys,
    frame: Frame<'_>,
    mut put: impl FnMut(Put<'_>) -> Result<(), Full>,
) -> Result<(), Fail> {
    let Frame {
        chain,
        payload,
        now,
    } = frame;
    check_signing_time(now)?;
    let (prior, rest) = chain
        .split_at_checked(SIGNATURE_HEX_LEN)
        .ok_or_else(|| invalid(BAD_CHAIN))?;
    let (chain_fp, suffix) = rest
        .split_at_checked(CREDENTIAL_FP_HEX_LEN)
        .ok_or_else(|| invalid(BAD_CHAIN))?;
    if !prior.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || !chain_fp
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(invalid(BAD_CHAIN));
    }
    let expected_fp = credential_fingerprint(env, credential)?;
    if !ct_eq(chain_fp, expected_fp.as_str().as_bytes()) {
        return Err(Fail::refused_because(
            refused::R_BAD_CREDENTIAL,
            CREDENTIAL_CHANGED,
        ));
    }
    let prior = std::str::from_utf8(prior).map_err(|_| invalid(BAD_CHAIN))?;
    let suffix = std::str::from_utf8(suffix).map_err(|_| invalid(BAD_CHAIN))?;
    let region = match params.region.as_deref() {
        Some(region) if suffix.is_empty() => region,
        // `scope_shaped` bounds the suffix as `chain_state` and the settings do (1 to 64).
        None if scope_shaped(suffix)
            && (is_region_code(suffix)
                || !params.region_after.is_empty()
                || params.region_default.is_some()) =>
        {
            suffix
        }
        _ => return Err(invalid(BAD_CHAIN)),
    };
    // Even the last second of year 9999 fits in signed milliseconds.
    let millis = now * 1000;
    let mut date_header = [0; DATE_HEADER.len() + 8];
    date_header[..DATE_HEADER.len()].copy_from_slice(DATE_HEADER);
    date_header[DATE_HEADER.len()..].copy_from_slice(&millis.to_be_bytes());

    let (stamp, day) = amz_stamps(now);
    let service = &params.service;
    let mut input = Wide::new();
    let _ = write!(
        input, "AWS4-HMAC-SHA256-PAYLOAD\n{stamp}\n{day}/{region}/{service}/{SIGNATURE_TERMINATION}\n{prior}\n{}\n{}",
        Hex64::of(&env.sha256(&date_header)?).as_str(),
        Hex64::of(&env.sha256(payload)?).as_str(),
    );
    let mut key = Key32::empty();
    DayKeys::derive(
        Some(keys),
        env,
        credential.secret,
        &day,
        region,
        service,
        &mut key,
    )?;
    let mut mac = Key32::empty();
    env.hmac_sha256(key.as_bytes(), input.as_bytes(), &mut mac)?;
    message(mac.as_bytes(), &date_header, payload, |parts| {
        put(Put::Out(parts))
    })?;
    put(Put::Next(
        chain_state(&Hex64::of(mac.as_bytes()), &expected_fp, params, region)?.as_bytes(),
    ))?;
    Ok(())
}

/// Write the wrapper from parts. Hash the same borrowed slices that
/// go on the wire, including the prelude checksum in the final message checksum.
fn message(
    mac: &[u8; 32],
    date_header: &[u8],
    payload: &[u8],
    put: impl FnOnce(&[&[u8]]) -> Result<(), Full>,
) -> Result<(), Fail> {
    let headers_len = MAC_HEADER.len() + mac.len() + date_header.len();
    // Two lengths and two CRCs, each a big-endian u32.
    let len = payload.len().checked_add(16 + headers_len).ok_or(Full)?;
    let mut prelude = [0u8; 8];
    prelude[..4].copy_from_slice(&u32::try_from(len).map_err(|_| Full)?.to_be_bytes());
    prelude[4..].copy_from_slice(&u32::try_from(headers_len).map_err(|_| Full)?.to_be_bytes());
    let prelude_crc = crc32fast::hash(&prelude).to_be_bytes();
    let mut parts: [&[u8]; 7] = [
        &prelude,
        &prelude_crc,
        MAC_HEADER,
        mac,
        date_header,
        payload,
        &[],
    ];
    let mut crc = crc32fast::Hasher::new();
    for part in &parts[..6] {
        crc.update(part);
    }
    let message_crc = crc.finalize().to_be_bytes();
    parts[6] = &message_crc;
    Ok(put(&parts)?)
}
