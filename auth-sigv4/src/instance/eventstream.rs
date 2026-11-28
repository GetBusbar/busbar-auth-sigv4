// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! AWS event-stream signing. Core owns the prior signature for one attempt. If the
//! head inferred the region (from its URL or `region_default`), the state also carries it,
//! since the frame request carries no URL. Neither form contains a signing key.

use std::fmt::Write as _;

use busbar_plugin_sdk::auth;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::records::{record_size, tag, FactRec, Full, Records, Reply, Writer};

use super::invalid;
use crate::crypto::{Env, Key32};
use crate::recipe::derive_day_key;
use crate::settings_style::scope_shaped;
use crate::signing::{is_region_code, CredentialView, SigV4Params};
use crate::sigv4::{amz_stamps, Hex64, SIGNATURE_TERMINATION};
use crate::text::Wide;

pub(super) const MARKER: &str = "STREAMING-AWS4-HMAC-SHA256-EVENTS";
const SIGNATURE_HEX_LEN: usize = 64;
const BAD_CHAIN: &str = "sigv4-eventstream: invalid signature chain state";
const BAD_FRAME: &str = "sigv4-eventstream: invalid frame records";

pub(super) fn put_chain(
    reply: &mut Reply,
    tag: u16,
    signature: &Hex64,
    params: &SigV4Params,
    region: &str,
) -> Result<(), Fail> {
    let suffix = if params.region.is_none() { region } else { "" };
    // An inferred region is a DNS label (at most 63) or `region_default` (at most 64, the
    // `settings_style::scope_shaped` bound the settings were checked against).
    if suffix.len() > 64 {
        return Err(invalid(BAD_CHAIN));
    }
    Ok(reply.put_parts(tag, &[signature.as_str().as_bytes(), suffix.as_bytes()])?)
}

struct Frame<'a> {
    chain: &'a [u8],
    payload: &'a [u8],
    now: u64,
}

impl<'a> Frame<'a> {
    fn parse(bytes: &'a [u8]) -> Result<Self, Fail> {
        let (mut last, mut chain, mut payload, mut now) = (None, None, None, None);
        for rec in Records::new(bytes) {
            let rec = rec?;
            match rec.tag {
                auth::tag::FR_HEAD if last.is_none() => {
                    let head = rec.pod::<auth::FrameRec>()?;
                    if head.flags & !auth::FRAME_LAST != 0 || head._r != 0 {
                        return Err(invalid(BAD_FRAME));
                    }
                    last = Some(head.flags == auth::FRAME_LAST);
                }
                auth::tag::FR_CHAIN if chain.is_none() => chain = Some(rec.body),
                auth::tag::FR_PAYLOAD if payload.is_none() => payload = Some(rec.body),
                tag::FACT => {
                    let fact = rec.pod::<FactRec>()?;
                    if fact.key == auth::F_NOW_S && now.replace(fact.value).is_some() {
                        return Err(invalid(BAD_FRAME));
                    }
                }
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
    bytes: &[u8],
) -> Result<Reply, Fail> {
    let Frame {
        chain,
        payload,
        now,
    } = Frame::parse(bytes)?;
    let (prior, suffix) = chain
        .split_at_checked(SIGNATURE_HEX_LEN)
        .ok_or_else(|| invalid(BAD_CHAIN))?;
    if !prior.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(invalid(BAD_CHAIN));
    }
    let prior = std::str::from_utf8(prior).map_err(|_| invalid(BAD_CHAIN))?;
    let suffix = std::str::from_utf8(suffix).map_err(|_| invalid(BAD_CHAIN))?;
    let region = match params.region.as_deref() {
        Some(region) if suffix.is_empty() => region,
        // `scope_shaped` bounds the suffix as `put_chain` and the settings do (1 to 64).
        None if scope_shaped(suffix)
            && (is_region_code(suffix)
                || !params.region_after.is_empty()
                || params.region_default.is_some()) =>
        {
            suffix
        }
        _ => return Err(invalid(BAD_CHAIN)),
    };
    let millis = i64::try_from(now)
        .ok()
        .and_then(|s| s.checked_mul(1000))
        .ok_or_else(|| invalid("sigv4-eventstream: timestamp exceeds the event-stream range"))?;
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
    derive_day_key(env, credential.secret, &day, region, service, &mut key)?;
    let mut mac = Key32::empty();
    env.hmac_sha256(key.as_bytes(), input.as_bytes(), &mut mac)?;
    let mut reply = message(mac.as_bytes(), &date_header, payload, chain.len())?;
    put_chain(
        &mut reply,
        auth::tag::FR_CHAIN_NEXT,
        &Hex64::of(mac.as_bytes()),
        params,
        region,
    )?;
    Ok(reply)
}

/// Write the wrapper directly to the reply. Hash the same borrowed slices that
/// go on the wire, including the prelude checksum in the final message checksum.
fn message(
    mac: &[u8; 32],
    date_header: &[u8],
    payload: &[u8],
    chain_len: usize,
) -> Result<Reply, Fail> {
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
    let capacity = record_size(len)
        .and_then(|size| size.checked_add(record_size(chain_len)?))
        .ok_or(Full)?;
    let mut reply = Reply::with_capacity(capacity);
    reply.put_parts(auth::tag::FR_OUT, &parts)?;
    Ok(reply)
}
