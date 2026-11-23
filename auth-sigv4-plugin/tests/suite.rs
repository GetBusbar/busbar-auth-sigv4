// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` plugin through the SDK's auth suite and `migrate` suite (IF §14), on the safe test
//! host: the generic cases (describe, open, close, the entry guard, zeroize) plus these inbound
//! SigV4 cases, on the plugin's own `PLUGIN` and, in CI, its release cdylib through admit
//! (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! These replace the old door tests (`verify_door`, `conformance`, `outbound_clock`). Core issues
//! the credential a verify looks up: the plugin answers `ISSUED_WANTED` with the AccessKeyId and
//! core calls it again with the secret, an empty one for an id core holds none for (an unknown
//! id, a disabled or revoked key). The suite observes each call's raw answer and makes no lookup
//! of its own, so the cases here state the first call's answer; the second call's verdicts are the
//! logic crate's unit tests. The ticketed-read, short buffer and host-slot cases of the old door
//! are gone with the mechanism they tested: core owns the lookup, the buffers and the strip
//! (`D_CARRIER`).

mod signature;

use busbar_auth_sigv4::PLUGIN;
use busbar_plugin_abi::auth::BAD_CREDENTIAL;
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::suites::{self, AuthCase, AuthIn, Expect, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use sha2::{Digest, Sha256};
use signature::sign_v4;

/// The one live credential core issued.
const AKID: &str = "BBAKLIVE0000000000001";
const SECRET: &str = "live/secret+KEY0000000000000000000000000";
/// The request's clock, as SigV4 states it.
const NOW: u64 = 1_440_938_160;
const AMZDATE: &str = "20150830T123600Z";
const DATESTAMP: &str = "20150830";
const PATH: &str = "/model/vendor.model/converse";
const HOST: &str = "svc.us-east-1.amazonaws.com";

fn hash(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

/// A client's signed request: its lines and what it was signed over, owned.
struct Signed {
    method: &'static str,
    query: &'static str,
    body: Vec<u8>,
    authority: &'static str,
    lines: Vec<(String, String)>,
    now_s: u64,
}

impl Signed {
    /// Sign a POST of `body` to [`PATH`] with `secret` as `akid`, declaring `declared` as its
    /// payload hash (the body's own unless a case says otherwise); `host_line` puts the signed
    /// host in a `host` line (HTTP/1.1) or leaves it to the authority (HTTP/2).
    fn new(
        secret: &str,
        akid: &str,
        method: &'static str,
        query: &'static str,
        body: &[u8],
        declared: Option<&str>,
        host_line: bool,
    ) -> Self {
        let payload = declared.map_or_else(|| hash(body), str::to_string);
        let signed_over = vec![
            ("host".to_string(), HOST.to_string()),
            ("x-amz-content-sha256".to_string(), payload.clone()),
            ("x-amz-date".to_string(), AMZDATE.to_string()),
        ];
        let (sig, names) = sign_v4(
            secret,
            "us-east-1",
            "svc",
            method,
            "/model/vendor.model/converse",
            query,
            &signed_over,
            &payload,
            AMZDATE,
            DATESTAMP,
        );
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={akid}/{DATESTAMP}/us-east-1/svc/aws4_request, \
             SignedHeaders={names}, Signature={sig}"
        );
        let mut lines = vec![("authorization".to_string(), auth)];
        for (name, value) in signed_over {
            if name != "host" || host_line {
                lines.push((name, value));
            }
        }
        Signed {
            method,
            query,
            body: body.to_vec(),
            authority: HOST,
            lines,
            now_s: NOW,
        }
    }

    fn live(body: &[u8]) -> Self {
        Self::new(SECRET, AKID, "POST", "", body, None, true)
    }

    fn pairs(&self) -> Vec<Pair<'_>> {
        self.lines
            .iter()
            .map(|(name, value)| Pair {
                name: Str::new(name),
                value: Bytes::new(value.as_bytes()),
            })
            .collect()
    }
}

/// The case for `signed` (its lines in `pairs`).
fn case<'a>(signed: &'a Signed, pairs: &'a [Pair<'a>], expect: Expect<'a>) -> AuthCase<'a> {
    AuthCase {
        req: AuthIn {
            method: signed.method,
            path: PATH,
            query: signed.query,
            authority: signed.authority,
            headers: pairs,
            peer: "203.0.113.9:4000",
            tls_peer_cert: &[],
            body: &signed.body,
            now_s: signed.now_s,
        },
        expect,
    }
}

fn needs() -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    needs.issued("sigv4", AKID, SECRET.as_bytes());
    needs.secret("/credential", format!("AKIDEXAMPLE:{SECRET}").as_bytes());
    needs
}

// The pinned SDK exercises each advertised frame style on the same instance as
// the verify cases. Its synthetic upstream is suite.invalid, so give it a region.
const STREAM_BINDING: &[u8] =
    br#"{"style":"sigv4-eventstream","credential":{"env":"AWS_SIGV4_CREDENTIAL"},"settings":{"service":"svc","region":"us-east-1"}}"#;

/// What one `verify` call answers, which is what the SDK's auth suite observes (it reports the
/// raw answer and makes no lookup: core's lookup and the second call are the kernel's to test). A
/// well-formed signed request asks for the credential core issued under its AccessKeyId, known to
/// core or not; a tampered body and `UNSIGNED-PAYLOAD` are refused before anything is asked for.
/// What the second call decides with the credential in hand (a wrong secret, an unknown or dead
/// id, the 300 s clock window, a query, method or authority that changed after signing) is judged
/// in the logic crate's `inbound_tests.rs`, over the same recipe.
#[test]
fn a_well_formed_request_asks_for_its_credential_and_an_unbound_body_is_refused_first() {
    let live = Signed::live(b"{\"x\":1}");
    let live_pairs = live.pairs();
    let unknown = Signed::new(SECRET, "BBAKUNKNOWN00000000", "POST", "", b"{}", None, true);
    let unknown_pairs = unknown.pairs();
    let get = Signed::new(SECRET, AKID, "GET", "a=1&b=2", b"", None, true);
    let get_pairs = get.pairs();
    let h2 = Signed::new(SECRET, AKID, "POST", "", b"{}", None, false);
    let h2_pairs = h2.pairs();
    let tampered = {
        let mut t = Signed::live(b"{\"max_tokens\":16}");
        t.body = b"{\"max_tokens\":999999}".to_vec();
        t
    };
    let tampered_pairs = tampered.pairs();
    let unsigned = Signed::new(
        SECRET,
        AKID,
        "POST",
        "",
        b"{}",
        Some("UNSIGNED-PAYLOAD"),
        true,
    );
    let unsigned_pairs = unsigned.pairs();
    let cases = [
        case(&live, &live_pairs, Expect::IssuedWanted(AKID)),
        case(
            &unknown,
            &unknown_pairs,
            Expect::IssuedWanted("BBAKUNKNOWN00000000"),
        ),
        case(&get, &get_pairs, Expect::IssuedWanted(AKID)),
        case(&h2, &h2_pairs, Expect::IssuedWanted(AKID)),
        case(&tampered, &tampered_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&unsigned, &unsigned_pairs, Expect::Rejected(BAD_CREDENTIAL)),
    ];
    suites::auth(&PLUGIN, STREAM_BINDING, needs(), &cases);
}

/// A credential that is not SigV4 is not this plugin's: a Bearer, another scheme and no
/// `authorization` line at all pass to the next module without a lookup.
#[test]
fn another_scheme_is_not_mine() {
    let bearer = Signed {
        lines: vec![("authorization".into(), "Bearer tok".into())],
        ..Signed::live(b"")
    };
    let basic = Signed {
        lines: vec![("authorization".into(), "Basic dXNlcjpwYXNz".into())],
        ..Signed::live(b"")
    };
    let none = Signed {
        lines: Vec::new(),
        ..Signed::live(b"")
    };
    let (bearer_pairs, basic_pairs, none_pairs) = (bearer.pairs(), basic.pairs(), none.pairs());
    let cases = [
        case(&bearer, &bearer_pairs, Expect::NotMine),
        case(&basic, &basic_pairs, Expect::NotMine),
        case(&none, &none_pairs, Expect::NotMine),
    ];
    suites::auth(&PLUGIN, STREAM_BINDING, needs(), &cases);
}

/// An outbound binding opens through the same suite: describe, open and close over its config,
/// with the credential a secret position custody resolves.
#[test]
fn an_outbound_binding_opens() {
    suites::migrate(
        &PLUGIN,
        br#"{"style":"sigv4","credential":{"env":"AWS_SIGV4_CREDENTIAL"},"settings":{"service":"svc","region":"us-east-1"}}"#,
        needs(),
        MigrateExpect::Settled { config: None, core_cfg: &[] },
    );
}

/// The 1.5.5 key `region_unread` is dropped on `open` and the canonical config is handed back;
/// the canonical config is a fixed point.
#[test]
fn the_legacy_region_unread_is_dropped_on_open() {
    let canonical: &[u8] =
        br#"{"style":"sigv4","settings":{"service":"svc","region":"us-east-1"}}"#;
    suites::migrate(
        &PLUGIN,
        br#"{"style":"sigv4","settings":{"service":"svc","region":"us-east-1","region_unread":"w"}}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(canonical),
            core_cfg: &[],
        },
    );
    suites::migrate(
        &PLUGIN,
        canonical,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

#[test]
fn settling_a_stream_binding_preserves_its_style_and_credential_reference() {
    suites::migrate(
        &PLUGIN,
        br#"{"style":"sigv4-eventstream","credential":{"env":"AWS_SIGV4_CREDENTIAL"},"settings":{"service":"svc","region":"us-east-1","region_unread":"w"}}"#,
        needs(),
        MigrateExpect::Settled { config: Some(STREAM_BINDING), core_cfg: &[] },
    );
}

/// A config in no shape this plugin knows is refused `R_CONFIG`.
#[test]
fn a_config_in_no_known_shape_is_refused() {
    for bag in [
        &br#"[1]"#[..],
        b"null",
        b"{ not json",
        br#"{"regoin":"us-east-1"}"#,
        br#"{"style":"sigv4","settings":{"region":"us-east-1"}}"#,
        br#"{"style":"sigv4","settings":{"service":"s3","token_url":"https://idp.example/token"}}"#,
        br#"{"style":"bearer","settings":{}}"#,
        br#"{"style":"sigv4","settings":{"service":"s3","region":"r","regoin":"x"}}"#,
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Refused(busbar_plugin_abi::fail::refused::R_CONFIG),
        );
    }
}

/// The number of the auth describe item `D_CRED_HEADER`, retired in E01 phase 2 for `D_CARRIER`
/// (docs/plugin-interface-1.6-growth.md, "Retired in phase 2 (auth)"); the number stays reserved, the name leaves.
const RETIRED_D_CRED_HEADER: u16 = 0x0180;

/// E01 (1.6 names): the image states its credential carriers as `D_CARRIER` only, never the retired
/// `D_CRED_HEADER`. The loader reads the carriers' header fields as the instance's cred headers, so core's strip
/// set and verdict cache key are unchanged.
#[test]
fn the_image_states_its_carriers_as_d_carrier_only() {
    let harness = busbar_plugin_test::suites::harness::Harness::admit(&PLUGIN, needs())
        .expect("the image is admitted");
    let port = harness
        .open_auth("sigv4", b"{}")
        .unwrap_or_else(|e| panic!("open refused the settings: {e:?}"));
    let stated: Vec<(String, String, Option<String>, bool)> = port
        .carriers()
        .iter()
        .map(|c| {
            (
                format!("{:?}", c.place),
                c.field.to_string(),
                c.scheme.as_deref().map(str::to_owned),
                c.proof,
            )
        })
        .collect();
    let expected: &[(&str, Option<&str>)] = &[
        ("authorization", Some("AWS4-HMAC-SHA256")),
        ("x-amz-security-token", None),
    ];
    assert_eq!(
        stated,
        expected
            .iter()
            .map(|(field, scheme)| (
                "Header".to_owned(),
                (*field).to_owned(),
                scheme.map(str::to_owned),
                false
            ))
            .collect::<Vec<_>>(),
        "D_CARRIER: one header carrier per credential line, no proof flag"
    );
    // The cred headers come from the D_CARRIER fields alone.
    let cred: Vec<&str> = port.cred_headers().iter().map(|h| &**h).collect();
    assert_eq!(
        cred,
        expected.iter().map(|(field, _)| *field).collect::<Vec<_>>(),
        "the cred headers are exactly the carrier fields, once each"
    );
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("the admitted image's describe");
    assert!(
        described
            .items
            .iter()
            .all(|(tag, _)| *tag != RETIRED_D_CRED_HEADER),
        "the describe states no retired D_CRED_HEADER item"
    );
}
