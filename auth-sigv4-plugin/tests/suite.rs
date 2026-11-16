// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `sigv4` plugin through the SDK's auth suite and `migrate` suite (IF §14), on the safe test
//! host: the generic cases (describe, open, close, the entry guard, zeroize) plus these inbound
//! SigV4 cases, on the plugin's own `PLUGIN` and, in CI, its release cdylib through admit
//! (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! These replace the old door tests (`verify_door`, `conformance`, `outbound_clock`). Core issues
//! the credential a verify looks up (`FakeNeeds::issued`, kind `sigv4`): the plugin answers
//! `ISSUED_WANTED` with the AccessKeyId and is called again with the secret, an empty one for an
//! id core holds none for (an unknown id, a disabled or revoked key). The ticketed-read, short
//! buffer and host-slot cases of the old door are gone with the mechanism they tested: core owns
//! the lookup, the buffers and the strip (`D_CRED_HEADER`).

mod signature;

use busbar_auth_sigv4::PLUGIN;
use busbar_plugin_abi::auth::BAD_CREDENTIAL;
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::suites::{self, AuthCase, AuthIn, Expect, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use sha2::{Digest, Sha256};
use signature::sign_v4;

/// The one live credential core issued, and a dead one it holds no secret for.
const AKID: &str = "BBAKLIVE0000000000001";
const SECRET: &str = "live/secret+KEY0000000000000000000000000";
const DEAD_AKID: &str = "BBAKDEAD0000000000002";
const DEAD_SECRET: &str = "dead/secret+KEY0000000000000000000000000";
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
    needs
}

/// A request signed with the live secret identifies its AccessKeyId, and nothing else admits: a
/// wrong signature, a tampered body, an unknown or dead id, `UNSIGNED-PAYLOAD`, and a clock
/// outside the 300 s window in either direction.
#[test]
fn the_live_credential_admits_and_nothing_else_does() {
    let live = Signed::live(b"{\"x\":1}");
    let live_pairs = live.pairs();
    let wrong = Signed::new("wrong/secret", AKID, "POST", "", b"{}", None, true);
    let wrong_pairs = wrong.pairs();
    let tampered = {
        let mut t = Signed::live(b"{\"max_tokens\":16}");
        t.body = b"{\"max_tokens\":999999}".to_vec();
        t
    };
    let tampered_pairs = tampered.pairs();
    let unknown = Signed::new(SECRET, "BBAKUNKNOWN00000000", "POST", "", b"{}", None, true);
    let unknown_pairs = unknown.pairs();
    let dead = Signed::new(DEAD_SECRET, DEAD_AKID, "POST", "", b"{}", None, true);
    let dead_pairs = dead.pairs();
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
    let edge = |seconds: i64| {
        let mut s = Signed::live(b"{}");
        s.now_s = NOW.checked_add_signed(seconds).expect("in range");
        s
    };
    let (late, early, edge_late, edge_early) = (edge(301), edge(-301), edge(300), edge(-300));
    let (late_pairs, early_pairs) = (late.pairs(), early.pairs());
    let (edge_late_pairs, edge_early_pairs) = (edge_late.pairs(), edge_early.pairs());
    let cases = [
        case(&live, &live_pairs, Expect::Subject(AKID)),
        case(&wrong, &wrong_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&tampered, &tampered_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&unknown, &unknown_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&dead, &dead_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&unsigned, &unsigned_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&late, &late_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&early, &early_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&edge_late, &edge_late_pairs, Expect::Subject(AKID)),
        case(&edge_early, &edge_early_pairs, Expect::Subject(AKID)),
    ];
    suites::auth(&PLUGIN, b"{}", needs(), &cases);
}

/// The signed query and method are the request's own: a GET with a query is admitted, and a query
/// or method that changed after signing is not. An HTTP/2 request has no `host` line: the signed
/// host is its authority.
#[test]
fn the_signed_request_is_the_requests_own() {
    let get = Signed::new(SECRET, AKID, "GET", "a=1&b=2", b"", None, true);
    let get_pairs = get.pairs();
    let mut requery = Signed::new(SECRET, AKID, "GET", "a=1&b=2", b"", None, true);
    requery.query = "a=1&b=3";
    let requery_pairs = requery.pairs();
    let mut remethod = Signed::new(SECRET, AKID, "GET", "", b"", None, true);
    remethod.method = "PUT";
    let remethod_pairs = remethod.pairs();
    let h2 = Signed::new(SECRET, AKID, "POST", "", b"{}", None, false);
    let h2_pairs = h2.pairs();
    let mut other_authority = Signed::new(SECRET, AKID, "POST", "", b"{}", None, false);
    other_authority.authority = "other.example";
    let other_pairs = other_authority.pairs();
    let cases = [
        case(&get, &get_pairs, Expect::Subject(AKID)),
        case(&requery, &requery_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&remethod, &remethod_pairs, Expect::Rejected(BAD_CREDENTIAL)),
        case(&h2, &h2_pairs, Expect::Subject(AKID)),
        case(
            &other_authority,
            &other_pairs,
            Expect::Rejected(BAD_CREDENTIAL),
        ),
    ];
    suites::auth(&PLUGIN, b"{}", needs(), &cases);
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
    suites::auth(&PLUGIN, b"{}", needs(), &cases);
}

/// An outbound binding opens through the same suite: describe, open and close over its config,
/// with the credential a secret position custody resolves.
#[test]
fn an_outbound_binding_opens() {
    let mut needs = FakeNeeds::new();
    needs.secret("/credential", format!("AKIDEXAMPLE:{SECRET}").as_bytes());
    suites::auth(
        &PLUGIN,
        br#"{"style":"sigv4","credential":{"env":"AWS_SIGV4_CREDENTIAL"},"settings":{"service":"bedrock","region":"us-east-1"}}"#,
        needs,
        &[],
    );
}

/// The provider keys core forwards are dropped on `open` and the canonical config is handed back;
/// the canonical config is a fixed point.
#[test]
fn the_forwarded_provider_keys_are_dropped_on_open() {
    let canonical: &[u8] =
        br#"{"style":"sigv4","settings":{"service":"bedrock","region":"us-east-1"}}"#;
    suites::migrate(
        &PLUGIN,
        br#"{"style":"sigv4","settings":{"service":"bedrock","region":"us-east-1","token_url":"https://idp.example/token","scope":"s","subject":"u"}}"#,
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

/// A config in no shape this plugin knows is refused `R_CONFIG`.
#[test]
fn a_config_in_no_known_shape_is_refused() {
    for bag in [
        &br#"[1]"#[..],
        b"null",
        b"{ not json",
        br#"{"regoin":"us-east-1"}"#,
        br#"{"style":"sigv4","settings":{"region":"us-east-1"}}"#,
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
