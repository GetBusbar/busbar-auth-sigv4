// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Exercises SigV4 auth operations through the linked door, driven by the safe test host
//! (`busbar_plugin_test`): no `unsafe`, no raw frame, no hand-built door.
//!
//! The cases of the former raw-ABI suite that need a safe-test-host row that does not exist yet
//! (a `NamedValue` list, lifecycle-slot calls, ticketed calls, a recording envelope sink, a
//! restated door) are not here; the row each one waits on is in the handoff of the commit that
//! moved this file onto the host.

mod signature;

use busbar_contract::abi::auth::{slot, FieldsIn, OpenOutboundIn, MODE_OWN, POINT_HEAD_BODY};
use busbar_contract::abi::mechanism::call::{Outcome, BLOB_JSON, BLOB_OCTETS};
use busbar_plugin_test::{rendering_of, Auth, Called, Host, Image, Loans, Opened};

/// The request's clock and the path signed: AWS's example timestamp.
const NOW: u64 = 1_440_938_160;
const PATH: &str = "/model/m/converse";
const SIGV4_SETTINGS: &str = r#"{"service":"svc","region":"us-east-1"}"#;

/// A host that serves no service: the dispatcher a `fields` call needs and nothing more.
fn host() -> Host {
    Host::new(busbar_contract::services::test_caller_binding())
}

/// The linked door, opened on `host`.
fn open(host: &Host) -> Opened<Auth> {
    host.open(
        Image::<Auth>::linked(busbar_auth_sigv4::door),
        "conformance",
        b"{}",
    )
    .unwrap_or_else(|e| panic!("the linked door opens: {e:?}"))
}

fn err(e: Option<&[u8]>) -> String {
    e.map(|e| String::from_utf8_lossy(e).replace('\n', " | "))
        .unwrap_or_default()
}

fn open_outbound(
    p: &mut Opened<Auth>,
    style: &str,
    credential: Option<&str>,
    settings: &str,
) -> (String, u64) {
    let mut i = Loans::<OpenOutboundIn>::new();
    i.style(style).settings(settings, BLOB_JSON);
    if let Some(credential) = credential {
        i.credential(credential, BLOB_OCTETS);
    }
    match p.call::<{ slot::OPEN_OUTBOUND }>(i) {
        Called::Ready(a) => (
            format!("open_outbound {style} {:?} {}", a.outcome(), err(a.error())),
            a.get(|o| o.handle),
        ),
        Called::Pending(pending) => {
            pending.leak_loans();
            panic!("open_outbound never answers SHORT");
        }
    }
}

/// A `fields` call the host lends no authority cannot be signed: FAILED, and the failure says why
/// (a refusal with an empty reason leaves the operator nothing to act on).
#[test]
fn a_fields_call_without_an_authority_fails_with_its_reason() {
    let host = host();
    let mut p = open(&host);
    let (_, h) = open_outbound(&mut p, "sigv4", Some("AKIDEXAMPLE:SECRET"), SIGV4_SETTINGS);
    let mut i = Loans::<FieldsIn>::new();
    i.handle(h).mode(MODE_OWN).point(POINT_HEAD_BODY);
    i.request(|r| {
        r.method("POST")
            .authority("")
            .canonical_path(PATH)
            .timestamp(NOW);
    });
    i.field_buf(1024);
    i.fields(4);
    match p.call::<{ slot::FIELDS }>(i) {
        Called::Ready(a) => {
            assert_eq!(a.outcome(), Outcome::Failed);
            assert_eq!(
                err(a.error()),
                "sigv4 cannot sign: the host lent no authority"
            );
        }
        Called::Pending(pending) => {
            pending.leak_loans();
            panic!("fields answered SHORT with room for the whole answer");
        }
    };
}

#[test]
fn declared_needs_and_requested_profile_match_the_real_product() {
    let declares: serde_json::Value =
        serde_json::from_str(include_str!("../../auth-sigv4/declares.json")).unwrap();
    assert!(declares
        .get("needs")
        .is_none_or(|needs| needs.as_array().unwrap().is_empty()));
    let statement = rendering_of(busbar_auth_sigv4::door).unwrap();
    assert!(busbar_contract::abi::mechanism::rendering::read(&statement)
        .unwrap()
        .needs
        .is_empty());
    assert!(
        !(cfg!(debug_assertions) && std::env::var_os("BUSBAR_EXPECT_RELEASE").is_some()),
        "BUSBAR_EXPECT_RELEASE requires --release"
    );
}
