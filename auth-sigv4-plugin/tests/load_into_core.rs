// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin-SIDE admission test for the SigV4 plugin: core's published `busbar` (`BUSBAR_BIN`) is
//! pointed at a plugins directory holding only this plugin's real `busbar-plugin-pack` archive and a
//! minimal configuration, and `busbar --list-plugins` must admit it: ready, `kind: auth`, with the
//! name and alias this plugin states.
//! The local archive is signed by a test publisher whose fresh public key is authorized only for
//! this plugin. Untrusted admission stays disabled; the reserved `busbar` publisher requires a
//! release seal from the real release pipeline, which this local build cannot produce.
//!
//! This is core's own admission, store-free: `--validate` and a full boot also require a store
//! plugin (core's published binary links none), and a plugin relies only on core, so they are not
//! used here. The full-boot both-ways flow (mint an AWS credential, verify inbound SigV4, sign
//! outbound) belongs to the QA integration suite (GetBusbar/busbar #217).
#![cfg(unix)]

use std::process::Command;

#[path = "support/subject.rs"]
mod subject;
use subject::busbar_exe;

/// Core's published `busbar-plugin-pack` (`BUSBAR_PLUGIN_PACK_BIN`), exported by plugin CI. Unset is a
/// FAILURE, never a skip.
fn pack_exe() -> std::path::PathBuf {
    let path = std::path::PathBuf::from(std::env::var_os("BUSBAR_PLUGIN_PACK_BIN").expect(
        "BUSBAR_PLUGIN_PACK_BIN is unset: plugin CI exports core's busbar-plugin-pack at .busbar-ref",
    ));
    assert!(
        path.is_absolute() && path.is_file(),
        "BUSBAR_PLUGIN_PACK_BIN must name the existing absolute busbar-plugin-pack"
    );
    path
}

/// THE plugin-side proof: core's own `--list-plugins` admits the real archive of this plugin.
#[test]
fn sigv4_plugin_is_admitted_by_core() {
    let exe = busbar_exe();
    let lib = std::path::PathBuf::from(
        std::env::var_os("BUSBAR_PLUGIN_CDYLIB")
            .expect("BUSBAR_PLUGIN_CDYLIB names this plugin's built cdylib (plugin CI exports it)"),
    );
    let work = std::env::temp_dir().join(format!(
        "busbar-sigv4-admit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&work).expect("exclusively create the fixture directory");
    let plugins_dir = work.join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let keys = Command::new(pack_exe())
        .arg("keygen")
        .output()
        .expect("generate the fixture publisher's keypair");
    assert!(keys.status.success(), "fixture key generation must succeed");
    // Capture both halves without logging the private key or inheriting a release signing key.
    let keys = String::from_utf8(keys.stdout).expect("keygen emits hex keys as UTF-8");
    let private_key = keys
        .lines()
        .find_map(|line| line.strip_prefix("private (BUSBAR_SIGN_KEY, keep secret): "))
        .expect("keygen emits the signing seed");
    let public_key = keys
        .lines()
        .find_map(|line| {
            line.strip_prefix("public  (publishers allowlist / BUSBAR_RELEASE_PUBKEY): ")
        })
        .expect("keygen emits the verification key");
    let status = Command::new(pack_exe())
        .args(["pack", "--lib"])
        .arg(&lib)
        .args([
            "--name",
            "busbar-auth-sigv4",
            "--alias",
            "sigv4",
            "--kind",
            "auth",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--publisher",
            "busbar-plugin-ci",
            "--description",
            "sigv4 plugin-side admission test",
            "--out",
        ])
        .arg(plugins_dir.join("busbar-auth-sigv4.tar.gz"))
        .env("BUSBAR_SIGN_KEY", private_key)
        .status()
        .expect("run busbar-plugin-pack");
    assert!(status.success(), "packing the plugin must succeed");
    // core reads the providers catalog beside the config; an empty one is a valid catalog.
    std::fs::write(work.join("providers.yaml"), "{}\n").unwrap();
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "store: {{ module: memory }}\nplugins:\n  enabled: true\n  dir: {}\n  trust:\n    allow_untrusted: false\n    publishers:\n      - name: busbar-plugin-ci\n        plugins: [busbar-auth-sigv4]\n        keys:\n          - public_key: '{public_key}'\n",
            plugins_dir.display()
        ),
    )
    .unwrap();

    let output = Command::new(&exe)
        .arg("--list-plugins")
        .env("BUSBAR_CONFIG", &config)
        .env("BUSBAR_STATE_FILE", "")
        .output()
        .expect("run busbar --list-plugins");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let _ = std::fs::remove_dir_all(&work);
    assert!(output.status.success(), "busbar --list-plugins: {said}");
    let row = said
        .lines()
        .find(|line| line.contains("busbar-auth-sigv4.tar.gz"))
        .unwrap_or_else(|| panic!("the archive is listed: {said}"));
    let columns: Vec<&str> = row.split_whitespace().collect();
    assert!(
        columns.contains(&"busbar-auth-sigv4")
            && columns.contains(&"sigv4")
            && columns.contains(&"auth"),
        "core reads the plugin's name, alias and kind: {row}"
    );
    assert!(
        columns.contains(&"ready"),
        "core admits the plugin (status ready): {row}"
    );
}
