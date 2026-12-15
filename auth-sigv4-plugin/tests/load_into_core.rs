// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin-SIDE admission test for the SigV4 plugin: core's published test-harness build is
//! pointed at a plugins directory holding only this plugin's release-sealed `busbar-plugin-pack` archive and a
//! minimal configuration, and `busbar --list-plugins` must admit it: ready, `kind: auth`, with the
//! name and alias this plugin states.
//!
//! This is core's own admission, store-free: `--validate` and a full boot also require a store
//! plugin (core's published binary links none), and a plugin relies only on core, so they are not
//! used here. The full-boot both-ways flow (mint an AWS credential, verify inbound SigV4, sign
//! outbound) belongs to the QA integration suite (GetBusbar/busbar #217).
#![cfg(unix)]

use std::path::Path;
use std::process::Command;

#[path = "support/admission_host.rs"]
mod admission_host;
#[path = "support/release_seal.rs"]
mod release_seal;
use admission_host::sha256;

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
    struct Cleanup<'a>(&'a Path);
    impl Drop for Cleanup<'_> {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0);
        }
    }
    let _cleanup = Cleanup(&work);
    let exe = admission_host::executable(&work);
    let plugins_dir = work.join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let packer = pack_exe();
    let archive = plugins_dir.join("busbar-auth-sigv4.tar.gz");
    let status = Command::new(&packer)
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
            "busbar",
            "--description",
            "sigv4 plugin-side admission test",
            "--out",
        ])
        .arg(&archive)
        .arg("--allow-unsigned")
        .env_remove("BUSBAR_SIGN_KEY")
        .status()
        .expect("run busbar-plugin-pack");
    assert!(status.success(), "packing the plugin must succeed");
    let root_public = release_seal::seal(&packer, &archive, &work);
    // core reads the providers catalog beside the config; an empty one is a valid catalog.
    std::fs::write(work.join("providers.yaml"), "{}\n").unwrap();
    // A native Store bootstrap dependency loads only when the operator's base `plugins.fetch` entry carries
    // the exact SHA-256 of the admitted archive (a real operator pins the signed artifact it installed).
    let archive_sha256 = {
        let mut h = sha256::Sha256::new();
        h.update(&std::fs::read(&archive).expect("read the sealed archive"));
        hex::encode(h.finalize())
    };
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "config_version: 1\nstore: {{ module: memory }}\nplugins:\n  enabled: true\n  dir: {}\n  trust:\n    allow_untrusted: false\n  fetch:\n    - url: https://fixtures.example/busbar-auth-sigv4.tar.gz\n      sha256: \"{archive_sha256}\"\n",
            plugins_dir.display()
        ),
    )
    .unwrap();

    let output = Command::new(&exe)
        .arg("--list-plugins")
        .env("BUSBAR_CONFIG", &config)
        .env("BUSBAR_STATE_FILE", "")
        .env("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY", root_public)
        .output()
        .expect("run busbar --list-plugins");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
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
