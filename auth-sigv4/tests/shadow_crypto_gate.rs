// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compiles both crates' `build.rs` and runs each on fixture workspaces the crypto gate must refuse or accept.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const LOGIC: &str = "logic";
const PLUGIN: &str = "plugin";

const SCRIPTS: [(&str, &str); 2] = [
    (LOGIC, concat!(env!("CARGO_MANIFEST_DIR"), "/build.rs")),
    (
        PLUGIN,
        concat!(env!("CARGO_MANIFEST_DIR"), "-plugin/build.rs"),
    ),
];

const CLEAN_LOCK: &str = r#"version = 4

[[package]]
name = "fixture"
version = "0.1.0"
"#;

const RING_LOCK: &str = r#"version = 4

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = [
 "ring",
]

[[package]]
name = "ring"
version = "0.17.0"
"#;

const HELPER_RING_LOCK: &str = r#"version = 4

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = [
 "helper",
]

[[package]]
name = "helper"
version = "0.1.0"
dependencies = [
 "ring",
]

[[package]]
name = "ring"
version = "0.17.0"
"#;

/// `foo` 1.0.0 reaches `ring` and `foo` 2.0.0 does not; OWN and HELPER are the versions the two members take.
const TWO_FOOS_LOCK: &str = r#"version = 4

[[package]]
name = "fixture"
version = "0.1.0"
dependencies = [
 "foo OWN",
 "helper",
]

[[package]]
name = "foo"
version = "1.0.0"
dependencies = [
 "ring",
]

[[package]]
name = "foo"
version = "2.0.0"

[[package]]
name = "helper"
version = "0.1.0"
dependencies = [
 "foo HELPER",
]

[[package]]
name = "ring"
version = "0.17.0"
"#;

const HELPER_DEP: &str = "[dependencies]\nhelper = { path = \"../helper\" }\n";

/// A workspace of two members: `fixture`, which the gate runs on, and `helper`.
struct Fixture<'a> {
    /// Root-level keys, written above `[package]`.
    root_keys: &'a str,
    manifest: &'a str,
    helper_manifest: &'a str,
    lock: &'a str,
    sources: &'a [(&'a str, &'a str)],
}

impl Default for Fixture<'_> {
    fn default() -> Self {
        Self {
            root_keys: "",
            manifest: "",
            helper_manifest: "",
            lock: CLEAN_LOCK,
            sources: &[("lib.rs", "")],
        }
    }
}

/// One compiled build script and the directory its fixtures are written under.
struct Gate {
    script: &'static str,
    bin: PathBuf,
    root: PathBuf,
}

fn gates(test: &str) -> Vec<Gate> {
    SCRIPTS
        .iter()
        .map(|&(script, source)| Gate::compile(test, script, source))
        .collect()
}

fn write(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().expect("a fixture directory")).expect("fixture directory");
    fs::write(path, text).expect("fixture file");
}

impl Gate {
    fn compile(test: &str, script: &'static str, source: &str) -> Self {
        let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("shadow-crypto-gate-{test}-{script}"));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).expect("fixture root");
        let bin = root.join(format!("gate{}", std::env::consts::EXE_SUFFIX));
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        let built = Command::new(rustc)
            .args(["--edition", "2021", "-o"])
            .arg(&bin)
            .arg(source)
            .output()
            .expect("rustc runs");
        assert!(
            built.status.success(),
            "{source} compiles:\n{}",
            String::from_utf8_lossy(&built.stderr)
        );
        Self { script, bin, root }
    }

    /// The gate's refusal of the fixture, or `None` when it accepts it.
    fn refusal(&self, case: &str, fixture: &Fixture<'_>) -> Option<String> {
        let workspace = self.root.join(case);
        let package = workspace.join("fixture");
        write(
            &workspace.join("Cargo.toml"),
            "[workspace]\nmembers = [\"fixture\", \"helper\"]\n",
        );
        write(&workspace.join("Cargo.lock"), fixture.lock);
        write(
            &package.join("Cargo.toml"),
            &format!(
                "{}[package]\nname = \"fixture\"\n{}",
                fixture.root_keys, fixture.manifest
            ),
        );
        write(
            &workspace.join("helper/Cargo.toml"),
            &format!("[package]\nname = \"helper\"\n{}", fixture.helper_manifest),
        );
        for (name, text) in fixture.sources {
            write(&package.join("src").join(name), text);
        }
        let out = Command::new(&self.bin)
            .env("CARGO_MANIFEST_DIR", &package)
            .env("CARGO_PKG_NAME", "fixture")
            .env("TARGET", "fixture-target")
            .env_remove("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV")
            .output()
            .expect("the gate runs");
        if out.status.success() {
            return None;
        }
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            stderr.contains("ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE"),
            "{} / {case}: the gate failed for another reason:\n{stderr}",
            self.script
        );
        Some(stderr)
    }

    fn refuses(&self, case: &str, fixture: &Fixture<'_>, why: &str) {
        let refusal = self
            .refusal(case, fixture)
            .unwrap_or_else(|| panic!("{} / {case}: the gate accepted it", self.script));
        assert!(
            refusal.contains(why),
            "{} / {case}: expected `{why}` in:\n{refusal}",
            self.script
        );
    }

    fn accepts(&self, case: &str, fixture: &Fixture<'_>) {
        if let Some(refusal) = self.refusal(case, fixture) {
            panic!("{} / {case}: the gate refused it:\n{refusal}", self.script);
        }
    }

    fn refuses_lib(&self, case: &str, lib: &str, line: usize) {
        let fixture = Fixture {
            sources: &[("lib.rs", lib)],
            ..Fixture::default()
        };
        self.refuses(
            case,
            &fixture,
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto reference 'ring' at ",
        );
        self.refuses(case, &fixture, &format!("lib.rs:{line}\n"));
    }

    fn accepts_lib(&self, case: &str, lib: &str) {
        self.accepts(
            case,
            &Fixture {
                sources: &[("lib.rs", lib)],
                ..Fixture::default()
            },
        );
    }
}

#[test]
fn a_rename_on_a_continuation_line_is_resolved() {
    let rename = "[dependencies]\nfoo = { version = \"0.17\", features = [\n    \"std\"\n], package = \"ring\" }\n";
    let helper_rename = Fixture {
        manifest: HELPER_DEP,
        helper_manifest: rename,
        lock: HELPER_RING_LOCK,
        ..Fixture::default()
    };
    for gate in gates("continuation") {
        gate.refuses(
            "own",
            &Fixture {
                manifest: rename,
                lock: RING_LOCK,
                ..Fixture::default()
            },
            "banned crate 'ring' declared directly in",
        );
        gate.refuses(
            "helper",
            &helper_rename,
            "banned crate 'ring' reachable via fixture -> helper -> ring",
        );
    }
}

#[test]
fn a_lock_edge_the_manifest_parser_cannot_name_is_kept() {
    let fixture = Fixture {
        manifest: "[dependencies]\nfoo = { version = \"0.17\", package = \"\\u0072ing\" }\n",
        lock: RING_LOCK,
        ..Fixture::default()
    };
    for gate in gates("unnamed-edge") {
        gate.refuses("escaped", &fixture, "banned crate 'ring'");
    }
}

#[test]
fn a_bracket_inside_a_string_does_not_join_later_entries() {
    let fixture = Fixture {
        manifest: "description = \"\"\"\nan \"open\" [ bracket { # here\n\"\"\"\nhomepage = 'a[b'\n\n[dependencies]\nring = \"0.17\"\n",
        lock: RING_LOCK,
        ..Fixture::default()
    };
    for gate in gates("string-bracket") {
        gate.refuses(
            "description",
            &fixture,
            "banned crate 'ring' declared directly in",
        );
    }
}

#[test]
fn a_dependency_table_is_read_in_every_spelling() {
    const DEV: &str = "\n[dev-dependencies]\nring = \"0.17\"\n";
    let renamed = "{ foo = { package = \"ring\", version = \"0.17\" } }";
    let target = format!("[target.'cfg(unix)']\ndependencies = {renamed}\n{DEV}");
    let targets = format!("[target]\n'cfg(unix)' = {{ dependencies = {renamed} }}\n{DEV}");
    let dotted = format!(
        "[target.'cfg(unix)']\ndependencies = {{ foo.version = \"0.17\", foo.package = \"ring\" }}\n{DEV}"
    );
    let build = format!("[build_dependencies]\nring = \"0.17\"\n{DEV}");
    let target_build = format!("[target.'cfg(unix)'.build_dependencies]\nring = \"0.17\"\n{DEV}");
    let root = format!("dependencies = {renamed}\n\n");
    for gate in gates("dependency-spellings") {
        for (case, root_keys, manifest) in [
            ("target-table", "", target.as_str()),
            ("targets-table", "", targets.as_str()),
            ("dotted-keys", "", dotted.as_str()),
            ("underscore", "", build.as_str()),
            ("target-underscore", "", target_build.as_str()),
            ("root-table", root.as_str(), DEV),
        ] {
            gate.refuses(
                case,
                &Fixture {
                    root_keys,
                    manifest,
                    lock: RING_LOCK,
                    ..Fixture::default()
                },
                "banned crate 'ring' declared directly in",
            );
        }
        gate.accepts(
            "dev-underscore",
            &Fixture {
                manifest: "[dev_dependencies]\nring = \"0.17\"\n",
                lock: RING_LOCK,
                ..Fixture::default()
            },
        );
    }
}

#[test]
fn two_locked_versions_of_one_crate_are_two_nodes() {
    let manifest = format!("{HELPER_DEP}\n[dev-dependencies]\nfoo = \"*\"\n");
    let lock =
        |own: &str, helper: &str| TWO_FOOS_LOCK.replace("OWN", own).replace("HELPER", helper);
    let clean = lock("1.0.0", "2.0.0");
    let banned = lock("2.0.0", "1.0.0");
    for gate in gates("two-versions") {
        let clean = Fixture {
            manifest: &manifest,
            helper_manifest: "[dependencies]\nfoo = \"*\"\n",
            lock: &clean,
            ..Fixture::default()
        };
        gate.accepts("dev-only", &clean);
        gate.refuses(
            "production",
            &Fixture {
                lock: &banned,
                ..clean
            },
            "banned crate 'ring' reachable via fixture -> helper -> foo -> ring",
        );
    }
}

#[test]
fn a_renaming_import_is_a_reference() {
    for gate in gates("renaming-import") {
        for (case, lib, line) in [
            ("use", "use ring as h;\nfn a() { h::rand::x(); }\n", 1),
            ("leading-path", "pub use ::ring as h;\n", 1),
            ("group", "use {ring as h};\n", 1),
            (
                "lines",
                "use {\n    std::{fmt, io},\n    ring as h,\n};\n",
                3,
            ),
            ("raw", "use r#ring as h;\n", 1),
            ("extern-crate", "pub extern crate ring as h;\n", 1),
            ("same-line", "mod m { extern crate ring as h; }\n", 1),
        ] {
            gate.refuses_lib(case, lib, line);
        }
        for (case, lib) in [
            ("own-item", "use crate::{ring as h, a::{ring}};\n"),
            (
                "captures",
                "fn a<'a>(ring: &'a u8) -> impl Sized + use<'a> { ring }\n",
            ),
        ] {
            gate.accepts_lib(case, lib);
        }
    }
}

#[test]
fn a_dev_only_banned_crate_is_accepted() {
    let plain = "[dev-dependencies]\nring = \"0.17\"\n";
    let renamed = "[dev-dependencies]\nfoo = { version = \"0.17\", features = [\n    \"std\"\n], package = \"ring\" }\n";
    for gate in gates("dev-only") {
        for (case, manifest) in [("plain", plain), ("renamed", renamed)] {
            gate.accepts(
                case,
                &Fixture {
                    manifest,
                    lock: RING_LOCK,
                    ..Fixture::default()
                },
            );
        }
        if gate.script == PLUGIN {
            gate.accepts(
                "helper",
                &Fixture {
                    manifest: HELPER_DEP,
                    helper_manifest: plain,
                    lock: HELPER_RING_LOCK,
                    ..Fixture::default()
                },
            );
        }
    }
}

#[test]
fn a_test_like_file_name_is_still_scanned() {
    let banned = "pub fn f() {\n    let _ = ring::digest::SHA256;\n}\n";
    for gate in gates("file-names") {
        for (case, lib, file) in [
            ("test-support", "mod test_support;\n", "test_support.rs"),
            ("tests-file", "mod tests;\n", "tests.rs"),
            ("tests-dir", "mod tests;\n", "tests/mod.rs"),
        ] {
            gate.refuses(
                case,
                &Fixture {
                    sources: &[("lib.rs", lib), (file, banned)],
                    ..Fixture::default()
                },
                "banned crypto reference 'ring' at ",
            );
        }
    }
}

#[test]
fn a_cfg_test_item_does_not_hide_production_code() {
    let brace = "#[cfg(test)]\nmod t {\n    const C: char = '{';\n}\nfn p() { ring::rand::x(); }\n";
    let field = "struct S {\n    #[cfg(test)]\n    a: u32,\n}\nfn p() {\n    ring::rand::x();\n}\n";
    for gate in gates("cfg-test") {
        gate.refuses_lib("brace", brace, 5);
        gate.refuses_lib("field", field, 6);
    }
}

#[test]
fn a_cfg_test_item_is_scanned_too() {
    let inside = "#[cfg(test)]\nmod t {\n    fn f() { ring::rand::x(); }\n}\n";
    for gate in gates("cfg-test-inside") {
        gate.refuses_lib("inside", inside, 3);
    }
}

#[test]
fn a_literal_does_not_hide_the_code_after_it() {
    for gate in gates("literals") {
        for (case, lib, line) in [
            (
                "block-comment",
                "fn a() { let _ = \"*/*\"; }\nfn b() { ring::rand::x(); }\n",
                2,
            ),
            (
                "line-comment",
                "fn a() { let u = \"https://x\"; ring::rand::x(); }\n",
                1,
            ),
            (
                "raw-string",
                "fn a() { let _ = r#\"\"/*\"#; let _ = r\"\\\"; ring::rand::x(); }\n",
                1,
            ),
            (
                "quote-chars",
                "fn a() { let _ = ['\"', '\\'', '\"']; let _ = b'\"'; ring::rand::x(); }\n",
                1,
            ),
            (
                "lifetimes",
                "fn a<'a>(x: &'a str) -> &'a str {\n    ring::rand::x();\n    x\n}\n",
                2,
            ),
            (
                "multi-line",
                "const A: &str = \"one\n  two \\\" /* \\\n  three\";\nfn b() { ring::rand::x(); }\n",
                4,
            ),
            ("raw-ident", "fn a() { r#ring::rand::x(); }\n", 1),
        ] {
            gate.refuses_lib(case, lib, line);
        }
    }
}

#[test]
fn a_banned_path_outside_code_is_accepted() {
    for gate in gates("not-code") {
        for (case, lib) in [
            ("line-comment", "// ring::rand::x()\nfn a() {}\n"),
            (
                "nested-comment",
                "/* /* ring::a */ ring::b\nring::c */\nfn a() {}\n",
            ),
            ("string", "const A: &str = \"ring::rand\";\n"),
            (
                "raw-string",
                "const A: &str = r#\"a \" ring::rand\nring::b\"#;\n",
            ),
        ] {
            gate.accepts_lib(case, lib);
        }
    }
}
