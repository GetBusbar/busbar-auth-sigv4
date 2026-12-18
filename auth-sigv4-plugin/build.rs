// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

const BANNED_CRYPTO: &[&str] = &[
    "rustls",
    "rustls-webpki",
    "tokio-rustls",
    "hyper-rustls",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "aws-lc-fips-sys",
    "openssl",
    "openssl-sys",
    "native-tls",
    "boring",
    "boring-sys",
    "libsodium-sys",
    "sodiumoxide",
    "sha1",
    "sha2",
    "sha3",
    "md-5",
    "md5",
    "hmac",
    "aes",
    "aes-gcm",
    "chacha20",
    "chacha20poly1305",
    "cipher",
    "digest",
    "hkdf",
    "pbkdf2",
    "p256",
    "p384",
    "p521",
    "rsa",
    "ed25519",
    "ed25519-dalek",
    "curve25519-dalek",
    "x25519-dalek",
    "blake2",
    "blake3",
    "aead",
    "rcgen",
    "x509-parser",
    "str0m-aws-lc-rs",
    "str0m-rust-crypto",
    "str0m-openssl",
    "str0m-apple-crypto",
    "str0m-wincrypto",
];

fn is_banned(name: &str) -> bool {
    BANNED_CRYPTO.contains(&name)
}

fn is_banned_ident(ident: &str) -> bool {
    BANNED_CRYPTO.iter().any(|crate_name| {
        crate_name.len() == ident.len()
            && crate_name
                .bytes()
                .zip(ident.bytes())
                .all(|(a, b)| (a == b'-' && b == b'_') || a == b)
    })
}

fn find_lockfile(start: &Path) -> Option<PathBuf> {
    let mut dir = Some(start);
    while let Some(cur) = dir {
        let candidate = cur.join("Cargo.lock");
        if candidate.is_file() {
            return Some(candidate);
        }
        dir = cur.parent();
    }
    None
}

fn parse_direct_deps(manifest: &str, include_dev: bool) -> Vec<String> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        Other,
        Normal,
        Dev,
    }

    /// The dependency section a table header opens and, for a dotted table such as
    /// `[dependencies.<name>]` or `[target.<cfg>.dependencies.<name>]`, the dependency it declares.
    fn dep_table(header: &str) -> (Section, Option<&str>) {
        let mut segments = header.split('.');
        let section = segments
            .by_ref()
            .find_map(|segment| match segment.trim() {
                "dependencies" | "build-dependencies" => Some(Section::Normal),
                "dev-dependencies" => Some(Section::Dev),
                _ => None,
            })
            .unwrap_or(Section::Other);
        let name = segments
            .next()
            .map(|name| name.trim().trim_matches(['"', '\'']))
            .filter(|name| !name.is_empty());
        (section, name)
    }

    let active = |section: Section| match section {
        Section::Normal => true,
        Section::Dev => include_dev,
        Section::Other => false,
    };
    let mut section = Section::Other;
    // The open dotted dependency table: its key, and its `package = "..."` rename once read.
    let mut table: Option<(String, Option<String>)> = None;
    let mut deps = BTreeSet::new();
    for raw in manifest.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            deps.extend(table.take().map(|(key, package)| package.unwrap_or(key)));
            let (opened, name) = dep_table(line[1..line.len() - 1].trim());
            section = opened;
            if active(section) {
                table = name.map(|name| (name.to_owned(), None));
            }
            continue;
        }
        if !active(section) {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches('"');
        if key.is_empty() {
            continue;
        }
        if let Some((_, package)) = table.as_mut() {
            if key == "package" {
                *package = Some(rhs.trim().trim_matches('"').to_owned());
            }
            continue;
        }
        let pkg = extract_quoted_field(rhs, "package").unwrap_or_else(|| key.to_owned());
        deps.insert(pkg);
    }
    deps.extend(table.map(|(key, package)| package.unwrap_or(key)));
    deps.into_iter().collect()
}

fn extract_quoted_field(rhs: &str, field: &str) -> Option<String> {
    let mut rest = rhs;
    while let Some(pos) = rest.find(field) {
        let after = rest[pos + field.len()..].trim_start();
        if let Some(after_eq) = after.strip_prefix('=') {
            let val = after_eq.trim_start();
            if let Some(inner) = val.strip_prefix('"') {
                if let Some(end) = inner.find('"') {
                    return Some(inner[..end].to_owned());
                }
            }
        }
        rest = &rest[pos + field.len()..];
    }
    None
}

fn parse_lock_graph(lock: &str) -> BTreeMap<String, BTreeSet<String>> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut current: Option<String> = None;
    let mut in_deps = false;

    for raw in lock.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            current = None;
            in_deps = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"") {
            if let Some(name) = rest.strip_suffix('"') {
                current = Some(name.to_owned());
                graph.entry(name.to_owned()).or_default();
            }
            continue;
        }
        if line.starts_with("dependencies = [") {
            in_deps = !line.ends_with(']');
            continue;
        }
        if in_deps {
            if line == "]" {
                in_deps = false;
                continue;
            }
            if let (Some(pkg), Some(start)) = (current.as_ref(), line.find('"')) {
                let tail = &line[start + 1..];
                if let Some(end) = tail.find('"') {
                    if let Some(dep) = tail[..end].split_whitespace().next() {
                        graph.entry(pkg.clone()).or_default().insert(dep.to_owned());
                    }
                }
            }
        }
    }
    graph
}

fn parse_workspace_member_deps(
    lock_dir: &Path,
    include_dev: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut member_deps = BTreeMap::new();
    let root_manifest = lock_dir.join("Cargo.toml");
    let Ok(root_text) = fs::read_to_string(&root_manifest) else {
        return member_deps;
    };
    let mut in_members = false;
    let mut member_dirs = Vec::new();
    for raw in root_text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with("members") && line.contains('[') {
            in_members = !line.ends_with(']');
            if let Some(start) = line.find('[') {
                let tail = &line[start + 1..];
                for part in tail.split('"').skip(1).step_by(2) {
                    if !part.is_empty() {
                        member_dirs.push(part.to_owned());
                    }
                }
            }
            continue;
        }
        if in_members {
            if line.contains(']') {
                in_members = false;
            }
            for part in line.split('"').skip(1).step_by(2) {
                if !part.is_empty() {
                    member_dirs.push(part.to_owned());
                }
            }
        }
    }
    for rel in member_dirs {
        let mpath = lock_dir.join(&rel).join("Cargo.toml");
        let Ok(mtext) = fs::read_to_string(&mpath) else {
            continue;
        };
        let mut pkg_name = None;
        let mut in_pkg = false;
        for raw in mtext.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line == "[package]" {
                in_pkg = true;
                continue;
            }
            if line.starts_with('[') {
                in_pkg = false;
                continue;
            }
            if in_pkg {
                if let Some(rest) = line.strip_prefix("name") {
                    if let Some((_, rhs)) = rest.trim_start().split_once('=') {
                        let name = rhs.trim().trim_matches('"');
                        if !name.is_empty() {
                            pkg_name = Some(name.to_owned());
                            break;
                        }
                    }
                }
            }
        }
        if let Some(name) = pkg_name {
            let deps: BTreeSet<String> =
                parse_direct_deps(&mtext, include_dev).into_iter().collect();
            member_deps.insert(name, deps);
        }
    }
    member_deps
}

fn check_lock_bfs(pkg_name: &str, direct_deps: &[String], lock_path: &Path, include_dev: bool) {
    let Ok(lock_text) = fs::read_to_string(lock_path) else {
        return;
    };
    let mut graph = parse_lock_graph(&lock_text);
    if !include_dev {
        if let Some(lock_dir) = lock_path.parent() {
            for (member, allowed_deps) in parse_workspace_member_deps(lock_dir, false) {
                if let Some(edges) = graph.get_mut(&member) {
                    edges.retain(|dep| allowed_deps.contains(dep));
                }
            }
        }
    }
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    for dep in direct_deps {
        if visited.insert(dep.clone()) {
            queue.push_back(vec![pkg_name.to_owned(), dep.clone()]);
        }
    }
    while let Some(path) = queue.pop_front() {
        let Some(node) = path.last() else {
            continue;
        };
        if is_banned(node) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' reachable via {}",
                node,
                path.join(" -> ")
            );
        }
        if let Some(neighbors) = graph.get(node) {
            for next in neighbors {
                if visited.insert(next.clone()) {
                    let mut next_path = path.clone();
                    next_path.push(next.clone());
                    queue.push_back(next_path);
                }
            }
        }
    }
}

fn scan_source_dir(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .collect();
    paths.sort();
    for path in paths {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if path.is_dir() {
            if name == "tests" {
                continue;
            }
            scan_source_dir(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            if name == "tests.rs" || name.starts_with("test_") {
                continue;
            }
            scan_source_file(&path);
        }
    }
}

fn scan_source_file(path: &Path) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    let mut in_block_comment = false;
    let mut pending_cfg_test = false;
    let mut test_brace_depth: usize = 0;

    for (idx, raw_line) in text.lines().enumerate() {
        let code = strip_comments(raw_line, &mut in_block_comment);
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if test_brace_depth > 0 {
            for ch in trimmed.chars() {
                if ch == '{' {
                    test_brace_depth += 1;
                } else if ch == '}' {
                    test_brace_depth = test_brace_depth.saturating_sub(1);
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("#[cfg(test)]") {
            let r = rest.trim();
            if r.contains('{') {
                let opens = r.chars().filter(|&c| c == '{').count();
                let closes = r.chars().filter(|&c| c == '}').count();
                test_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
            } else {
                pending_cfg_test = !r.ends_with(';');
            }
            continue;
        }
        if pending_cfg_test {
            if trimmed.starts_with("#[") {
                continue;
            }
            if trimmed.contains('{') {
                let opens = trimmed.chars().filter(|&c| c == '{').count();
                let closes = trimmed.chars().filter(|&c| c == '}').count();
                test_brace_depth = opens.saturating_sub(closes);
                pending_cfg_test = false;
                continue;
            }
            if trimmed.ends_with(';') {
                pending_cfg_test = false;
                continue;
            }
            continue;
        }
        if let Some(hit) = find_banned_reference(trimmed) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto reference '{}' at {}:{}",
                hit,
                path.display(),
                idx + 1
            );
        }
    }
}

fn strip_comments(line: &str, in_block_comment: &mut bool) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            break;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_banned_reference(line: &str) -> Option<&str> {
    if let Some(after) = line.strip_prefix("extern crate ") {
        let name = after
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .next()
            .unwrap_or("");
        if is_banned_ident(name) {
            return Some(name);
        }
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &line[start..i];
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j + 1 < bytes.len()
                && bytes[j] == b':'
                && bytes[j + 1] == b':'
                && is_banned_ident(ident)
            {
                return Some(ident);
            }
        } else {
            i += 1;
        }
    }
    None
}

pub(crate) fn enforce() {
    println!("cargo::rerun-if-changed=Cargo.toml");
    println!("cargo::rerun-if-changed=src");
    println!("cargo::rerun-if-env-changed=BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV");
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let pkg_name = env::var("CARGO_PKG_NAME").expect("Cargo sets CARGO_PKG_NAME");
    let include_dev = env::var("BUSBAR_SHADOW_CRYPTO_INCLUDE_DEV")
        .map(|v| v == "1")
        .unwrap_or(false);

    let manifest_path = manifest_dir.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display()));
    let direct_deps = parse_direct_deps(&manifest, include_dev);
    for dep in &direct_deps {
        if is_banned(dep) {
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' declared directly in {}",
                dep,
                manifest_path.display()
            );
        }
    }

    if let Some(lock_path) = find_lockfile(&manifest_dir) {
        println!("cargo::rerun-if-changed={}", lock_path.display());
        check_lock_bfs(&pkg_name, &direct_deps, &lock_path, include_dev);
    }

    scan_source_dir(&manifest_dir.join("src"));
}

fn main() {
    println!(
        "cargo::rustc-env=BUSBAR_TEST_TARGET={}",
        env::var("TARGET").expect("Cargo sets the artifact target")
    );
    enforce();
}
