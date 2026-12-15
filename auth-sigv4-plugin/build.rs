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

fn strip_toml_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'#' if !in_double && !in_single => return raw[..i].trim(),
            _ => {}
        }
        i += 1;
    }
    raw.trim()
}

fn split_toml_dotted(input: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_double = false;
    let mut in_single = false;
    let mut chars = input.chars();
    while let Some(ch) = chars.next() {
        if in_double {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            } else if ch == '"' {
                in_double = false;
            } else {
                current.push(ch);
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '.' => {
                    let seg = current.trim();
                    if !seg.is_empty() {
                        parts.push(seg.to_owned());
                    }
                    current.clear();
                }
                _ => current.push(ch),
            }
        }
    }
    let seg = current.trim();
    if !seg.is_empty() {
        parts.push(seg.to_owned());
    }
    parts
}

fn split_toml_kv(line: &str) -> Option<(&str, &str)> {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if in_double => {
                i += 2;
                continue;
            }
            b'"' if !in_single => in_double = !in_double,
            b'\'' if !in_double => in_single = !in_single,
            b'=' if !in_double && !in_single => {
                return Some((line[..i].trim(), line[i + 1..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn parse_toml_string_literal(val: &str) -> Option<String> {
    let trimmed = val.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            } else if ch == '"' {
                return Some(out);
            } else {
                out.push(ch);
            }
        }
        None
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        rest.find('\'').map(|end| rest[..end].to_owned())
    } else {
        None
    }
}

/// The entries of the inline table `rhs` opens, each with its key split at the dots; none for any other value.
fn parse_inline_table(rhs: &str) -> Vec<(Vec<String>, String)> {
    let trimmed = rhs.trim();
    let Some(after_open) = trimmed.strip_prefix('{') else {
        return Vec::new();
    };
    let inner = after_open.strip_suffix('}').unwrap_or(after_open);
    let bytes = inner.as_bytes();
    let mut entries = Vec::new();
    let mut start = 0;
    let mut in_double = false;
    let mut in_single = false;
    let mut depth = 0usize;
    let mut i = 0;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let is_sep = !at_end && !in_double && !in_single && depth == 0 && bytes[i] == b',';
        if at_end || is_sep {
            if let Some((key, value)) = split_toml_kv(inner[start..i].trim()) {
                entries.push((split_toml_dotted(key), value.to_owned()));
            }
            start = i + 1;
        } else {
            match bytes[i] {
                b'\\' if in_double => {
                    i += 2;
                    continue;
                }
                b'"' if !in_single => in_double = !in_double,
                b'\'' if !in_double => in_single = !in_single,
                b'[' | b'{' if !in_double && !in_single => depth += 1,
                b']' | b'}' if !in_double && !in_single => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }
    entries
}

/// `manifest` as logical lines: comments dropped, strings written as one-line basic strings, and a bracketed value
/// that spans lines joined into one.
fn toml_logical_lines(manifest: &str) -> Vec<String> {
    let chars: Vec<char> = manifest.chars().collect();
    let mut lines = Vec::new();
    let mut line = String::new();
    let mut depth = 0usize;
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '"' | '\'' => {
                i = push_toml_string(&chars, i, &mut line);
                continue;
            }
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '\n' if depth == 0 => lines.push(std::mem::take(&mut line)),
            '\n' => line.push(' '),
            ch => {
                match ch {
                    '[' | '{' => depth += 1,
                    ']' | '}' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                line.push(ch);
            }
        }
        i += 1;
    }
    lines.push(line);
    lines
}

/// Appends the string that opens at `open` to `line` as a one-line basic string; returns the index just past it.
fn push_toml_string(chars: &[char], open: usize, line: &mut String) -> usize {
    let quote = chars[open];
    let run = |at: usize| chars[at..].iter().take_while(|&&c| c == quote).count();
    let width = if run(open) >= 3 { 3 } else { 1 };
    let mut i = open + width;
    line.push('"');
    while i < chars.len() {
        match chars[i] {
            // A multi-line string may end in quotes of its own, so its last three quotes close it.
            c if c == quote && (width == 1 || run(i) == 3) => {
                i += width;
                break;
            }
            '\\' if quote == '"' => {
                line.push('\\');
                i += 1;
                if i < chars.len() {
                    line.push(if chars[i] == '\n' { ' ' } else { chars[i] });
                }
            }
            c @ ('\\' | '"') => line.extend(['\\', c]),
            '\n' => line.push(' '),
            c => line.push(c),
        }
        i += 1;
    }
    line.push('"');
    i
}

/// Cargo reads the older underscore spellings too.
const PRODUCTION_SECTIONS: [&str; 3] = ["dependencies", "build-dependencies", "build_dependencies"];
const DEV_SECTIONS: [&str; 2] = ["dev-dependencies", "dev_dependencies"];

/// Per dependency section and key: the crate it renames, and whether it takes the workspace's entry.
type DepEntries = BTreeMap<(Vec<String>, String), (Option<String>, bool)>;

fn dep_section_offset(path: &[String], include_dev: bool, workspace_only: bool) -> Option<usize> {
    if workspace_only {
        return (path.len() >= 2 && path[0] == "workspace" && path[1] == "dependencies")
            .then_some(2);
    }
    let is_section = |name: &String| {
        PRODUCTION_SECTIONS.contains(&name.as_str())
            || (include_dev && DEV_SECTIONS.contains(&name.as_str()))
    };
    if path.first().is_some_and(is_section) {
        return Some(1);
    }
    (path.first().is_some_and(|first| first == "target") && path.get(2).is_some_and(is_section))
        .then_some(3)
}

/// Records `value` at `path`, then everything in it when it is an inline table, as if each entry had its own line.
fn record_dep_value(
    entries: &mut DepEntries,
    path: &mut Vec<String>,
    value: &str,
    include_dev: bool,
    workspace_only: bool,
) {
    if let Some(dep_idx) = dep_section_offset(path, include_dev, workspace_only) {
        if let Some(dep_key) = path.get(dep_idx) {
            let state = entries
                .entry((path[..dep_idx].to_vec(), dep_key.clone()))
                .or_insert((None, false));
            match &path[dep_idx + 1..] {
                [sub] if sub == "package" => {
                    if let Some(pkg) = parse_toml_string_literal(value) {
                        state.0 = Some(pkg);
                    }
                }
                [sub] if sub == "workspace" && value.trim() == "true" => state.1 = true,
                _ => {}
            }
        }
    }
    let depth = path.len();
    for (keys, inner) in parse_inline_table(value) {
        path.extend(keys);
        record_dep_value(entries, path, &inner, include_dev, workspace_only);
        path.truncate(depth);
    }
}

fn parse_dep_entries(manifest: &str, include_dev: bool, workspace_only: bool) -> DepEntries {
    let mut current_table: Vec<String> = Vec::new();
    let mut entries = DepEntries::new();

    for entry in toml_logical_lines(manifest) {
        let line = entry.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if line.starts_with("[[") {
                current_table.clear();
                continue;
            }
            let header = line[1..line.len() - 1].trim();
            current_table = split_toml_dotted(header);
            let mut path = current_table.clone();
            record_dep_value(&mut entries, &mut path, "", include_dev, workspace_only);
            continue;
        }
        let Some((lhs, rhs)) = split_toml_kv(line) else {
            continue;
        };
        let mut path = current_table.clone();
        path.extend(split_toml_dotted(lhs));
        record_dep_value(&mut entries, &mut path, rhs, include_dev, workspace_only);
    }
    entries
}

fn parse_workspace_dep_renames_from_root(root_text: &str) -> BTreeMap<String, String> {
    let mut renames = BTreeMap::new();
    for ((_, dep_key), (pkg, _)) in parse_dep_entries(root_text, false, true) {
        if let Some(real_pkg) = pkg {
            renames.insert(dep_key, real_pkg);
        }
    }
    renames
}

fn parse_workspace_dep_renames(manifest_dir: &Path) -> (Option<PathBuf>, BTreeMap<String, String>) {
    let mut dir = manifest_dir.parent();
    for _ in 0..5 {
        let Some(cur) = dir else {
            break;
        };
        let candidate = cur.join("Cargo.toml");
        if candidate.is_file() {
            if let Ok(text) = fs::read_to_string(&candidate) {
                if text.lines().any(|l| strip_toml_comment(l) == "[workspace]") {
                    let renames = parse_workspace_dep_renames_from_root(&text);
                    return (Some(candidate), renames);
                }
            }
        }
        dir = cur.parent();
    }
    (None, BTreeMap::new())
}

fn parse_direct_deps(
    manifest: &str,
    include_dev: bool,
    workspace_renames: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut deps = BTreeSet::new();
    for ((_, dep_key), (pkg, uses_workspace)) in parse_dep_entries(manifest, include_dev, false) {
        let resolved = match pkg {
            Some(real_pkg) => real_pkg,
            None if uses_workspace => workspace_renames.get(&dep_key).cloned().unwrap_or(dep_key),
            None => dep_key,
        };
        deps.insert(resolved);
    }
    deps
}

/// A locked package: its name and its version.
type LockNode = (String, String);
type LockGraph = BTreeMap<LockNode, BTreeSet<LockNode>>;

/// Every locked version of `name`, or the bare name when the lock holds none.
fn locked(graph: &LockGraph, name: &str) -> Vec<LockNode> {
    let mut found: Vec<LockNode> = graph.keys().filter(|(n, _)| n == name).cloned().collect();
    if found.is_empty() {
        found.push((name.to_owned(), String::new()));
    }
    found
}

fn parse_lock_graph(lock: &str) -> LockGraph {
    let mut packages: Vec<(LockNode, Vec<String>)> = Vec::new();
    let mut in_package = false;
    let mut in_deps = false;

    for raw in lock.lines() {
        let line = raw.trim();
        if in_deps {
            if line == "]" {
                in_deps = false;
            } else if let (Some((_, deps)), Some(dep)) =
                (packages.last_mut(), line.split('"').nth(1))
            {
                deps.push(dep.to_owned());
            }
            continue;
        }
        if line.starts_with('[') {
            in_package = line == "[[package]]";
            if in_package {
                packages.push(Default::default());
            }
            continue;
        }
        let Some(((name, version), _)) = packages.last_mut().filter(|_| in_package) else {
            continue;
        };
        if let Some(value) = line.strip_prefix("name = ") {
            value.trim_matches('"').clone_into(name);
        } else if let Some(value) = line.strip_prefix("version = ") {
            value.trim_matches('"').clone_into(version);
        } else if line.starts_with("dependencies = [") {
            in_deps = !line.ends_with(']');
        }
    }

    let mut graph = LockGraph::new();
    for (node, _) in &packages {
        graph.entry(node.clone()).or_default();
    }
    for (node, deps) in packages {
        for dep in deps {
            let mut words = dep.split_whitespace();
            let Some(name) = words.next() else {
                continue;
            };
            // Cargo writes the version only when the lock holds more than one.
            let targets = match words.next() {
                Some(version) => vec![(name.to_owned(), version.to_owned())],
                None => locked(&graph, name),
            };
            graph.entry(node.clone()).or_default().extend(targets);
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
    let workspace_renames = parse_workspace_dep_renames_from_root(&root_text);
    for rel in member_dirs {
        let mpath = lock_dir.join(&rel).join("Cargo.toml");
        let Ok(mtext) = fs::read_to_string(&mpath) else {
            continue;
        };
        let mut pkg_name = None;
        let mut in_pkg = false;
        for raw in mtext.lines() {
            let line = strip_toml_comment(raw);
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
            let deps = parse_direct_deps(&mtext, include_dev, &workspace_renames);
            member_deps.insert(name, deps);
        }
    }
    member_deps
}

fn check_lock_bfs(
    pkg_name: &str,
    direct_deps: &BTreeSet<String>,
    dev_only_deps: &BTreeSet<String>,
    lock_path: &Path,
    include_dev: bool,
) {
    let Ok(lock_text) = fs::read_to_string(lock_path) else {
        return;
    };
    let mut graph = parse_lock_graph(&lock_text);
    if !include_dev {
        if let Some(lock_dir) = lock_path.parent() {
            // Only an edge known to be dev-only is dropped: one the manifest parser cannot name stays.
            let production = parse_workspace_member_deps(lock_dir, false);
            for (member, all_deps) in parse_workspace_member_deps(lock_dir, true) {
                let Some(kept) = production.get(&member) else {
                    continue;
                };
                for ((name, _), edges) in &mut graph {
                    if *name == member {
                        edges.retain(|(dep, _)| kept.contains(dep) || !all_deps.contains(dep));
                    }
                }
            }
        }
    }
    let own_edges: BTreeSet<LockNode> = graph
        .iter()
        .filter(|((name, _), _)| name == pkg_name)
        .flat_map(|(_, edges)| edges.iter().cloned())
        .collect();
    let mut start: BTreeSet<LockNode> = own_edges
        .iter()
        .filter(|(dep, _)| !dev_only_deps.contains(dep))
        .cloned()
        .collect();
    for dep in direct_deps {
        if !own_edges.iter().any(|(name, _)| name == dep) {
            start.extend(locked(&graph, dep));
        }
    }
    let mut visited = start.clone();
    let mut queue: VecDeque<Vec<LockNode>> = start
        .into_iter()
        .map(|node| vec![(pkg_name.to_owned(), String::new()), node])
        .collect();
    while let Some(path) = queue.pop_front() {
        let Some(node) = path.last() else {
            continue;
        };
        if is_banned(&node.0) {
            let names: Vec<&str> = path.iter().map(|(name, _)| name.as_str()).collect();
            panic!(
                "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crate '{}' reachable via {}",
                node.0,
                names.join(" -> ")
            );
        }
        for next in graph.get(node).into_iter().flatten() {
            if visited.insert(next.clone()) {
                let mut next_path = path.clone();
                next_path.push(next.clone());
                queue.push_back(next_path);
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
    // No file or item is exempt: a test-like name or attribute does not prove the code stays out of the artifact.
    for path in paths {
        if path.is_dir() {
            scan_source_dir(&path);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            scan_source_file(&path);
        }
    }
}

fn scan_source_file(path: &Path) {
    let Ok(text) = fs::read_to_string(path) else {
        return;
    };
    if let Some((line, hit)) = find_banned_reference(&blank_non_code(&text)) {
        panic!(
            "ZERO-SHADOW-CRYPTO COMPILE GATE FAILURE: banned crypto reference '{}' at {}:{}",
            hit,
            path.display(),
            line
        );
    }
}

/// `text` with every comment, string and char literal blanked; newlines stay, so line numbers still match.
fn blank_non_code(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        if let Some(len) = non_code_len(&chars[i..]) {
            out.push(' ');
            out.extend(chars[i..i + len].iter().filter(|&&c| c == '\n'));
            i += len;
            continue;
        }
        // Words are copied whole, so a raw string prefix is only recognised where a word starts.
        let start = i;
        i += 1;
        if is_word_char(chars[start]) {
            while i < chars.len() && is_word_char(chars[i]) {
                i += 1;
            }
        }
        out.extend(&chars[start..i]);
    }
    out
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// The length of the comment or literal that opens `rest`, if one does.
fn non_code_len(rest: &[char]) -> Option<usize> {
    match rest {
        ['/', '/', ..] => Some(rest.iter().position(|&c| c == '\n').unwrap_or(rest.len())),
        ['/', '*', ..] => Some(block_comment_len(rest)),
        ['"', ..] => Some(quoted_len(rest, '"')),
        // Any other `'` opens a lifetime or a label.
        ['\'', '\\', ..] => Some(quoted_len(rest, '\'')),
        ['\'', _, '\'', ..] => Some(3),
        ['r', ..] => raw_string_len(rest, 1),
        ['b' | 'c', 'r', ..] => raw_string_len(rest, 2),
        _ => None,
    }
}

fn block_comment_len(rest: &[char]) -> usize {
    let mut depth = 0usize;
    let mut i = 0;
    while i < rest.len() {
        match &rest[i..] {
            ['/', '*', ..] => {
                depth += 1;
                i += 2;
            }
            ['*', '/', ..] => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return i;
                }
            }
            _ => i += 1,
        }
    }
    rest.len()
}

fn quoted_len(rest: &[char], quote: char) -> usize {
    let mut i = 1;
    while i < rest.len() {
        if rest[i] == quote {
            return i + 1;
        }
        i += if rest[i] == '\\' { 2 } else { 1 };
    }
    rest.len()
}

/// The length of the raw string that opens `rest` after `prefix` letters; `None` for a plain or raw identifier.
fn raw_string_len(rest: &[char], prefix: usize) -> Option<usize> {
    let hashes_at = |at: usize| rest[at..].iter().take_while(|&&c| c == '#').count();
    let hashes = hashes_at(prefix);
    let open = prefix + hashes;
    if rest.get(open) != Some(&'"') {
        return None;
    }
    let close = (open + 1..rest.len()).find(|&i| rest[i] == '"' && hashes_at(i + 1) >= hashes);
    Some(close.map_or(rest.len(), |i| i + 1 + hashes))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// The first banned crate `code` names, with its line: before a `::`, or as the root of a `use` or `extern crate` path.
fn find_banned_reference(code: &str) -> Option<(usize, &str)> {
    let bytes = code.as_bytes();
    let mut line = 1;
    let mut previous = "";
    // Inside an import: whether the next name starts a path, and what that was at each open `{`.
    let mut at_root: Option<bool> = None;
    let mut groups: Vec<bool> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            let ident = &code[start..i];
            if ident == "r" && bytes.get(i) == Some(&b'#') {
                // A raw identifier: the word after the `#` is the name.
                i += 1;
                continue;
            }
            if ident == "use" || (ident == "crate" && previous == "extern") {
                at_root = Some(true);
                groups.clear();
            } else {
                let is_path = code[i..].trim_start().starts_with("::");
                if (is_path || at_root == Some(true)) && is_banned_ident(ident) {
                    return Some((line, ident));
                }
                at_root = at_root.map(|_| false);
            }
            previous = ident;
            continue;
        }
        match bytes[i] {
            b'\n' => line += 1,
            b'{' => groups.extend(at_root),
            b'}' => {
                groups.pop();
            }
            b',' => at_root = at_root.map(|_| groups.last() == Some(&true)),
            // `use<..>` is a precise capture, not an import.
            b';' | b'<' => at_root = None,
            _ => {}
        }
        if !bytes[i].is_ascii_whitespace() {
            previous = "";
        }
        i += 1;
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
    let (ws_manifest, workspace_renames) = parse_workspace_dep_renames(&manifest_dir);
    if let Some(ws_path) = ws_manifest {
        println!("cargo::rerun-if-changed={}", ws_path.display());
    }
    let direct_deps = parse_direct_deps(&manifest, include_dev, &workspace_renames);
    let dev_only_deps: BTreeSet<String> = if include_dev {
        BTreeSet::new()
    } else {
        parse_direct_deps(&manifest, true, &workspace_renames)
            .difference(&direct_deps)
            .cloned()
            .collect()
    };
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
        check_lock_bfs(
            &pkg_name,
            &direct_deps,
            &dev_only_deps,
            &lock_path,
            include_dev,
        );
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
