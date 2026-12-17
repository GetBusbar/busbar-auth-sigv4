// SPDX-License-Identifier: Apache-2.0

//! Core's published test-harness build at the same pin as the plugin SDK. It has the existing
//! fixture-root input; the production `BUSBAR_BIN` deliberately does not.

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[path = "sha256.rs"]
pub(crate) mod sha256;
use sha256::Sha256;

fn fetch(base: &str, file: &str, out: &Path) {
    let token = std::env::var("CI_JOB_TOKEN").expect("CI supplies artifact read access");
    assert!(!token.contains(['\r', '\n']), "job token must be one line");
    // Pass the header over stdin so the token is absent from process arguments and diagnostics.
    let mut child = Command::new("curl")
        .args([
            "-q",
            "--fail",
            "--silent",
            "--show-error",
            "--retry",
            "3",
            "--connect-timeout",
            "15",
            "--max-time",
            "120",
            "--proto",
            "=https",
        ])
        .args(["--header", "@-", "--output"])
        .arg(out)
        .arg(format!("{base}/{file}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("fetch the published harness artifact");
    writeln!(child.stdin.take().unwrap(), "JOB-TOKEN: {token}")
        .expect("supply artifact read access");
    let output = child
        .wait_with_output()
        .expect("finish fetching the harness");
    assert!(
        output.status.success(),
        "fetch {file}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The core commit the SDK resolved to: `.busbar-ref` names a tag (or commit), and Cargo.lock
/// records the commit that pin resolved to for `busbar-plugin-sdk`.
fn revision() -> &'static str {
    let pin = include_str!("../../../.busbar-ref")
        .split_whitespace()
        .next()
        .expect("the core pin contains its tag or revision");
    let sdk = include_str!("../../../Cargo.lock")
        .split("[[package]]")
        .find(|block| block.contains("\nname = \"busbar-plugin-sdk\"\n"))
        .expect("Cargo.lock locks the plugin SDK");
    let source = sdk
        .lines()
        .find_map(|line| line.strip_prefix("source = \"git+"))
        .and_then(|source| source.strip_suffix('"'))
        .expect("the plugin SDK is locked to a git source");
    let (query, revision) = source
        .rsplit_once('#')
        .expect("the locked SDK source records its resolved commit");
    assert_eq!(
        revision.len(),
        40,
        "the locked core revision is a full commit"
    );
    assert!(
        revision.bytes().all(|b| b.is_ascii_hexdigit()),
        "the locked core revision is hexadecimal"
    );
    // CI resolves .busbar-ref to a commit but keeps the tag in the lockfile's query.
    if pin.len() == 40 && pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        assert_eq!(
            pin, revision,
            "the locked SDK must match the resolved core pin"
        );
    } else {
        assert!(
            query.ends_with(&format!("?tag={pin}")),
            "the locked SDK source must use the .busbar-ref tag {pin}: {source}"
        );
    }
    assert_eq!(
        std::env::var("CORE_REF").expect("CI records the selected core build"),
        revision,
        "the harness and plugin SDK must use the same core build"
    );
    revision
}

fn target_arch() -> &'static str {
    match env!("BUSBAR_TEST_TARGET") {
        "x86_64-unknown-linux-gnu" | "x86_64-apple-darwin" => "x86_64",
        "aarch64-unknown-linux-gnu" | "aarch64-apple-darwin" => "aarch64",
        target => panic!("no published harness contract for {target}"),
    }
}

/// The CPU architecture of the host's native 64-bit executable image: ELF64 on Linux, Mach-O 64
/// on macOS.
fn image_arch(header: &[u8; 64]) -> &'static str {
    if cfg!(target_os = "macos") {
        assert_eq!(
            &header[..4],
            b"\xcf\xfa\xed\xfe",
            "the macOS harness is a little-endian Mach-O 64 image"
        );
        assert_eq!(
            u32::from_le_bytes([header[12], header[13], header[14], header[15]]),
            2,
            "the harness is an executable Mach-O image"
        );
        match u32::from_le_bytes([header[4], header[5], header[6], header[7]]) {
            0x0100_0007 => "x86_64",
            0x0100_000c => "aarch64",
            cpu => panic!("unsupported harness Mach-O cpu type {cpu:#x}"),
        }
    } else {
        assert_eq!(
            &header[..7],
            b"\x7fELF\x02\x01\x01",
            "the published Linux harness is little-endian ELF64"
        );
        assert!(
            matches!(u16::from_le_bytes([header[16], header[17]]), 2 | 3),
            "the harness is an executable ELF image"
        );
        match u16::from_le_bytes([header[18], header[19]]) {
            62 => "x86_64",
            183 => "aarch64",
            machine => panic!("unsupported harness ELF machine {machine}"),
        }
    }
}

fn verify_target(path: &Path) {
    let mut header = [0_u8; 64];
    std::fs::File::open(path)
        .expect("read the harness image header")
        .read_exact(&mut header)
        .expect("the harness has a complete 64-bit image header");
    assert_eq!(
        image_arch(&header),
        target_arch(),
        "the harness bytes must match the plugin's compiled target"
    );
}

pub fn executable(work: &Path) -> PathBuf {
    if let Some(path) = std::env::var_os("BUSBAR_TEST_HARNESS_BIN") {
        let path = PathBuf::from(path);
        assert!(
            path.is_absolute() && path.is_file(),
            "BUSBAR_TEST_HARNESS_BIN must name the existing absolute harness binary"
        );
        // Shared plugin CI verifies SHA256SUMS before exporting this path. Keep the SDK pin
        // and actual image target checks here too, including for explicitly supplied local hosts.
        if std::env::var_os("CI_API_V4_URL").is_some() {
            revision();
        }
        verify_target(&path);
        return path;
    }

    // An older CI policy can fetch the same-pin native artifact directly; it never falls back
    // to another architecture or to the production host, which trusts no harness key.
    let api = std::env::var("CI_API_V4_URL")
        .expect("set BUSBAR_TEST_HARNESS_BIN to core's published test-harness binary");
    let revision = revision();
    let base =
        format!("{api}/projects/GetBusbar%2Fbusbar/packages/generic/busbar-dev-build/{revision}");
    let sums = work.join("SHA256SUMS");
    fetch(&base, "SHA256SUMS", &sums);
    let name = format!("busbar-testharness-{}", target_arch());
    let records = std::fs::read_to_string(sums).expect("read the core build's checksums");
    let mut records = records.lines().filter_map(|line| {
        let mut fields = line.split_whitespace();
        let digest = fields.next()?;
        (fields.next()? == name).then_some(digest)
    });
    let expected = records.next().expect("the build record names its harness");
    assert!(
        records.next().is_none(),
        "the build record names the harness once"
    );
    let executable = work.join(&name);
    fetch(&base, &name, &executable);
    let mut file = std::fs::File::open(&executable).expect("read the fetched harness");
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 8192];
    loop {
        let count = file.read(&mut buffer).expect("hash the fetched harness");
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    assert_eq!(
        hex::encode(digest.finalize()),
        expected,
        "the harness matches core's build record"
    );
    verify_target(&executable);
    std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700))
        .expect("make the verified harness executable");
    executable
}
