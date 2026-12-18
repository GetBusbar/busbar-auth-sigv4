// SPDX-License-Identifier: Apache-2.0
//! An explicitly supplied harness must still match the plugin's executable target.
#![cfg(unix)]

#[path = "support/admission_host.rs"]
mod admission_host;

const TARGET_REFUSAL_OBSERVED: &str = "wrong-architecture harness refusal observed";

#[test]
fn harness_architecture_is_checked() {
    let x86_64 = match env!("BUSBAR_TEST_TARGET") {
        "x86_64-unknown-linux-gnu" | "x86_64-apple-darwin" => true,
        "aarch64-unknown-linux-gnu" | "aarch64-apple-darwin" => false,
        // The harness is published only for these targets.
        _ => return,
    };
    if let Some(work) = std::env::var_os("ADMISSION_TARGET_PROBE") {
        let work = std::path::PathBuf::from(work);
        let panic = std::panic::catch_unwind(|| admission_host::executable(&work))
            .expect_err("a wrong-architecture harness must be refused before execution");
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .or_else(|| panic.downcast_ref::<&str>().copied());
        if !message.is_some_and(|message| {
            message.contains("the harness bytes must match the plugin's compiled target")
        }) {
            std::panic::resume_unwind(panic);
        }
        eprintln!("{TARGET_REFUSAL_OBSERVED}");
    } else {
        let work = std::env::temp_dir().join(format!("admission-target-{}", std::process::id()));
        std::fs::create_dir_all(&work).unwrap();
        let mut header = [0_u8; 64];
        // A header of the host's native image format naming the other architecture.
        if cfg!(target_os = "macos") {
            header[..4].copy_from_slice(b"\xcf\xfa\xed\xfe");
            let wrong_cpu: u32 = if x86_64 { 0x0100_000c } else { 0x0100_0007 };
            header[4..8].copy_from_slice(&wrong_cpu.to_le_bytes());
            header[12] = 2;
        } else {
            header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            header[16] = 3;
            header[18] = if x86_64 { 183 } else { 62 };
        }
        let binary = work.join("wrong-target");
        std::fs::write(&binary, header).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "harness_architecture_is_checked", "--nocapture"])
            .env("ADMISSION_TARGET_PROBE", &work)
            .env("BUSBAR_TEST_HARNESS_BIN", &binary)
            .env_remove("CI")
            .env_remove("CI_API_V4_URL")
            .output()
            .unwrap();
        std::fs::remove_dir_all(work).unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success() && stderr.lines().any(|line| line == TARGET_REFUSAL_OBSERVED),
            "the child must run the wrong-architecture assertion and succeed\n{}{stderr}",
            String::from_utf8_lossy(&output.stdout),
        );
    }
}
