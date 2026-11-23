// SPDX-License-Identifier: Apache-2.0
//! An explicitly supplied harness must still match the plugin's executable target.
#[path = "support/admission_host.rs"]
mod admission_host;

#[test]
fn harness_architecture_is_checked() {
    if let Some(work) = std::env::var_os("ADMISSION_TARGET_PROBE") {
        let work = std::path::PathBuf::from(work);
        assert!(
            std::panic::catch_unwind(|| admission_host::executable(&work)).is_err(),
            "a wrong-architecture harness must be refused before execution"
        );
    } else {
        let work = std::env::temp_dir().join(format!("admission-target-{}", std::process::id()));
        std::fs::create_dir_all(&work).unwrap();
        let mut header = [0_u8; 64];
        header[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        header[16] = 3;
        header[18] = if env!("BUSBAR_TEST_TARGET").starts_with("aarch64-") {
            62
        } else {
            183
        };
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
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
