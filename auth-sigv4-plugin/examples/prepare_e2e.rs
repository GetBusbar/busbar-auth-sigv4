//! Check the path to the pinned core executable.

#[cfg(unix)]
fn main() {
    let status = std::process::Command::new("bash")
        .args(["-c", include_str!("../../testing/native/prepare.sh")])
        .status()
        .expect("could not run Bash for the native preparation check");
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(not(unix))]
fn main() {
    let bin = std::env::var_os("BUSBAR_BIN")
        .expect("BUSBAR_BIN must be set to the absolute path to busbar");
    let bin = std::path::Path::new(&bin);
    assert!(
        bin.is_absolute() && bin.is_file(),
        "BUSBAR_BIN must name an existing regular file at an absolute path"
    );
}
