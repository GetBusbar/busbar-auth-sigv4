use std::path::PathBuf;

/// The real `busbar` binary: core's published release binary at `.busbar-ref`, which plugin CI
/// exports as `BUSBAR_BIN`. An unset `BUSBAR_BIN` is a FAILURE everywhere, never a skip: a security
/// claim ("SigV4 is never sent unsigned") must not pass by not running.
pub fn busbar_exe() -> PathBuf {
    let Some(bin) = std::env::var_os("BUSBAR_BIN") else {
        panic!(
            "BUSBAR_BIN is unset: this end-to-end suite needs core's busbar binary at .busbar-ref \
             (plugin CI exports it; locally export BUSBAR_BIN=<path to busbar>). It never skips, \
             because a skipped run proves nothing about 'never sent unsigned'"
        );
    };
    let exe = PathBuf::from(bin);
    assert!(
        exe.is_absolute() && exe.is_file(),
        "BUSBAR_BIN must name the existing absolute busbar binary"
    );
    exe
}
