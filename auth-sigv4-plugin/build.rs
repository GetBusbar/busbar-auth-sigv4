// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

fn main() {
    println!(
        "cargo:rustc-env=BUSBAR_TEST_TARGET={}",
        std::env::var("TARGET").expect("Cargo sets the artifact target")
    );
}
