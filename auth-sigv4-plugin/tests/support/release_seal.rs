// SPDX-License-Identifier: Apache-2.0

//! First-party admission fixtures use the same root -> keys -> release -> artifact chain as a
//! release. Like core's `sign::seal_test_artifact`, only the fixture's public root is given to the
//! test harness; production roots, publisher identity and verification rules are untouched.

use std::path::Path;
use std::process::Command;

use ring::signature::{Ed25519KeyPair, KeyPair};

fn key() -> Ed25519KeyPair {
    let document = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
        .expect("generate an ephemeral fixture key");
    Ed25519KeyPair::from_pkcs8(document.as_ref()).expect("read the generated fixture key")
}

fn public_key(key: &Ed25519KeyPair) -> String {
    hex::encode(key.public_key().as_ref())
}

fn run(command: &mut Command) {
    let output = command.output().expect("run the published plugin packer");
    assert!(
        output.status.success(),
        "plugin packer: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn envelope(packer: &Path, signed: &Path, out: &Path, key: &Ed25519KeyPair) {
    let bytes = std::fs::read(signed).expect("read the packer's canonical signed bytes");
    let signature = signed.with_extension("signature");
    std::fs::write(&signature, key.sign(&bytes).as_ref()).expect("write the fixture signature");
    run(Command::new(packer)
        .arg("envelope")
        .arg("--signed")
        .arg(signed)
        .arg("--key")
        .arg(format!("ed25519:{}", public_key(key)))
        .arg("--signature")
        .arg(signature)
        .arg("--out")
        .arg(out));
}

/// Seal the real packer's unsigned archive and return its fixture root's public key. The private
/// keys stay in this process, and the unsigned archive never reaches admission.
pub fn seal(packer: &Path, archive: &Path, work: &Path) -> String {
    let root = key();
    let signer = key();
    // The expiry used by core's seal_test_artifact fixture.
    let expires = "2100-01-01T00:00:00Z";
    let target = env!("BUSBAR_TEST_TARGET");
    let spec = work.join("keys-spec.json");
    std::fs::write(
        &spec,
        format!(
            "{{\"version\":1,\"expires\":\"{expires}\",\"signers\":[\"ed25519:{}\"],\"threshold\":1}}",
            public_key(&signer)
        ),
    )
    .expect("write the fixture keys specification");
    let keys_signed = work.join("keys-signed.json");
    run(Command::new(packer)
        .arg("keys-doc")
        .arg("--spec")
        .arg(spec)
        .arg("--out")
        .arg(&keys_signed));
    let keys = work.join("keys.json");
    envelope(packer, &keys_signed, &keys, &root);

    let release_signed = work.join("release-signed.json");
    run(Command::new(packer)
        .args(["release-manifest", "--version", "1", "--expires", expires])
        .arg("--out")
        .arg(&release_signed)
        .arg(format!("{}={target}", archive.display())));
    let release = work.join("release.json");
    envelope(packer, &release_signed, &release, &signer);

    let root_public = public_key(&root);
    let sealed = work.join("sealed.tar.gz");
    run(Command::new(packer)
        .arg("seal")
        .arg(archive)
        .arg("--keys-doc")
        .arg(keys)
        .arg("--release")
        .arg(release)
        .args(["--target", target, "--keys", &root_public])
        .arg("--out")
        .arg(&sealed));
    std::fs::rename(sealed, archive).expect("replace the unsigned archive with its verified seal");
    root_public
}
