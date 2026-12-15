// SPDX-License-Identifier: Apache-2.0

//! First-party admission fixtures use the same root -> keys -> release -> artifact chain as a
//! release. Like core's `sign::seal_test_artifact`, only the fixture's public root is given to the
//! test harness; production roots, publisher identity and verification rules are untouched.

use std::io::Read;
use std::path::Path;
use std::process::Command;

/// Minimal test-only RFC 8032 Ed25519 signer (pure std, zero crypto crates).
mod ed25519 {
    type Gf = [i64; 16];

    const K512: [u64; 80] = [
        0x428a_2f98_d728_ae22,
        0x7137_4491_23ef_65cd,
        0xb5c0_fbcf_ec4d_3b2f,
        0xe9b5_dba5_8189_dbbc,
        0x3956_c25b_f348_b538,
        0x59f1_11f1_b605_d019,
        0x923f_82a4_af19_4f9b,
        0xab1c_5ed5_da6d_8118,
        0xd807_aa98_a303_0242,
        0x1283_5b01_4570_6fbe,
        0x2431_85be_4ee4_b28c,
        0x550c_7dc3_d5ff_b4e2,
        0x72be_5d74_f27b_896f,
        0x80de_b1fe_3b16_96b1,
        0x9bdc_06a7_25c7_1235,
        0xc19b_f174_cf69_2694,
        0xe49b_69c1_9ef1_4ad2,
        0xefbe_4786_384f_25e3,
        0x0fc1_9dc6_8b8c_d5b5,
        0x240c_a1cc_77ac_9c65,
        0x2de9_2c6f_592b_0275,
        0x4a74_84aa_6ea6_e483,
        0x5cb0_a9dc_bd41_fbd4,
        0x76f9_88da_8311_53b5,
        0x983e_5152_ee66_dfab,
        0xa831_c66d_2db4_3210,
        0xb003_27c8_98fb_213f,
        0xbf59_7fc7_beef_0ee4,
        0xc6e0_0bf3_3da8_8fc2,
        0xd5a7_9147_930a_a725,
        0x06ca_6351_e003_826f,
        0x1429_2967_0a0e_6e70,
        0x27b7_0a85_46d2_2ffc,
        0x2e1b_2138_5c26_c926,
        0x4d2c_6dfc_5ac4_2aed,
        0x5338_0d13_9d95_b3df,
        0x650a_7354_8baf_63de,
        0x766a_0abb_3c77_b2a8,
        0x81c2_c92e_47ed_aee6,
        0x9272_2c85_1482_353b,
        0xa2bf_e8a1_4cf1_0364,
        0xa81a_664b_bc42_3001,
        0xc24b_8b70_d0f8_9791,
        0xc76c_51a3_0654_be30,
        0xd192_e819_d6ef_5218,
        0xd699_0624_5565_a910,
        0xf40e_3585_5771_202a,
        0x106a_a070_32bb_d1b8,
        0x19a4_c116_b8d2_d0c8,
        0x1e37_6c08_5141_ab53,
        0x2748_774c_df8e_eb99,
        0x34b0_bcb5_e19b_48a8,
        0x391c_0cb3_c5c9_5a63,
        0x4ed8_aa4a_e341_8acb,
        0x5b9c_ca4f_7763_e373,
        0x682e_6ff3_d6b2_b8a3,
        0x748f_82ee_5def_b2fc,
        0x78a5_636f_4317_2f60,
        0x84c8_7814_a1f0_ab72,
        0x8cc7_0208_1a64_39ec,
        0x90be_fffa_2363_1e28,
        0xa450_6ceb_de82_bde9,
        0xbef9_a3f7_b2c6_7915,
        0xc671_78f2_e372_532b,
        0xca27_3ece_ea26_619c,
        0xd186_b8c7_21c0_c207,
        0xeada_7dd6_cde0_eb1e,
        0xf57d_4f7f_ee6e_d178,
        0x06f0_67aa_7217_6fba,
        0x0a63_7dc5_a2c8_98a6,
        0x113f_9804_bef9_0dae,
        0x1b71_0b35_131c_471b,
        0x28db_77f5_2304_7d84,
        0x32ca_ab7b_40c7_2493,
        0x3c9e_be0a_15c9_bebc,
        0x431d_67c4_9c10_0d4c,
        0x4cc5_d4be_cb3e_42b6,
        0x597f_299c_fc65_7e2a,
        0x5fcb_6fab_3ad6_faec,
        0x6c44_198c_4a47_5817,
    ];

    fn sha512(parts: &[&[u8]]) -> [u8; 64] {
        let mut state: [u64; 8] = [
            0x6a09_e667_f3bc_c908,
            0xbb67_ae85_84ca_a73b,
            0x3c6e_f372_fe94_f82b,
            0xa54f_f53a_5f1d_36f1,
            0x510e_527f_ade6_82d1,
            0x9b05_688c_2b3e_6c1f,
            0x1f83_d9ab_fb41_bd6b,
            0x5be0_cd19_137e_2179,
        ];
        let mut block = [0_u8; 128];
        let mut filled = 0_usize;
        let mut total_len = 0_u128;
        for part in parts {
            total_len += part.len() as u128;
            for &byte in *part {
                block[filled] = byte;
                filled += 1;
                if filled == 128 {
                    compress512(&mut state, &block);
                    filled = 0;
                }
            }
        }
        let bits = total_len.wrapping_mul(8);
        block[filled] = 0x80;
        filled += 1;
        if filled > 112 {
            block[filled..].fill(0);
            compress512(&mut state, &block);
            filled = 0;
        }
        block[filled..112].fill(0);
        block[112..].copy_from_slice(&bits.to_be_bytes());
        compress512(&mut state, &block);
        let mut out = [0_u8; 64];
        for (word, chunk) in state.iter().zip(out.as_chunks_mut::<8>().0) {
            *chunk = word.to_be_bytes();
        }
        out
    }

    fn compress512(state: &mut [u64; 8], block: &[u8; 128]) {
        let mut w = [0_u64; 80];
        for (word, chunk) in w.iter_mut().zip(block.as_chunks::<8>().0) {
            *word = u64::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for (k, wi) in K512.iter().zip(w.iter()) {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(*k)
                .wrapping_add(*wi);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, add) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(add);
        }
    }

    const D2: Gf = [
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0, 0xd130, 0xeef3, 0x80f2,
        0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406,
    ];
    const BX: Gf = [
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c, 0xdc5c, 0xfdd6, 0xe231,
        0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169,
    ];
    const BY: Gf = [
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    ];
    const GF0: Gf = [0; 16];
    const GF1: Gf = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    const L: [i64; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];

    fn car(o: &mut Gf) {
        for i in 0..16 {
            o[i] += 1 << 16;
            let c = o[i] >> 16;
            let next = if i < 15 { i + 1 } else { 0 };
            o[next] += c - 1 + if i == 15 { 37 * (c - 1) } else { 0 };
            o[i] -= c << 16;
        }
    }

    fn sel(p: &mut Gf, q: &mut Gf, b: i64) {
        let c = !(b - 1);
        for (pi, qi) in p.iter_mut().zip(q.iter_mut()) {
            let t = c & (*pi ^ *qi);
            *pi ^= t;
            *qi ^= t;
        }
    }

    fn pack25519(n: &Gf) -> [u8; 32] {
        let mut t = *n;
        car(&mut t);
        car(&mut t);
        car(&mut t);
        let mut m = GF0;
        for _ in 0..2 {
            m[0] = t[0] - 0xffed;
            for i in 1..15 {
                m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
                m[i - 1] &= 0xffff;
            }
            m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
            let b = (m[15] >> 16) & 1;
            m[14] &= 0xffff;
            sel(&mut t, &mut m, 1 - b);
        }
        let mut o = [0_u8; 32];
        for (chunk, &ti) in o.as_chunks_mut::<2>().0.iter_mut().zip(t.iter()) {
            chunk[0] = (ti & 0xff) as u8;
            chunk[1] = ((ti >> 8) & 0xff) as u8;
        }
        o
    }

    fn add_gf(a: &Gf, b: &Gf) -> Gf {
        let mut o = GF0;
        for ((dst, &ai), &bi) in o.iter_mut().zip(a.iter()).zip(b.iter()) {
            *dst = ai + bi;
        }
        o
    }

    fn sub_gf(a: &Gf, b: &Gf) -> Gf {
        let mut o = GF0;
        for ((dst, &ai), &bi) in o.iter_mut().zip(a.iter()).zip(b.iter()) {
            *dst = ai - bi;
        }
        o
    }

    fn mul_gf(a: &Gf, b: &Gf) -> Gf {
        let mut t = [0_i64; 31];
        for (i, &ai) in a.iter().enumerate() {
            for (j, &bj) in b.iter().enumerate() {
                t[i + j] += ai * bj;
            }
        }
        for i in 0..15 {
            t[i] += 38 * t[i + 16];
        }
        let mut o = GF0;
        o.copy_from_slice(&t[..16]);
        car(&mut o);
        car(&mut o);
        o
    }

    fn inv(i: &Gf) -> Gf {
        let mut c = *i;
        for a in (0..=253).rev() {
            c = mul_gf(&c, &c);
            if a != 2 && a != 4 {
                c = mul_gf(&c, i);
            }
        }
        c
    }

    fn add_pt(p: &mut [Gf; 4], q: &[Gf; 4]) {
        let a = mul_gf(&sub_gf(&p[1], &p[0]), &sub_gf(&q[1], &q[0]));
        let b = mul_gf(&add_gf(&p[0], &p[1]), &add_gf(&q[0], &q[1]));
        let c = mul_gf(&mul_gf(&p[3], &q[3]), &D2);
        let d_half = mul_gf(&p[2], &q[2]);
        let d = add_gf(&d_half, &d_half);
        let e = sub_gf(&b, &a);
        let f = sub_gf(&d, &c);
        let g = add_gf(&d, &c);
        let h = add_gf(&b, &a);
        p[0] = mul_gf(&e, &f);
        p[1] = mul_gf(&h, &g);
        p[2] = mul_gf(&g, &f);
        p[3] = mul_gf(&e, &h);
    }

    fn cswap(p: &mut [Gf; 4], q: &mut [Gf; 4], b: i64) {
        for (pi, qi) in p.iter_mut().zip(q.iter_mut()) {
            sel(pi, qi, b);
        }
    }

    fn scalarbase(s: &[u8; 32]) -> [Gf; 4] {
        let mut p = [GF0, GF1, GF1, GF0];
        let mut q = [BX, BY, GF1, mul_gf(&BX, &BY)];
        for i in (0..256).rev() {
            let b = i64::from((s[i >> 3] >> (i & 7)) & 1);
            cswap(&mut p, &mut q, b);
            add_pt(&mut q, &p);
            let p_copy = p;
            add_pt(&mut p, &p_copy);
            cswap(&mut p, &mut q, b);
        }
        p
    }

    fn pack_pt(p: &[Gf; 4]) -> [u8; 32] {
        let zi = inv(&p[2]);
        let tx = mul_gf(&p[0], &zi);
        let ty = mul_gf(&p[1], &zi);
        let mut r = pack25519(&ty);
        r[31] ^= (pack25519(&tx)[0] & 1) << 7;
        r
    }

    fn mod_l(x: &mut [i64; 64]) -> [u8; 32] {
        for i in (32..64).rev() {
            let mut carry = 0_i64;
            for j in (i - 32)..(i - 12) {
                x[j] += carry - 16 * x[i] * L[j - (i - 32)];
                carry = (x[j] + 128) >> 8;
                x[j] -= carry * 256;
            }
            x[i - 12] += carry;
            x[i] = 0;
        }
        let mut carry = 0_i64;
        let q = x[31] >> 4;
        for (xj, &lj) in x[..32].iter_mut().zip(L.iter()) {
            *xj += carry - q * lj;
            carry = *xj >> 8;
            *xj &= 255;
        }
        for (xj, &lj) in x[..32].iter_mut().zip(L.iter()) {
            *xj -= carry * lj;
        }
        let mut r = [0_u8; 32];
        for (i, ri) in r.iter_mut().enumerate() {
            x[i + 1] += x[i] >> 8;
            *ri = (x[i] & 255) as u8;
        }
        r
    }

    fn reduce(bytes: &[u8; 64]) -> [u8; 32] {
        let mut x = [0_i64; 64];
        for (xi, &b) in x.iter_mut().zip(bytes.iter()) {
            *xi = i64::from(b);
        }
        mod_l(&mut x)
    }

    pub(super) struct KeyPair {
        scalar: [u8; 32],
        prefix: [u8; 32],
        public: [u8; 32],
    }

    impl KeyPair {
        pub(super) fn from_seed(seed: [u8; 32]) -> Self {
            let mut d = sha512(&[&seed]);
            d[0] &= 248;
            d[31] &= 127;
            d[31] |= 64;
            let mut scalar = [0_u8; 32];
            scalar.copy_from_slice(&d[..32]);
            let mut prefix = [0_u8; 32];
            prefix.copy_from_slice(&d[32..]);
            let public = pack_pt(&scalarbase(&scalar));
            Self {
                scalar,
                prefix,
                public,
            }
        }

        pub(super) fn public_key(&self) -> &[u8; 32] {
            &self.public
        }

        pub(super) fn sign(&self, message: &[u8]) -> [u8; 64] {
            let r = reduce(&sha512(&[&self.prefix, message]));
            let r_enc = pack_pt(&scalarbase(&r));
            let h = reduce(&sha512(&[&r_enc, &self.public, message]));
            let mut x = [0_i64; 64];
            for (xi, &ri) in x[..32].iter_mut().zip(r.iter()) {
                *xi = i64::from(ri);
            }
            for (i, &hi) in h.iter().enumerate() {
                for (j, &sj) in self.scalar.iter().enumerate() {
                    x[i + j] += i64::from(hi) * i64::from(sj);
                }
            }
            let s_enc = mod_l(&mut x);
            let mut sig = [0_u8; 64];
            sig[..32].copy_from_slice(&r_enc);
            sig[32..].copy_from_slice(&s_enc);
            sig
        }
    }
}

fn key() -> ed25519::KeyPair {
    let mut seed = [0_u8; 32];
    std::fs::File::open("/dev/urandom")
        .expect("open /dev/urandom for fixture key seed")
        .read_exact(&mut seed)
        .expect("read 32 bytes for fixture key seed");
    ed25519::KeyPair::from_seed(seed)
}

fn public_key(key: &ed25519::KeyPair) -> String {
    hex::encode(key.public_key())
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

fn envelope(packer: &Path, signed: &Path, out: &Path, key: &ed25519::KeyPair) {
    let bytes = std::fs::read(signed).expect("read the packer's canonical signed bytes");
    let signature = signed.with_extension("signature");
    std::fs::write(&signature, key.sign(&bytes)).expect("write the fixture signature");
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
