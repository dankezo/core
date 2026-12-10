//! Differential + known-answer tests for the hash admission gate (#79).
//!
//! KAT digests below are the published NIST values (FIPS 180-4 SHA-256 and
//! FIPS 202 SHA3-256 / SHAKE256 examples, including the 56-byte NIST message
//! and the 1,000,000 x 'a' long-message vectors), cross-checked against an
//! independent implementation before being pinned here.

use crypto_diff::*;

/// Deterministic xorshift64* corpus generator. Fixed seed: the corpus is
/// byte-identical on every run and platform, no RNG dependency needed.
struct Corpus(u64);

impl Corpus {
    fn fill(&mut self, buf: &mut [u8]) {
        for byte in buf.iter_mut() {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            *byte = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 56) as u8;
        }
    }
}

fn unhex(s: &str) -> [u8; 32] {
    assert_eq!(s.len(), 64);
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// (input, sha256, sha3-256, shake256-32) known-answer rows. Boundary rows
/// cover the 136-byte Keccak rate, the 144-byte baseline header and the
/// 176-byte MMR-header candidate from #72.
fn kat_rows() -> Vec<(Vec<u8>, &'static str, &'static str, &'static str)> {
    vec![
        (
            Vec::new(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
            "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
        ),
        (
            b"abc".to_vec(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
            "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_vec(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376",
            "4d8c2dd2435a0128eefbb8c36f6f87133a7911e18d979ee1ae6be5d4fd2e3329",
        ),
        (
            vec![b'a'; 136],
            "6f0e44b9ce4ea61d52a3479c10f60ef916937f799f11964b7f1c7771063905c4",
            "3fc5559f14db8e453a0a3091edbd2bc25e11528d81c66fa570a4efdcc2695ee1",
            "8fcc5a08f0a1f6827c9cf64ee8d16e0443106359ca6c8efd230759256f44996a",
        ),
        (
            vec![b'a'; 144],
            "b71df3b2ce77a2e2d78f7a7b91bf8868b61be0e8a12d300b1300b140d7fada13",
            "fe4206d88b37fb533f957c384ad50f2a7cb86a74eb53e4e591f1c07d5c719dcf",
            "6239d38a4a232cce693451d56723e63c7219ebe4aff434a8a694dd6f2a03b2c8",
        ),
        (
            vec![b'a'; 176],
            "4e85880044257f9b69a1368115d2f2d9940cc6d767f6dd68cecdf38c87ea3570",
            "58c544c4ef4ad593b2dad6560562a969ce0982be7e675b438abc526544c7d334",
            "9bb4e02bf3bf0e3a645bf145d60d6079b36d2ee5025e277e304752ed433c88a3",
        ),
        (
            vec![b'a'; 1_000_000],
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            "5c8875ae474a3634ba4fd55ec85bffd661f32aca75c6d699d0cdcb6c115891c1",
            "3578a7a4ca9137569cdf76ed617d31bb994fca9c1bbf8b184013de8234dfd13a",
        ),
    ]
}

#[test]
fn known_answer_vectors_all_implementations() {
    for (input, sha256, sha3, shake) in kat_rows() {
        let len = input.len();
        assert_eq!(
            sha256_libcrux(&input),
            unhex(sha256),
            "libcrux sha256 len={len}"
        );
        assert_eq!(
            sha256_rustcrypto(&input),
            unhex(sha256),
            "rustcrypto sha256 len={len}"
        );
        assert_eq!(
            sha256_pq_bench(&input),
            unhex(sha256),
            "pq-bench sha256 len={len}"
        );
        assert_eq!(
            sha3_256_libcrux(&input),
            unhex(sha3),
            "libcrux sha3-256 len={len}"
        );
        assert_eq!(
            sha3_256_rustcrypto(&input),
            unhex(sha3),
            "rustcrypto sha3-256 len={len}"
        );
        assert_eq!(
            shake256_32_libcrux(&input),
            unhex(shake),
            "libcrux shake256 len={len}"
        );
        assert_eq!(
            shake256_32_rustcrypto(&input),
            unhex(shake),
            "rustcrypto shake256 len={len}"
        );
    }
}

#[test]
fn differential_corpus_every_length_0_to_4096() {
    let mut corpus = Corpus(0x9E37_79B9_7F4A_7C15);
    let mut buf = vec![0u8; 4096];
    corpus.fill(&mut buf);
    for len in 0..=4096usize {
        let input = &buf[..len];
        assert_eq!(
            sha3_256_libcrux(input),
            sha3_256_rustcrypto(input),
            "sha3-256 divergence at len={len}"
        );
        assert_eq!(
            shake256_32_libcrux(input),
            shake256_32_rustcrypto(input),
            "shake256 divergence at len={len}"
        );
        let expected = sha256_rustcrypto(input);
        assert_eq!(
            sha256_libcrux(input),
            expected,
            "libcrux sha256 divergence at len={len}"
        );
        assert_eq!(
            sha256_pq_bench(input),
            expected,
            "pq-bench sha256 divergence at len={len}"
        );
    }
}

/// Feed `input` to a chunked hasher in `chunk`-byte pieces, with an empty
/// update interleaved before every piece.
fn chunked<F: FnMut(&[u8])>(input: &[u8], chunk: usize, mut update: F) {
    update(&[]);
    for piece in input.chunks(chunk) {
        update(&[]);
        update(piece);
    }
    update(&[]);
}

#[test]
fn streaming_chunked_matches_one_shot() {
    use sha2::Digest as _;

    let mut corpus = Corpus(0xD1B5_4A32_D192_ED03);
    let mut buf = vec![0u8; 1024];
    corpus.fill(&mut buf);

    for chunk in [1usize, 3, 63, 64, 65, 135, 136, 137, 1024] {
        // libcrux SHA3-256 streaming
        let mut h = libcrux_sha3::Sha3_256Hasher::new();
        chunked(&buf, chunk, |p| h.update(p).unwrap());
        assert_eq!(
            h.finish_to_owned(),
            sha3_256_libcrux(&buf),
            "libcrux sha3 chunk={chunk}"
        );

        // RustCrypto SHA3-256 streaming
        let mut h = sha3::Sha3_256::new();
        chunked(&buf, chunk, |p| h.update(p));
        assert_eq!(
            <[u8; 32]>::from(h.finalize()),
            sha3_256_rustcrypto(&buf),
            "rustcrypto sha3 chunk={chunk}"
        );

        // libcrux SHA-256 streaming (finish is non-consuming; see reset test)
        let mut h = libcrux_sha2::Sha256::new();
        chunked(&buf, chunk, |p| {
            use libcrux_sha2::Digest as _;
            h.update(p)
        });
        let mut out = [0u8; 32];
        {
            use libcrux_sha2::Digest as _;
            h.finish(&mut out);
        }
        assert_eq!(out, sha256_libcrux(&buf), "libcrux sha256 chunk={chunk}");

        // RustCrypto SHA-256 streaming
        let mut h = sha2::Sha256::new();
        chunked(&buf, chunk, |p| h.update(p));
        assert_eq!(
            <[u8; 32]>::from(h.finalize()),
            sha256_rustcrypto(&buf),
            "rustcrypto sha256 chunk={chunk}"
        );

        // pq-bench SHA-256 streaming
        let mut h = pq_bench::sha256::Sha256::new();
        chunked(&buf, chunk, |p| h.update(p));
        assert_eq!(
            h.finalize(),
            sha256_pq_bench(&buf),
            "pq-bench sha256 chunk={chunk}"
        );
    }
}

#[test]
fn reset_and_repeated_finalize_cycles() {
    use sha2::Digest as _;

    let a = b"first message";
    let b = b"second, longer message that crosses a block boundary ------------------";

    // libcrux SHA3-256: reset discards absorbed input.
    let mut h = libcrux_sha3::Sha3_256Hasher::new();
    h.update(a).unwrap();
    h.reset();
    h.update(b).unwrap();
    assert_eq!(h.finish_to_owned(), sha3_256_libcrux(b));

    // RustCrypto SHA3-256: finalize_reset, then reuse.
    let mut h = sha3::Sha3_256::new();
    h.update(a);
    assert_eq!(<[u8; 32]>::from(h.finalize_reset()), sha3_256_rustcrypto(a));
    h.update(b);
    assert_eq!(<[u8; 32]>::from(h.finalize()), sha3_256_rustcrypto(b));

    // libcrux SHA-256: finish is non-consuming (state can be extended),
    // reset returns to the empty state.
    {
        use libcrux_sha2::Digest as _;
        let mut h = libcrux_sha2::Sha256::new();
        h.update(a);
        let mut out = [0u8; 32];
        h.finish(&mut out);
        assert_eq!(out, sha256_libcrux(a));
        h.finish(&mut out);
        assert_eq!(out, sha256_libcrux(a), "repeated finish must be stable");
        h.reset();
        h.update(b);
        h.finish(&mut out);
        assert_eq!(out, sha256_libcrux(b));
    }

    // RustCrypto SHA-256: finalize_reset, then reuse.
    let mut h = sha2::Sha256::new();
    h.update(a);
    assert_eq!(<[u8; 32]>::from(h.finalize_reset()), sha256_rustcrypto(a));
    h.update(b);
    assert_eq!(<[u8; 32]>::from(h.finalize()), sha256_rustcrypto(b));
}

#[test]
fn unaligned_subslices_agree() {
    let mut corpus = Corpus(0xA076_1D64_78BD_642F);
    let mut buf = vec![0u8; 512];
    corpus.fill(&mut buf);
    for offset in 1..16usize {
        for len in [0usize, 1, 55, 56, 64, 135, 136, 144, 176, 256] {
            let input = &buf[offset..offset + len];
            assert_eq!(
                sha3_256_libcrux(input),
                sha3_256_rustcrypto(input),
                "sha3 off={offset} len={len}"
            );
            assert_eq!(
                shake256_32_libcrux(input),
                shake256_32_rustcrypto(input),
                "shake off={offset} len={len}"
            );
            assert_eq!(
                sha256_libcrux(input),
                sha256_rustcrypto(input),
                "sha256 off={offset} len={len}"
            );
            assert_eq!(
                sha256_pq_bench(input),
                sha256_rustcrypto(input),
                "pq-bench off={offset} len={len}"
            );
        }
    }
}
