#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
//! PQM-1 known-answer tests for the public crate surface.

use pqm1::{
    generate_mnemonic, mnemonic_to_mldsa65_seed, Pqm1Error, Pqm1Payload, Pqm1Profile,
    ML_DSA_65_SEED_LEN, PQM1_ALGO_TAG_MLDSA65, PQM1_ALGO_TAG_MLDSA87_RESERVED, PQM1_ENTROPY_LEN,
    PQM1_PAYLOAD_LEN, PQM1_V1_MNEMONIC_WORDS, PQM1_VERSION_V1,
};
use rand_core::{RngCore, SeedableRng};

struct KatRng(u64);

impl KatRng {
    fn seeded(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64_(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

impl RngCore for KatRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64_() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.next_u64_()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let mut i = 0;
        while i < dest.len() {
            let chunk = self.next_u64_().to_le_bytes();
            let take = core::cmp::min(8, dest.len() - i);
            dest[i..i + take].copy_from_slice(&chunk[..take]);
            i += take;
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl SeedableRng for KatRng {
    type Seed = [u8; 8];

    fn from_seed(seed: Self::Seed) -> Self {
        Self(u64::from_le_bytes(seed))
    }
}

#[test]
fn payload_assemble_and_destructure_round_trip() {
    let entropy = [0xAB; PQM1_ENTROPY_LEN];
    let payload = Pqm1Payload::assemble(PQM1_ALGO_TAG_MLDSA65, PQM1_VERSION_V1, entropy);
    assert_eq!(payload.algo(), PQM1_ALGO_TAG_MLDSA65);
    assert_eq!(payload.version(), PQM1_VERSION_V1);
    assert_eq!(payload.entropy(), entropy);

    let bytes = payload.as_bytes();
    assert_eq!(bytes[0], PQM1_ALGO_TAG_MLDSA65);
    assert_eq!(bytes[1], PQM1_VERSION_V1);
    assert_eq!(&bytes[2..], &entropy[..]);

    let parsed = Pqm1Payload::parse(&bytes).unwrap();
    assert_eq!(parsed.as_bytes(), bytes);
}

#[test]
fn zero_entropy_golden_vector_pins_phrase_and_seed() {
    let payload = Pqm1Payload::assemble(PQM1_ALGO_TAG_MLDSA65, PQM1_VERSION_V1, [0u8; 30]);
    let mnemonic = payload.to_mnemonic().unwrap();
    assert_eq!(
        mnemonic,
        "absurd amount abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon armor"
    );

    let parsed = Pqm1Payload::from_mnemonic(&mnemonic).unwrap();
    assert_eq!(parsed.as_bytes(), payload.as_bytes());

    let seed = parsed.derive_mldsa65_seed();
    assert_eq!(seed.len(), ML_DSA_65_SEED_LEN);
    assert_eq!(
        hex::encode(*seed),
        "702a8a03782a09ba48c47db14a5a8d60c3ae45a1e62bbd624b15c56b54a9d169"
    );

    let seed_from_helper = mnemonic_to_mldsa65_seed(&mnemonic).unwrap();
    assert_eq!(&*seed, &*seed_from_helper);
}

#[test]
fn profile_domain_separates_adopters() {
    let payload = Pqm1Payload::assemble(PQM1_ALGO_TAG_MLDSA65, PQM1_VERSION_V1, [0x22; 30]);

    let mono = payload.derive_mldsa65_seed();
    assert_eq!(
        hex::encode(*mono),
        "595f28d7f4587e21b4dbee30785578580197ceb330f33981ca88d4332dece31e"
    );

    let near = payload.derive_mldsa65_seed_with_profile(Pqm1Profile {
        mldsa65_domain_tag: b"near.pqm1.v1.mldsa65",
    });
    assert_ne!(&*mono, &*near);
}

#[test]
fn generate_mnemonic_uses_injected_entropy() {
    let mut rng = KatRng::seeded(0x42);
    let mnemonic = generate_mnemonic(&mut rng).unwrap();
    assert_eq!(mnemonic.split_whitespace().count(), PQM1_V1_MNEMONIC_WORDS);

    let parsed = Pqm1Payload::from_mnemonic(&mnemonic).unwrap();
    assert_eq!(parsed.algo(), PQM1_ALGO_TAG_MLDSA65);
    assert_eq!(parsed.version(), PQM1_VERSION_V1);
}

#[test]
fn rejects_bad_payloads_and_malformed_mnemonics() {
    assert_eq!(
        Pqm1Payload::parse(&[0x01, 0x01]).unwrap_err(),
        Pqm1Error::PayloadLength { got: 2 }
    );

    let mut unsupported_algo = [0u8; PQM1_PAYLOAD_LEN];
    unsupported_algo[0] = PQM1_ALGO_TAG_MLDSA87_RESERVED;
    unsupported_algo[1] = PQM1_VERSION_V1;
    assert_eq!(
        Pqm1Payload::parse(&unsupported_algo).unwrap_err(),
        Pqm1Error::UnsupportedAlgo {
            got: PQM1_ALGO_TAG_MLDSA87_RESERVED
        }
    );

    let mut unsupported_version = [0u8; PQM1_PAYLOAD_LEN];
    unsupported_version[0] = PQM1_ALGO_TAG_MLDSA65;
    unsupported_version[1] = 0x99;
    assert_eq!(
        Pqm1Payload::parse(&unsupported_version).unwrap_err(),
        Pqm1Error::UnsupportedVersion { got: 0x99 }
    );

    assert!(matches!(
        Pqm1Payload::from_mnemonic("abandon abandon"),
        Err(Pqm1Error::Bip39Decode(_))
    ));
}

#[test]
fn display_redacts_entropy() {
    let payload = Pqm1Payload::assemble(PQM1_ALGO_TAG_MLDSA65, PQM1_VERSION_V1, [0xCC; 30]);
    let rendered = payload.to_string();
    assert!(rendered.contains("algo: 0x01"));
    assert!(rendered.contains("version: 0x01"));
    assert!(rendered.contains("entropy: <30 bytes>"));
    assert!(!rendered.contains("cccc"));
}
