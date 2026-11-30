//! Proof-system configuration, the circuit identifier, and prove / verify.
//!
//! Plonky3 `p3-uni-stark` over KoalaBear with the hiding FRI PCS (`HidingFriPcs`) and salted
//! Keccak-256 Merkle trees. Every parameter is a constant of this file and is part of the
//! circuit identifier, which seeds the Fiat-Shamir transcript.
use std::sync::OnceLock;

use p3_challenger::{HashChallenger, SerializingChallenger32};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::BinomialExtensionField;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_keccak::{Keccak256Hash, KeccakF};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, PaddingFreeSponge, SerializingHasher};
use p3_uni_stark::{
    AirLayout, ConjecturedSecurity, LegacySecurity, OpeningShape, Proof, ProvenSecurity, StarkConfig,
    StarkSecurityParams, get_max_constraint_degree, prove, verify,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use sha2::{Digest as _, Sha256};

use crate::air::SpendAir;
use crate::check;
use crate::field::{F, P};
use crate::layout::*;
use crate::statement::{Statement, validate_journal};
use crate::witness::{Witness, check_witness};

// ---------------------------------------------------------------- parameters (all pinned)
pub const LOG_BLOWUP: usize = 2;
pub const NUM_QUERIES: usize = 44;
pub const QUERY_POW_BITS: usize = 16;
pub const COMMIT_POW_BITS: usize = 0;
pub const BATCH_POW_BITS: usize = 0;
pub const OOD_POW_BITS: usize = 0;
pub const LOG_FINAL_POLY_LEN: usize = 0;
pub const MAX_LOG_ARITY: usize = 1;
pub const NUM_RANDOM_CODEWORDS: usize = 4;
pub const SALT_ELEMS: usize = 4;
pub const EXT_DEGREE: usize = 4;
/// log2 of the committed trace height: 128 rows, doubled by the hiding PCS.
pub const PROOF_DEGREE_BITS: usize = LOG_N + 1;
/// bits of the challenge field (KoalaBear^4) and Keccak-256 collision resistance, for the estimator
pub const MODULUS_BITS: usize = 124;
pub const COLLISION_BITS: usize = 128;

pub const PROOF_MAGIC: &[u8; 4] = b"LPV5";
/// Nodes refuse a larger proof before verifying (FORMAT.md section 11). Measured proofs are
/// about 140 KB (fixed structure; the postcard varints of field elements make the length vary
/// by a few hundred bytes); 256 KiB leaves a wide margin.
pub const MAX_PROOF_BYTES: usize = 256 * 1024;
pub const LIBRARY: &str = "Plonky3 0d803737b681774186cd283b1fd2d8e493655c82 p3-uni-stark";
pub const PARAMETER_SET: &str = "lathen-v5/koalabear-ext4/keccak256/hiding-fri/blowup4-q44-pow16/1";

type Val = F;
type Challenge = BinomialExtensionField<Val, 4>;
type ByteHash = Keccak256Hash;
type U64Hash = PaddingFreeSponge<KeccakF, 25, 17, 4>;
type FieldHash = SerializingHasher<U64Hash>;
type MyCompress = CompressionFunctionFromHasher<U64Hash, 2, 4>;
const VL: usize = p3_keccak::VECTOR_LEN;
type HValMmcs = MerkleTreeHidingMmcs<[Val; VL], [u64; VL], FieldHash, MyCompress, StdRng, 2, 4, SALT_ELEMS>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, HValMmcs>;
type Challenger = SerializingChallenger32<Val, HashChallenger<u8, ByteHash, 32>>;
type Dft = Radix2DitParallel<Val>;
type Pcs = HidingFriPcs<Val, Dft, HValMmcs, ChallengeMmcs, StdRng>;
pub type SC = StarkConfig<Pcs, Challenge, Challenger>;
pub type StarkProof = Proof<SC>;

fn fri_params(mmcs: ChallengeMmcs) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: BATCH_POW_BITS,
        commit_proof_of_work_bits: COMMIT_POW_BITS,
        query_proof_of_work_bits: QUERY_POW_BITS,
        mmcs,
    }
}

/// `seed`: 64 bytes of masking randomness (prover) — the verifier passes zeros, it draws nothing.
/// `transcript_seed`: the bytes the Fiat-Shamir transcript starts from (the circuit identifier).
fn config(seed: &[u8; 64], transcript_seed: &[u8]) -> SC {
    let byte_hash = ByteHash {};
    let u64_hash = U64Hash::new(KeccakF {});
    let field_hash = FieldHash::new(u64_hash);
    let compress = MyCompress::new(u64_hash);
    let mut s1 = [0u8; 32];
    let mut s2 = [0u8; 32];
    s1.copy_from_slice(&seed[..32]);
    s2.copy_from_slice(&seed[32..]);
    let val_mmcs = HValMmcs::new(field_hash, compress, 0, StdRng::from_seed(s1));
    let ch_mmcs = ChallengeMmcs::new(val_mmcs.clone());
    let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params(ch_mmcs), NUM_RANDOM_CODEWORDS, StdRng::from_seed(s2));
    let challenger = Challenger::from_hasher(transcript_seed.to_vec(), byte_hash);
    StarkConfig::new(pcs, challenger).with_ood_proof_of_work_bits(OOD_POW_BITS)
}

// ---------------------------------------------------------------- circuit identifier

fn stream(label: &[u8], n: usize) -> Vec<F> {
    // deterministic field elements from SHA-256 in counter mode (fingerprint points only)
    let mut out = Vec::with_capacity(n);
    let mut ctr = 0u64;
    while out.len() < n {
        let mut h = Sha256::new();
        h.update(label);
        h.update(ctr.to_le_bytes());
        let d = h.finalize();
        for c in d.chunks(4) {
            if out.len() < n {
                out.push(F::from_u32(u32::from_le_bytes([c[0], c[1], c[2], c[3]]) % P));
            }
        }
        ctr += 1;
    }
    out
}

/// SHA-256 over: label, library, parameters, shape, the program columns, the Poseidon2 round
/// constants, and the values of every constraint polynomial at four fixed pseudorandom points
/// (local row, next row, public inputs, program values, row selectors).
pub fn compute_circuit_id(air: &SpendAir) -> [u8; 32] {
    check_program();
    let mut h = Sha256::new();
    let put = |h: &mut Sha256, b: &[u8]| {
        h.update((b.len() as u64).to_le_bytes());
        h.update(b);
    };
    put(&mut h, b"lathen-stark-v5/circuit-id/1");
    put(&mut h, LIBRARY.as_bytes());
    put(&mut h, PARAMETER_SET.as_bytes());
    for v in [
        P as u64,
        EXT_DEGREE as u64,
        LOG_BLOWUP as u64,
        NUM_QUERIES as u64,
        QUERY_POW_BITS as u64,
        COMMIT_POW_BITS as u64,
        BATCH_POW_BITS as u64,
        OOD_POW_BITS as u64,
        LOG_FINAL_POLY_LEN as u64,
        MAX_LOG_ARITY as u64,
        NUM_RANDOM_CODEWORDS as u64,
        SALT_ELEMS as u64,
        PROOF_DEGREE_BITS as u64,
        N_ROWS as u64,
        WIDTH as u64,
        NUM_PV as u64,
        NUM_FLAGS as u64,
        check::count_p2() as u64,
        check::count_glue() as u64,
    ] {
        h.update(v.to_le_bytes());
    }
    put(&mut h, b"keccak256-merkle-salted/keccak256-challenger/serializing32");
    let felts = |h: &mut Sha256, xs: &[F]| {
        h.update((xs.len() as u64).to_le_bytes());
        for x in xs {
            h.update(x.as_canonical_u32().to_le_bytes());
        }
    };
    for col in air.periodic_table() {
        felts(&mut h, col);
    }
    let rc = crate::air::round_constants();
    for r in rc.beginning_full_round_constants() {
        felts(&mut h, r);
    }
    felts(&mut h, rc.partial_round_constants());
    for r in rc.ending_full_round_constants() {
        felts(&mut h, r);
    }
    for point in 0u8..4 {
        let xs = stream(&[b"lathen-stark-v5/fingerprint/".as_slice(), &[point]].concat(), 2 * WIDTH + NUM_PV + NUM_FLAGS + 3);
        let (local, rest) = xs.split_at(WIDTH);
        let (next, rest) = rest.split_at(WIDTH);
        let (pv, rest) = rest.split_at(NUM_PV);
        let (per, sels) = rest.split_at(NUM_FLAGS);
        let vals = check::eval_constraints(air, local, next, pv, per, sels[0], sels[1], sels[2]);
        felts(&mut h, &vals);
    }
    h.finalize().into()
}

/// The circuit identifier of this build (hex in `circuit_id_hex`).
pub fn circuit_id() -> &'static [u8; 32] {
    static ID: OnceLock<[u8; 32]> = OnceLock::new();
    ID.get_or_init(|| compute_circuit_id(&SpendAir::new()))
}

pub fn circuit_id_hex() -> String {
    circuit_id().iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------------- low level (raw trace, raw public inputs)

/// Proves an arbitrary trace against arbitrary public inputs. Honest callers use [`prove`];
/// this entry exists so that tests can feed inconsistent traces to the prover.
pub fn prove_raw(air: &SpendAir, trace: Vec<F>, pv: &[F], seed: &[u8; 64], transcript_seed: &[u8]) -> Result<StarkProof, String> {
    assert_eq!(trace.len(), N_ROWS * WIDTH);
    let cfg = config(seed, transcript_seed);
    let m = RowMajorMatrix::new(trace, WIDTH);
    prove(&cfg, air, m, pv).map_err(|e| format!("proving failed: {e:?}"))
}

/// The bare STARK check. **Not** what a node calls: it knows nothing about the journal.
pub fn verify_raw(air: &SpendAir, proof: &StarkProof, pv: &[F], transcript_seed: &[u8]) -> Result<(), String> {
    if proof.degree_bits != PROOF_DEGREE_BITS {
        return Err("proof for another trace height".into());
    }
    if pv.len() != NUM_PV {
        return Err("public input count".into());
    }
    let cfg = config(&[0u8; 64], transcript_seed);
    verify(&cfg, air, proof, pv).map_err(|e| format!("invalid proof: {e:?}"))
}

pub fn proof_to_bytes(p: &StarkProof) -> Vec<u8> {
    let mut out = PROOF_MAGIC.to_vec();
    out.extend_from_slice(&postcard::to_allocvec(p).expect("proof serialisation"));
    out
}

pub fn proof_from_bytes(b: &[u8]) -> Result<StarkProof, String> {
    if b.len() > MAX_PROOF_BYTES {
        return Err("proof too large".into());
    }
    if b.len() < 4 || &b[..4] != PROOF_MAGIC {
        return Err("proof wire domain".into());
    }
    let (p, rest) = postcard::take_from_bytes::<StarkProof>(&b[4..]).map_err(|_| "malformed proof".to_string())?;
    if !rest.is_empty() {
        return Err("trailing proof bytes".into());
    }
    Ok(p)
}

// ---------------------------------------------------------------- the API

#[derive(Debug)]
pub struct Proved {
    pub journal: Vec<u8>,
    pub proof: Vec<u8>,
}

/// Pre-checks the witness (named reason on refusal), then proves. `seed` is 64 bytes from the
/// platform CSPRNG; it only masks the proof.
pub fn prove_with_seed(witness_bytes: &[u8], seed: &[u8; 64]) -> Result<Proved, String> {
    let w = check_witness(witness_bytes).map_err(|r| r.to_string())?;
    w.statement.validate().map_err(|r| r.to_string())?;
    prove_witness_unchecked(&w, seed)
}

/// Proves without the pre-check (tests and the malicious-prover harness).
pub fn prove_witness_unchecked(w: &Witness, seed: &[u8; 64]) -> Result<Proved, String> {
    let air = SpendAir::new();
    let trace = crate::trace::honest_trace(w);
    let pv = w.statement.public_values();
    let proof = prove_raw(&air, trace, &pv, seed, circuit_id())?;
    Ok(Proved { journal: w.statement.encode(), proof: proof_to_bytes(&proof) })
}

/// What every consumer calls: statement validation (the public-only rules), then the proof.
pub fn verify_journal(journal: &[u8], proof: &[u8]) -> Result<Statement, String> {
    let s = validate_journal(journal).map_err(|r| r.to_string())?;
    let p = proof_from_bytes(proof)?;
    let pv = s.public_values();
    let air = SpendAir::new();
    #[cfg(not(target_arch = "wasm32"))]
    {
        // a malformed proof must be a refusal, never a crash
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| verify_raw(&air, &p, &pv, circuit_id())));
        match r {
            Ok(v) => v?,
            Err(_) => return Err("invalid proof: verifier panicked".into()),
        }
    }
    #[cfg(target_arch = "wasm32")]
    verify_raw(&air, &p, &pv, circuit_id())?;
    Ok(s)
}

/// SHA-256 of the honest trace cells and of the public-input vector (differential tests).
pub fn trace_digest(witness_bytes: &[u8]) -> Result<String, String> {
    let w = check_witness(witness_bytes).map_err(|r| r.to_string())?;
    let mut h = Sha256::new();
    for x in crate::trace::honest_trace(&w) {
        h.update(x.as_canonical_u32().to_le_bytes());
    }
    for x in w.statement.public_values() {
        h.update(x.as_canonical_u32().to_le_bytes());
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

// ---------------------------------------------------------------- reporting

#[derive(Debug, Clone)]
pub struct SecurityReport {
    pub conjectured_bits: usize,
    pub legacy_bits: usize,
    pub proven_bits: usize,
    pub max_constraint_degree: usize,
}

pub fn security_report() -> SecurityReport {
    let air = SpendAir::new();
    let cfg = config(&[0u8; 64], circuit_id());
    let _ = cfg;
    let byte = U64Hash::new(KeccakF {});
    let val_mmcs = HValMmcs::new(FieldHash::new(byte), MyCompress::new(byte), 0, StdRng::from_seed([0u8; 32]));
    let fp = fri_params(ChallengeMmcs::new(val_mmcs));
    let dom = TwoAdicMultiplicativeCoset::new(Val::ONE, LOG_N).unwrap();
    let layout = AirLayout::from_air::<Val>(&air);
    let sp = StarkSecurityParams::from_air::<Val, Challenge, _>(
        fp.security_regime(),
        &air,
        layout,
        dom,
        MODULUS_BITS,
        COLLISION_BITS,
        2,
        OpeningShape::hiding(NUM_RANDOM_CODEWORDS),
        fp.grinding_sites(),
    );
    SecurityReport {
        conjectured_bits: ConjecturedSecurity::compute_from_params(&sp, PROOF_DEGREE_BITS).security_bits as usize,
        legacy_bits: LegacySecurity::compute_from_params(&sp, PROOF_DEGREE_BITS).security_bits as usize,
        proven_bits: ProvenSecurity::compute_from_proof(PROOF_DEGREE_BITS, &sp).security_bits() as usize,
        max_constraint_degree: get_max_constraint_degree::<Val, _>(&air, layout, N_ROWS),
    }
}
