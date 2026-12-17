pub mod batch_membership;
pub mod batch_ownership;
pub mod config;
pub mod conservation;
pub mod membership;
pub mod nullifier;
pub mod ownership;
pub mod spend;

pub use config::AsteriasConfig;
/// Convenience alias for a Plonky3 proof over the Asterias-Q STARK config.
pub type AsteriasProof = p3_uni_stark::Proof<AsteriasConfig>;
/// Concrete verification error type for the Asterias-Q STARK config.
pub type VerificationError =
    p3_uni_stark::VerificationError<p3_uni_stark::PcsError<AsteriasConfig>>;

/// Encode a single proof to bytes using postcard (compact, deterministic binary format).
pub fn encode_proof(proof: &AsteriasProof) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("AsteriasProof serialization")
}

/// Decode a proof from bytes previously produced by [`encode_proof`].
pub fn decode_proof(bytes: &[u8]) -> Result<AsteriasProof, postcard::Error> {
    postcard::from_bytes(bytes)
}
