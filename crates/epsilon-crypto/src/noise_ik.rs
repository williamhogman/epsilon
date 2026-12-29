//! Noise Protocol Framework rev 34 `Noise_IK_25519_ChaChaPoly_SHA256` re-exported from
//! [`mesh_crypto::noise_ik`] and specialized to Epsilon [`ProjectSlug`] certificate scopes.

use epsilon_proto::ProjectSlug;

pub use mesh_crypto::noise_ik::{
    CipherState, DEFAULT_FLIGHT1_SKEW_MS, DEFAULT_REPLAY_WINDOW_MS, Flight1ReplayCache,
    HkdfNoise3Outputs, MAX_FLIGHT1_BYTES, MAX_NOISE_MUX_PAYLOAD_BYTES, MIN_FLIGHT1_BYTES,
    MIN_NOISE_IK_MSG1_BYTES, MIN_NOISE_IK_MSG2_BYTES, NOISE_IK_PROTOCOL_NAME,
    NOISE_IK_SIGN_INPUT_LEN, NOISE_MUX_ALLOWED_FLAGS_MASK, NOISE_MUX_HEADER_LEN,
    NoiseFlight1Received, NoiseIkInitiator, NoiseIkResponder, NoiseLane, NoiseMuxFrame,
    NoiseTransport, SymmetricState, WIRE_TAG_NOISE_IK, WIRE_TAG_PAIR_SPAKE2, hkdf_noise_2,
    hkdf_noise_3, hkdf_sha256, hkdf_sha256_expand, hkdf_sha256_extract, noise_ik_c2s_sign_input,
    noise_ik_c2s_sign_input_with_domain, noise_ik_s2c_sign_input,
    noise_ik_s2c_sign_input_with_domain,
};

/// Encrypted payload carried inside Epsilon `Noise_IK` Flight 1 (client -> daemon),
/// specialized to [`ProjectSlug`] certificate scopes.
pub type NoiseFlight1Payload = mesh_crypto::noise_ik::NoiseFlight1Payload<ProjectSlug>;

/// Encrypted payload carried inside Epsilon `Noise_IK` Flight 2 (daemon -> client),
/// specialized to [`ProjectSlug`] certificate scopes.
pub type NoiseFlight2Payload = mesh_crypto::noise_ik::NoiseFlight2Payload<ProjectSlug>;
