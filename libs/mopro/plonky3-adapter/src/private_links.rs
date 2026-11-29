//! Fixed private boundary schemas shared by the chain's AIR instances.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LinkMode {
    #[default]
    PublicValues,
    PrivateBus,
}
pub const HMAC_KEY_STATES_BUS_NAME: &str = "hmac_key_states";
pub const PBKDF2_SEED_BUS_NAME: &str = "pbkdf2_seed";
pub const ED25519_SCALAR_BYTES_BUS_NAME: &str = "ed25519_scalar_bytes";
pub const STATE_LIMBS: usize = 32;
pub const KEY_STATE_TUPLE_LEN: usize = 33;
pub const SEED_TUPLE_LEN: usize = 32;
pub const SCALAR_BYTE_TUPLE_LEN: usize = 2;
pub const IPAD_ROLE: u32 = 0;
pub const OPAD_ROLE: u32 = 1;
/// SHA digest bytes are big endian within each word; bits are low first.
pub const fn digest_bit_index(byte: usize, bit: usize) -> usize {
    64 * (byte / 8) + 8 * (7 - byte % 8) + bit
}

pub const ED25519_SCALAR_BYTES_BUS: &str = ED25519_SCALAR_BYTES_BUS_NAME;
