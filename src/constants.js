export const MAGIC = Buffer.from("LEVLT001", "ascii"); // 8-byte format identifier/version
export const SALT_BYTES = 16;
export const NONCE_BYTES = 12;
export const KEY_BYTES = 32;
export const TAG_BYTES = 16;

// AES-GCM may encrypt at most 2^36 - 32 bytes under one key and nonce.
export const MAX_PLAINTEXT_BYTES = 2 ** 36 - 32;

export const MIN_PASSWORD_LENGTH = 12;

// Argon2id parameters. Changing these makes existing files unreadable:
// they are not stored in the v1 header, so a change needs a new MAGIC.
export const ARGON2_OPTIONS = Object.freeze({
  type: 2,             // argon2id
  memoryCost: 65536,   // KiB = 64 MiB
  timeCost: 3,
  parallelism: 1,
  hashLength: KEY_BYTES
});
