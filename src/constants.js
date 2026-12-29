export const MAGIC = Buffer.from("LEVLT001", "ascii"); // 8-byte format identifier/version
export const SALT_BYTES = 16;
export const NONCE_BYTES = 12;
export const KEY_BYTES = 32;
export const TAG_BYTES = 16;

// Argon2id parameters. Benchmark on target machines before changing.
export const ARGON2_OPTIONS = Object.freeze({
  type: 2,             // argon2id
  memoryCost: 65536,   // KiB = 64 MiB
  timeCost: 3,
  parallelism: 1,
  hashLength: KEY_BYTES
});
