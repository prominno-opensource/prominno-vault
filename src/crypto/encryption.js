import { randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import {
  MAGIC, SALT_BYTES, NONCE_BYTES, KEY_BYTES, TAG_BYTES
} from "../constants.js";
import { deriveKey } from "./keys.js";

const HEADER_BYTES = MAGIC.length + SALT_BYTES + NONCE_BYTES;

export async function encryptBuffer(plaintext, password) {
  const salt = randomBytes(SALT_BYTES);
  const nonce = randomBytes(NONCE_BYTES);
  const header = Buffer.concat([MAGIC, salt, nonce]);
  const key = await deriveKey(password, salt);

  try {
    const cipher = createCipheriv("aes-256-gcm", key, nonce, {
      authTagLength: TAG_BYTES
    });
    cipher.setAAD(header);
    const ciphertext = Buffer.concat([
      cipher.update(plaintext),
      cipher.final()
    ]);
    return Buffer.concat([header, ciphertext, cipher.getAuthTag()]);
  } finally {
    key.fill(0);
  }
}

export async function decryptBuffer(encrypted, password) {
  if (!Buffer.isBuffer(encrypted) || encrypted.length < HEADER_BYTES + TAG_BYTES) {
    throw new Error("Invalid or truncated vault file.");
  }

  const magic = encrypted.subarray(0, MAGIC.length);
  if (!magic.equals(MAGIC)) {
    throw new Error("Unsupported vault file format.");
  }

  const saltStart = MAGIC.length;
  const salt = encrypted.subarray(saltStart, saltStart + SALT_BYTES);
  const nonceStart = saltStart + SALT_BYTES;
  const nonce = encrypted.subarray(nonceStart, nonceStart + NONCE_BYTES);
  const header = encrypted.subarray(0, HEADER_BYTES);
  const ciphertext = encrypted.subarray(HEADER_BYTES, encrypted.length - TAG_BYTES);
  const tag = encrypted.subarray(encrypted.length - TAG_BYTES);
  const key = await deriveKey(password, salt);

  try {
    const decipher = createDecipheriv("aes-256-gcm", key, nonce, {
      authTagLength: TAG_BYTES
    });
    decipher.setAAD(header);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error("Decryption failed: wrong master password or encrypted file was modified.");
  } finally {
    key.fill(0);
  }
}

export async function saveEncrypted(save, plaintext, password) {
  const encrypted = await encryptBuffer(plaintext, password);
  await save(encrypted, async staged => {
    const check = await decryptBuffer(staged, password);
    try {
      if (!check.equals(plaintext)) throw new Error("Verification failed. Original file preserved.");
    } finally {
      check.fill(0);
    }
  });
}
