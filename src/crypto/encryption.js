import fs from "node:fs/promises";
import { createReadStream } from "node:fs";
import { randomBytes, createCipheriv, createDecipheriv, createHash } from "node:crypto";
import {
  MAGIC, SALT_BYTES, NONCE_BYTES, TAG_BYTES, MAX_PLAINTEXT_BYTES
} from "../constants.js";
import { deriveKey } from "./keys.js";

const HEADER_BYTES = MAGIC.length + SALT_BYTES + NONCE_BYTES;
const CHUNK_BYTES = 1024 * 1024;

export class DecryptionError extends Error {
  constructor() {
    super("Decryption failed: wrong master password or encrypted file was modified.");
  }
}

export function readFileChunks(file) {
  return createReadStream(file, { highWaterMark: CHUNK_BYTES });
}

// Yields the v1 format: header, ciphertext, tag.
export async function* encryptStream(chunks, password) {
  const salt = randomBytes(SALT_BYTES);
  const nonce = randomBytes(NONCE_BYTES);
  const header = Buffer.concat([MAGIC, salt, nonce]);
  // NFC makes the same visible password produce the same key on every platform.
  const key = await deriveKey(password.normalize("NFC"), salt);

  try {
    const cipher = createCipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_BYTES });
    cipher.setAAD(header);
    yield header;
    let total = 0;
    for await (const chunk of chunks) {
      total += chunk.length;
      if (total > MAX_PLAINTEXT_BYTES) throw new Error("File is too large. The limit is 64 GiB.");
      yield cipher.update(chunk);
    }
    yield cipher.final();
    yield cipher.getAuthTag();
  } finally {
    key.fill(0);
  }
}

// IMPORTANT: chunks are unauthenticated until the generator finishes without
// throwing. Callers must discard everything they received if it throws.
export async function* decryptStream(file, password) {
  const handle = await fs.open(file, "r");
  let key;
  try {
    const { size } = await handle.stat();
    if (size < HEADER_BYTES + TAG_BYTES) throw new Error("Invalid or truncated vault file.");

    const header = await readExactly(handle, 0, HEADER_BYTES);
    if (!header.subarray(0, MAGIC.length).equals(MAGIC)) {
      throw new Error("Unsupported vault file format.");
    }
    const salt = header.subarray(MAGIC.length, MAGIC.length + SALT_BYTES);
    const nonce = header.subarray(MAGIC.length + SALT_BYTES);
    const end = size - TAG_BYTES;
    const tag = await readExactly(handle, end, TAG_BYTES);

    key = await deriveKey(password, salt);
    const decipher = createDecipheriv("aes-256-gcm", key, nonce, { authTagLength: TAG_BYTES });
    decipher.setAAD(header);
    decipher.setAuthTag(tag);

    for (let position = HEADER_BYTES; position < end;) {
      const chunk = await readExactly(handle, position, Math.min(CHUNK_BYTES, end - position));
      position += chunk.length;
      yield decipher.update(chunk);
    }
    try {
      decipher.final();
    } catch {
      throw new DecryptionError();
    }
  } finally {
    key?.fill(0);
    await handle.close();
  }
}

async function readExactly(handle, position, length) {
  const buffer = Buffer.alloc(length);
  let done = 0;
  while (done < length) {
    const { bytesRead } = await handle.read(buffer, done, length - done, position + done);
    if (!bytesRead) throw new Error("Vault file changed while it was being read.");
    done += bytesRead;
  }
  return buffer;
}

// Releases before 2.3 used the password exactly as typed, so an accented
// password may need its original Unicode form. Returns the form that works.
export async function resolvePassword(file, password) {
  const forms = new Set([password, password.normalize("NFC"), password.normalize("NFD")]);
  for (const form of forms) {
    try {
      await digest(decryptStream(file, form));
      return form;
    } catch (error) {
      if (!(error instanceof DecryptionError)) throw error;
    }
  }
  throw new DecryptionError();
}

export async function digest(chunks) {
  const hash = createHash("sha256");
  for await (const chunk of chunks) hash.update(chunk);
  return hash.digest("hex");
}

// Encrypts, then decrypts the staged file and compares it before publishing.
export async function saveEncrypted(save, chunks, password) {
  const hash = createHash("sha256");
  async function* hashed() {
    for await (const chunk of chunks) {
      hash.update(chunk);
      yield chunk;
    }
  }
  await save(encryptStream(hashed(), password), async staged => {
    const check = await digest(decryptStream(staged, password.normalize("NFC")));
    if (check !== hash.digest("hex")) throw new Error("Verification failed. Original file preserved.");
  });
}
