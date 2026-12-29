import { protectCiphertext } from "./protection.js";
import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { MAGIC } from "../constants.js";
import crypto from "node:crypto";

export async function assertInputFile(filePath) {
  const absolute = path.resolve(filePath);
  const stat = await fs.lstat(absolute).catch(() => null);
  if (!stat?.isFile()) throw new Error(`Input file not found: ${absolute}`);
  return absolute;
}

export async function withFileLocks(input, options, action) {
  const source = await assertInputFile(input);
  const targets = new Set([source]);
  if (options.output !== undefined) {
    const target = path.resolve(options.output);
    await fs.mkdir(path.dirname(target), { recursive: true });
    targets.add(target);
  }
  const locks = [];
  try {
    for (const file of targets) {
      const lock = path.join(path.dirname(file), "." + path.basename(file) + ".vault-lock");
      try {
        await fs.mkdir(lock, { mode: 0o700 });
      } catch (error) {
        if (error.code !== "EEXIST") throw error;
        throw new Error("Vault file locked. Close the other session first. Lock: " + lock);
      }
      locks.push(lock);
    }
    return await action();
  } finally {
    for (const lock of locks.reverse()) {
      await fs.rmdir(lock).catch(() => console.warn("Could not remove lock:", lock));
    }
  }
}

async function replaceOriginal(temp, target, original) {
  const current = await fs.lstat(target, { bigint: true });
  if (["dev", "ino", "size", "ctimeNs", "mtimeNs", "nlink", "mode"].some(key => current[key] !== original[key])) {
    throw new Error("File changed during operation. Refusing to overwrite it.");
  }
  // Windows rejects replacement of a read-only destination. Keep this interval short.
  const unlock = process.platform === "win32" && !(current.mode & 0o200n);
  if (unlock) await fs.chmod(target, 0o600);
  try {
    await fs.rename(temp, target);
  } catch (error) {
    if (unlock) await fs.chmod(target, 0o400);
    throw error;
  }
}

export async function writeAtomic(target, data, { original, verify } = {}) {
  const directory = path.dirname(target);
  await fs.mkdir(directory, { recursive: true });
  const temp = path.join(directory, ".vault-" + crypto.randomUUID() + ".tmp");
  const handle = await fs.open(temp, "wx", 0o600);
  let pending = true;
  try {
    try {
      await handle.writeFile(data);
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (verify) {
      await verify(await fs.readFile(temp));
      await protectCiphertext(temp);
    }
    if (original) {
      await replaceOriginal(temp, target, original);
      pending = false;
    } else {
      // A hard link creates a new output without overwriting a racing writer.
      await fs.link(temp, target);
      await fs.unlink(temp);
      pending = false;
      // Windows may clear the shared read-only attribute when unlinking a hard link.
      if (verify && process.platform === "win32") await fs.chmod(target, 0o400);
    }
  } finally {
    if (pending) {
      await fs.unlink(temp).catch(() => console.warn("Could not remove temporary file:", temp));
    }
  }
}


export async function makePrivateTempDir() {
  return fs.mkdtemp(path.join(os.tmpdir(), "local-vault-"));
}

export async function bestEffortRemove(filePath) {
  try {
    await fs.unlink(filePath);
  } catch (error) {
    if (error.code !== "ENOENT") {
      console.error(`WARNING: Could not remove temporary plaintext file: ${filePath}`);
    }
  }
}

export async function hasVaultHeader(file) {
  const handle = await fs.open(file, "r");
  try {
    const prefix = Buffer.alloc(MAGIC.length);
    await handle.read(prefix, 0, prefix.length, 0);
    return prefix.equals(MAGIC);
  } finally {
    await handle.close();
  }
}

export async function prepareOutput(input, { output, force } = {}) {
  const source = await assertInputFile(input);
  const original = await fs.lstat(source, { bigint: true });
  if (output === undefined) {
    if (original.nlink !== 1n) throw new Error("Cannot replace a hard-linked file in place.");
    return { source, target: source, save: (data, verify) => writeAtomic(source, data, { original, verify }) };
  }
  const target = path.resolve(output);
  const existing = await fs.lstat(target, { bigint: true }).catch(error => {
    if (error.code !== "ENOENT") throw error;
  });
  if (existing && existing.dev === original.dev && existing.ino === original.ino) {
    throw new Error("Choose a different output path or omit -o for in-place operation.");
  }
  if (existing && !force) throw new Error("Output already exists. Use --force to overwrite.");
  if (existing && (!existing.isFile() || existing.nlink !== 1n || !(existing.mode & 0o200n))) {
    throw new Error("Cannot overwrite a read-only, linked or non-regular output.");
  }
  return { source, target, save: (data, verify) => writeAtomic(target, data, { original: existing, verify }) };
}
