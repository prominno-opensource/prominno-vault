import { protectCiphertext } from "./protection.js";
import { onSignalCleanup } from "./lifecycle.js";
import fs from "node:fs/promises";
import { unlinkSync } from "node:fs";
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

async function replaceOriginal(temp, target, original) {
  const current = await fs.lstat(target, { bigint: true }).catch(() => null);
  if (!current || ["dev", "ino", "size", "ctimeNs", "mtimeNs", "nlink", "mode"].some(key => current[key] !== original[key])) {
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

async function publishNew(temp, target) {
  try {
    // A hard link creates a new output without overwriting a racing writer.
    await fs.link(temp, target);
  } catch (error) {
    if (!["EPERM", "ENOTSUP", "EOPNOTSUPP", "ENOSYS"].includes(error.code)) throw error;
    // No hard links here (exFAT, some network drives): reserve the name, then replace it.
    await (await fs.open(target, "wx", 0o600)).close();
    try {
      await fs.rename(temp, target);
    } catch (renameError) {
      await fs.unlink(target).catch(() => {});
      throw renameError;
    }
    return;
  }
  await fs.unlink(temp);
}

// Writes to a private temporary file and publishes it only once complete.
// With `verify`, the output is ciphertext: it is checked and write-protected.
export async function writeAtomic(target, chunks, { original, verify, executable = false } = {}) {
  const directory = path.dirname(target);
  await fs.mkdir(directory, { recursive: true });
  const temp = path.join(directory, `.vault-${process.pid}-${crypto.randomUUID()}.tmp`);
  const handle = await fs.open(temp, "wx", 0o600);
  const unregister = onSignalCleanup(() => unlinkSync(temp));
  const ownerExecute = executable ? 0o100 : 0;
  let pending = true;
  try {
    try {
      await handle.writeFile(chunks);
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (verify) {
      await verify(temp);
      await protectCiphertext(temp, 0o400 | ownerExecute);
    } else if (executable) {
      await fs.chmod(temp, 0o600 | ownerExecute);
    }
    if (original) {
      await replaceOriginal(temp, target, original);
    } else {
      await publishNew(temp, target);
      // Windows may clear the shared read-only attribute when unlinking a hard link.
      if (verify && process.platform === "win32") await fs.chmod(target, 0o400);
    }
    pending = false;
  } finally {
    if (pending) {
      await fs.unlink(temp).catch(error => {
        if (error.code !== "ENOENT") console.warn("Could not remove temporary file:", temp);
      });
    }
    unregister();
  }
}

export async function makePrivateTempDir() {
  // The process id lets a later run recognize a folder left by a crash.
  return fs.mkdtemp(path.join(os.tmpdir(), `local-vault-${process.pid}-`));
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
  const executable = process.platform !== "win32" && Boolean(original.mode & 0o100n);
  if (output === undefined) {
    if (original.nlink !== 1n) throw new Error("Cannot replace a hard-linked file in place.");
    return {
      source, target: source, executable,
      save: (chunks, verify) => writeAtomic(source, chunks, { original, verify, executable })
    };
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
  return {
    source, target, executable,
    save: (chunks, verify) => writeAtomic(target, chunks, { original: existing, verify, executable })
  };
}
