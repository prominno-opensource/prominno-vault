import fs from "node:fs/promises";
import { readFileSync, unlinkSync } from "node:fs";
import path from "node:path";
import os from "node:os";
import crypto from "node:crypto";
import { assertInputFile } from "./files.js";
import { isProcessAlive, onSignalCleanup } from "./lifecycle.js";

export async function withFileLocks(input, options, action) {
  const source = await assertInputFile(input);
  const targets = new Set([source]);
  if (options.output !== undefined) {
    const target = path.resolve(options.output);
    await fs.mkdir(path.dirname(target), { recursive: true });
    targets.add(target);
  }
  const releases = [];
  try {
    for (const file of targets) releases.push(await acquire(file));
    return await action();
  } finally {
    for (const release of releases.reverse()) release();
  }
}

async function acquire(file) {
  const lock = path.join(path.dirname(file), "." + path.basename(file) + ".vault-lock");
  const content = JSON.stringify({ pid: process.pid, host: os.hostname(), id: crypto.randomUUID() });
  for (let attempt = 0; ; attempt++) {
    try {
      await fs.writeFile(lock, content, { flag: "wx", mode: 0o600 });
      break;
    } catch (error) {
      if (!["EEXIST", "EISDIR"].includes(error.code)) throw error;
      if (attempt >= 3 || !await removeStale(lock)) throw lockedError(lock);
    }
  }
  const remove = () => {
    try {
      if (readFileSync(lock, "utf8") === content) unlinkSync(lock);
    } catch (error) {
      if (error.code !== "ENOENT") console.warn("Could not remove lock:", lock);
    }
  };
  const unregister = onSignalCleanup(remove);
  return () => { remove(); unregister(); };
}

// Only a lock whose owner ran on this computer and has exited is stale.
// Anything uncertain, including 2.1/2.2 lock directories, stays locked.
async function removeStale(lock) {
  const content = await fs.readFile(lock, "utf8").catch(() => null);
  if (!isStale(content)) return false;
  // Move it aside first: another process may have replaced it since the read.
  const aside = lock + "." + crypto.randomUUID();
  try {
    await fs.rename(lock, aside);
  } catch (error) {
    if (error.code === "ENOENT") return true;
    throw error;
  }
  const moved = await fs.readFile(aside, "utf8");
  if (moved !== content) {
    await fs.writeFile(lock, moved, { flag: "wx", mode: 0o600 }).catch(() => {});
    await fs.unlink(aside);
    return false;
  }
  await fs.unlink(aside);
  console.warn("Cleared a lock left by a Vault session that did not finish.");
  return true;
}

function isStale(content) {
  try {
    const { pid, host } = JSON.parse(content);
    return Number.isInteger(pid) && pid > 0 && host === os.hostname() && !isProcessAlive(pid);
  } catch {
    return false;
  }
}

function lockedError(lock) {
  return new Error(
    "Vault file locked. Close the other Vault session first. If none is running, delete this lock and try again: " + lock
  );
}
