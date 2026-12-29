import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { isProcessAlive } from "./lifecycle.js";

// Releases before 2.3 did not record a process id in these names.
const PATTERNS = [
  /^local-vault-(?:(\d+)-)?[A-Za-z0-9]{6}$/,
  /^\.vault-(?:(\d+)-)?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\.tmp$/
];

// Finds temporary data from Vault sessions that were killed.
export async function findLeftovers(directory) {
  const found = [];
  for (const [folder, pattern] of [[os.tmpdir(), PATTERNS[0]], [path.resolve(directory), PATTERNS[1]]]) {
    for (const name of await fs.readdir(folder).catch(() => [])) {
      const match = pattern.exec(name);
      if (!match || (match[1] && isProcessAlive(Number(match[1])))) continue;
      const full = path.join(folder, name);
      const stat = await fs.lstat(full).catch(() => null);
      // The temp directory may be shared, so ignore other users' entries.
      if (!stat || stat.isSymbolicLink() || (process.getuid && stat.uid !== process.getuid())) continue;
      found.push(full);
    }
  }
  return found;
}

export async function warnAboutLeftovers(directory) {
  const found = await findLeftovers(directory);
  if (!found.length) return;
  console.warn("WARNING: An earlier Vault session left temporary files that may be readable by anyone using your account:");
  for (const item of found) console.warn("  " + item);
  console.warn(`Copy out any edits you need, then run: vault cleanup "${path.resolve(directory)}"`);
}
