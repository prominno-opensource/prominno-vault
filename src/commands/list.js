import fs from "node:fs/promises";
import { hasVaultHeader } from "../utils/files.js";
import path from "node:path";

export async function listCommand(directory) {
  const root = path.resolve(directory);
  const stat = await fs.stat(root).catch(() => null);
  if (!stat?.isDirectory()) throw new Error(`Directory not found: ${root}`);

  const results = [];
  async function walk(current) {
    const entries = await fs.readdir(current, { withFileTypes: true });
    for (const entry of entries) {
      const full = path.join(current, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile() && await hasVaultHeader(full)) {
        results.push(path.relative(root, full));
      }
    }
  }
  await walk(root);
  results.sort();
  if (!results.length) console.log("No Vault files found.");
  else results.forEach((file) => console.log(file));
}
