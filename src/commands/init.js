import fs from "node:fs/promises";
import path from "node:path";

export async function initCommand(directory) {
  const target = path.resolve(directory);
  await fs.mkdir(target, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32") await fs.chmod(target, 0o700);
  console.log(`Vault directory ready: ${target}`);
  console.log("No password or raw encryption key is stored.");
}
