import fs from "node:fs/promises";
import { decryptBuffer, saveEncrypted } from "../crypto/encryption.js";
import { askPassword } from "../utils/password.js";
import { assertInputFile, hasVaultHeader, prepareOutput } from "../utils/files.js";

export async function statusCommand(input) {
  const file = await assertInputFile(input);
  const readOnly = !((await fs.stat(file)).mode & 0o222);
  console.log(await hasVaultHeader(file)
    ? "Encrypted (Vault header detected, integrity unverified) " + (readOnly ? "read-only" : "read-only flag off")
    : "No Vault header detected");
}

export async function passwdCommand(input) {
  const { source, save } = await prepareOutput(input);
  const current = await askPassword();
  const plaintext = await decryptBuffer(await fs.readFile(source), current);
  try {
    const next = await askPassword({ newPassword: true, confirmation: true });
    if (next === current) throw new Error("Choose a different password.");
    await saveEncrypted(save, plaintext, next);
    console.log("Password changed:", source);
  } finally {
    plaintext.fill(0);
  }
}
