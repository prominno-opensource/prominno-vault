import fs from "node:fs/promises";
import { decryptStream, resolvePassword, saveEncrypted } from "../crypto/encryption.js";
import { askNewPassword, askPassword } from "../utils/password.js";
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
  const current = await resolvePassword(source, await askPassword());
  const next = await askNewPassword("new password");
  if (next.normalize("NFC") === current.normalize("NFC")) throw new Error("Choose a different password.");
  await saveEncrypted(save, decryptStream(source, current), next);
  console.log("Password changed:", source);
}
