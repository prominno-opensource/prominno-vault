import fs from "node:fs/promises";
import { saveEncrypted } from "../crypto/encryption.js";
import { askPassword } from "../utils/password.js";
import { hasVaultHeader, prepareOutput } from "../utils/files.js";

export async function encryptCommand(input, options) {
  const { source, target, save } = await prepareOutput(input, options);
  if (await hasVaultHeader(source)) throw new Error("Already has a Vault header. Use vault open or passwd.");
  const password = await askPassword({ confirmation: true });
  const plaintext = await fs.readFile(source);
  try {
    await saveEncrypted(save, plaintext, password);
    console.log("Encrypted:", target);
  } finally {
    plaintext.fill(0);
  }
}
