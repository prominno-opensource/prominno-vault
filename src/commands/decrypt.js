import fs from "node:fs/promises";
import { decryptBuffer } from "../crypto/encryption.js";
import { askPassword } from "../utils/password.js";
import { prepareOutput } from "../utils/files.js";

export async function decryptCommand(input, options) {
  const { source, target, save } = await prepareOutput(input, options);
  const password = await askPassword();
  const plaintext = await decryptBuffer(await fs.readFile(source), password);
  try {
    await save(plaintext);
    console.log("Decrypted to plaintext:", target);
  } finally {
    plaintext.fill(0);
  }
}
