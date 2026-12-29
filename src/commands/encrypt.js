import { readFileChunks, saveEncrypted } from "../crypto/encryption.js";
import { askNewPassword } from "../utils/password.js";
import { hasVaultHeader, prepareOutput } from "../utils/files.js";

export async function encryptCommand(input, options) {
  const { source, target, save } = await prepareOutput(input, options);
  if (await hasVaultHeader(source)) throw new Error("Already has a Vault header. Use vault open or passwd.");
  const password = await askNewPassword();
  await saveEncrypted(save, readFileChunks(source), password);
  console.log("Encrypted:", target);
}
