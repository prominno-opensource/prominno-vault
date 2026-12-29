import { decryptStream, resolvePassword } from "../crypto/encryption.js";
import { askPassword } from "../utils/password.js";
import { prepareOutput } from "../utils/files.js";

export async function decryptCommand(input, options) {
  const { source, target, save } = await prepareOutput(input, options);
  const password = await resolvePassword(source, await askPassword());
  await save(decryptStream(source, password));
  console.log("Decrypted to plaintext:", target);
}
