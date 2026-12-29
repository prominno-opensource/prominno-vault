import fs from "node:fs/promises";
import path from "node:path";
import { decryptBuffer, saveEncrypted } from "../crypto/encryption.js";
import { askPassword } from "../utils/password.js";
import { prepareOutput, makePrivateTempDir, bestEffortRemove } from "../utils/files.js";
import { openEditor } from "../utils/editor.js";

export async function editCommand(input, options) {
  const { source: encryptedPath, save } = await prepareOutput(input);
  const passwordValue = await askPassword();
  const encrypted = await fs.readFile(encryptedPath);
  const plaintext = await decryptBuffer(encrypted, passwordValue);

  const tempDir = await makePrivateTempDir();
  if (process.platform !== "win32") await fs.chmod(tempDir, 0o700);
  const name = path.basename(encryptedPath);
  const fileName = name.endsWith(".enc") && name.length > 4
    ? name.slice(0, -4)
    : name;
  const tempFile = path.join(tempDir, [".", ".."].includes(fileName) ? "document.txt" : fileName);

  try {
    const handle = await fs.open(tempFile, "wx", 0o600);
    try {
      await handle.writeFile(plaintext);
      await handle.sync();
    } finally {
      await handle.close();
    }

    plaintext.fill(0);
    console.log("Editing temporary plaintext. Close the editor to re-encrypt.");
    await openEditor(tempFile, options.editor);

    const updated = await fs.readFile(tempFile);
    try {
      await saveEncrypted(save, updated, passwordValue);
    } finally {
      updated.fill(0);
    }
    console.log(`Updated and encrypted: ${encryptedPath}`);
  } finally {
    plaintext.fill(0);
    await bestEffortRemove(tempFile);
    await fs.rmdir(tempDir).catch(() => {});
  }
}
