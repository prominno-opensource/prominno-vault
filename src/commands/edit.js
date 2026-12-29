import fs from "node:fs/promises";
import { rmSync } from "node:fs";
import path from "node:path";
import { decryptStream, digest, readFileChunks, resolvePassword, saveEncrypted } from "../crypto/encryption.js";
import { askPassword } from "../utils/password.js";
import { hasVaultHeader, makePrivateTempDir, prepareOutput, writeAtomic } from "../utils/files.js";
import { chooseEditor, openEditor, withInterrupts } from "../utils/editor.js";
import { onSignalCleanup } from "../utils/lifecycle.js";

export async function editCommand(input, options) {
  const { source, save, executable } = await prepareOutput(input);
  if (!await hasVaultHeader(source)) throw new Error("Not a Vault file. Use vault encrypt first.");

  const name = path.basename(source);
  const plainName = name.endsWith(".enc") && name.length > 4 ? name.slice(0, -4) : name;
  const fileName = [".", ".."].includes(plainName) ? "document.txt" : plainName;
  const editor = chooseEditor(fileName, options.editor);
  const password = await resolvePassword(source, await askPassword());

  const tempDir = await makePrivateTempDir();
  const unregister = onSignalCleanup(() => rmSync(tempDir, { recursive: true, force: true }));
  let keepPlaintext = false;
  try {
    const tempFile = path.join(tempDir, fileName);
    await fs.writeFile(tempFile, decryptStream(source, password), { flag: "wx", mode: 0o600 });
    const before = await digest(readFileChunks(tempFile));
    const isUnchanged = async () => await digest(readFileChunks(tempFile)) === before;

    await withInterrupts(async abort => {
      try {
        console.log("Editing temporary plaintext. Vault re-encrypts it when you finish.");
        await openEditor(tempFile, editor, abort, isUnchanged);
        await saveEncrypted(save, readFileChunks(tempFile), password);
      } catch (error) {
        keepPlaintext = !await recoverEdits({ source, tempDir, tempFile, isUnchanged, password, executable });
        throw error;
      }
    });
    console.log(`Updated and encrypted: ${source}`);
  } finally {
    unregister();
    if (!keepPlaintext) {
      // Applications may add their own lock or backup copies, so remove the whole folder.
      await fs.rm(tempDir, { recursive: true, force: true, maxRetries: 3 }).catch(() => {
        console.error(`WARNING: Could not remove temporary plaintext folder: ${tempDir}`);
      });
    }
  }
}

// Returns true when no edits would be lost by deleting the plaintext.
async function recoverEdits({ source, tempDir, tempFile, isUnchanged, password, executable }) {
  try {
    if (await isUnchanged()) {
      console.error("No saved edits to recover. The protected file was not changed.");
      return true;
    }
    const stamp = new Date().toISOString().replace(/\D/g, "").slice(0, 17);
    const { dir, name, ext } = path.parse(source.endsWith(".enc") ? source.slice(0, -4) : source);
    const recovery = path.join(dir, `${name}.recovered-${stamp}${ext}`);
    await saveEncrypted(
      (chunks, verify) => writeAtomic(recovery, chunks, { verify, executable }),
      readFileChunks(tempFile), password
    );
    console.error(`Your edits were saved, encrypted with the same password, to: ${recovery}`);
    return true;
  } catch (error) {
    console.error(`WARNING: Could not save an encrypted recovery copy: ${error.message}`);
    console.error(`Your edits are UNENCRYPTED in: ${tempDir}`);
    console.error("Copy them somewhere safe, then delete that folder.");
    return false;
  }
}
