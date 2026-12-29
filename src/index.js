#!/usr/bin/env node
import { createRequire } from "node:module";
import { statusCommand, passwdCommand } from "./commands/manage.js";
import { Command } from "commander";
import { initCommand } from "./commands/init.js";
import { encryptCommand } from "./commands/encrypt.js";
import { decryptCommand } from "./commands/decrypt.js";
import { editCommand } from "./commands/edit.js";
import { listCommand } from "./commands/list.js";

import { withFileLocks } from "./utils/files.js";

const program = new Command();

program
  .name("vault")
  .description("Local encrypted file vault — AES-256-GCM + Argon2id")
  .version(createRequire(import.meta.url)("../package.json").version);

program
  .command("init")
  .description("Create a local vault directory")
  .argument("[directory]", "directory for encrypted files", "./vault")
  .action(run(initCommand));

program
  .command("encrypt")
  .description("Replace plaintext with encrypted data unless -o is supplied")
  .argument("<input>", "path to plaintext file")
  .option("-o, --output <path>", "encrypted output path (keep original)")
  .option("-f, --force", "overwrite output file")
  .action(runLocked(encryptCommand));

program
  .command("decrypt")
  .description("Replace encrypted data with plaintext unless -o is supplied")
  .argument("<input>", "path to encrypted file")
  .option("-o, --output <path>", "plaintext output path")
  .option("-f, --force", "overwrite output file")
  .action(runLocked(decryptCommand));

program
  .command("open")
  .alias("edit")
  .description("Decrypt temporarily, edit, then re-encrypt")
  .argument("<input>", "path to encrypted file")
  .option("--editor <command>", "editor command; otherwise VISUAL/EDITOR or platform default")
  .action(runLocked(editCommand));

program.command("status <input>").description("Check the Vault header without unlocking").action(run(statusCommand));
program.command("passwd <input>").description("Change the password in place").action(runLocked(passwdCommand));

program
  .command("list")
  .description("List Vault files recursively")
  .argument("[directory]", "directory to scan", "./vault")
  .action(run(listCommand));

function runLocked(handler) {
  return run((input, options) => withFileLocks(input, options, () => handler(input, options)));
}

function run(handler) {
  return async (...args) => {
    try {
      await handler(...args);
    } catch (error) {
      if (error?.name === "ExitPromptError" || error?.name === "AbortError") {
        console.error("\nCancelled.");
        process.exitCode = 130;
        return;
      }
      console.error(`Error: ${error?.message ?? String(error)}`);
      process.exitCode = 1;
    }
  };
}

await program.parseAsync(process.argv);
