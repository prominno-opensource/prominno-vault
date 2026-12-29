import fs from "node:fs/promises";
import { confirm } from "@inquirer/prompts";
import { findLeftovers } from "../utils/leftovers.js";

export async function cleanupCommand(directory) {
  const found = await findLeftovers(directory);
  if (!found.length) {
    console.log("No leftover temporary files found.");
    return;
  }
  for (const item of found) {
    console.log(item);
    const names = await fs.readdir(item).catch(() => []);
    for (const name of names) console.log("  contains: " + name);
  }
  console.log("These may hold unsaved edits. Close every other Vault session first.");
  if (!await confirm({ message: `Permanently delete ${found.length} item(s)?`, default: false })) {
    console.log("Nothing deleted.");
    return;
  }
  for (const item of found) await fs.rm(item, { recursive: true, force: true });
  console.log("Deleted.");
}
