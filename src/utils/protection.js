import fs from "node:fs/promises";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(execFile);

export async function protectCiphertext(file, mode = 0o400) {
  if (process.platform === "win32") {
    // Deny data writes and appends only. Leave attributes and rename available
    // so Vault can replace the file without relaxing its data permissions.
    const tool = path.join(process.env.SystemRoot, "System32", "icacls.exe");
    try {
      await run(tool, [file, "/deny", "*S-1-1-0:(WD,AD)"], { windowsHide: true });
      // Check before setting read-only so that the attribute cannot mask a missing ACL.
      const writable = await fs.open(file, "r+").catch(error => {
        if (!["EACCES", "EPERM"].includes(error.code)) throw error;
      });
      if (writable) {
        await writable.close();
        throw new Error("The filesystem still permits direct writes.");
      }
    } catch (error) {
      throw new Error("Cannot enforce Windows write protection. Use an NTFS folder with permission to set file ACLs. " + error.message);
    }
  }
  await fs.chmod(file, mode);
}
