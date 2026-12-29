import { spawn } from "node:child_process";
import { promisify } from "node:util";
import { parse } from "node:path";

function splitCommand(command) {
  // Minimal quote-aware parser for common EDITOR values such as:
  //   code --wait
  //   "C:\Program Files\Notepad++\notepad++.exe" -multiInst -nosession
  const parts = [];
  let current = "";
  let quote = null;
  let escaped = false;

  for (const char of command) {
    if (escaped) { current += char; escaped = false; continue; }
    if (char === "\\" && process.platform !== "win32" && quote !== "'") { escaped = true; continue; }
    if ((char === "'" || char === '"') && (!quote || quote === char)) {
      quote = quote ? null : char;
      continue;
    }
    if (/\s/.test(char) && !quote) {
      if (current) { parts.push(current); current = ""; }
    } else current += char;
  }
  if (escaped) current += "\\";
  if (quote) throw new Error("Unclosed quote in editor command.");
  if (current) parts.push(current);
  if (!parts.length) throw new Error("Editor command is empty.");
  return parts;
}

export function getEditorCommand(override) {
  const configured = override || process.env.VISUAL || process.env.EDITOR;
  if (configured) return splitCommand(configured);

  if (process.platform === "win32") return ["notepad.exe"];
  return ["code", "--wait"];
}

export async function openEditor(filePath, override) {
  const [command, ...args] = getEditorCommand(override);
  await new Promise((resolve, reject) => {
    const child = spawn(command, [...args, filePath], {
      stdio: "inherit",
      shell: false,
      windowsHide: false
    });
    child.once("error", reject);
    child.once("exit", (code, signal) => {
      if (code === 0) resolve();
      else reject(new Error(`Editor exited unsuccessfully (code=${code}, signal=${signal ?? "none"}).`));
    });
  });
}
