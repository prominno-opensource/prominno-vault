import { spawn } from "node:child_process";
import { accessSync, constants, statSync } from "node:fs";
import path from "node:path";
import { input } from "@inquirer/prompts";
import { delegateSignals, signalExitCode } from "./lifecycle.js";

// Text editors corrupt these, so they open in the system's default application.
const DOCUMENT_TYPES = new Set((
  ".xlsx .xlsm .xls .xlsb .ods .numbers .docx .docm .doc .odt .rtf .pages .pptx .ppt .odp .key " +
  ".pdf .png .jpg .jpeg .gif .webp .heic .bmp .tif .tiff"
).split(" "));

const QUICK_EXIT_MS = 2000;
const INTERRUPT_GRACE_MS = 2000;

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

function findExecutable(command) {
  const hasFolder = command.includes("/") || (process.platform === "win32" && command.includes("\\"));
  const folders = hasFolder ? [""] : (process.env.PATH ?? "").split(path.delimiter).filter(Boolean);
  // spawn() without a shell can only start .exe and .com files on Windows.
  const suffixes = process.platform === "win32" ? ["", ".exe", ".com"] : [""];
  for (const folder of folders) {
    for (const suffix of suffixes) {
      const candidate = path.resolve(folder, command + suffix);
      try {
        accessSync(candidate, constants.X_OK);
        if (statSync(candidate).isFile()) return candidate;
      } catch { /* Try the next location. */ }
    }
  }
  return null;
}

function systemOpener() {
  // These return as soon as the application starts, so Vault asks when editing is done.
  if (process.platform === "darwin") return { command: "/usr/bin/open", args: [], detached: true };
  if (process.platform === "win32") {
    return {
      command: path.join(process.env.SystemRoot ?? "C:\\Windows", "System32", "rundll32.exe"),
      args: ["url.dll,FileProtocolHandler"], detached: true
    };
  }
  const command = findExecutable("xdg-open");
  return command && { command, args: [], detached: true };
}

function defaultTextEditor() {
  if (process.platform === "win32") return { command: "notepad.exe", args: [] };
  const code = findExecutable("code") ?? (process.platform === "darwin"
    ? findExecutable("/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code")
    : null);
  if (code) return { command: code, args: ["--wait"] };
  for (const name of ["nano", "vim", "vi"]) {
    const command = findExecutable(name);
    if (command) return { command, args: [] };
  }
  return null;
}

// Call before asking for a password so that a missing editor fails early.
export function chooseEditor(fileName, override) {
  const isDocument = DOCUMENT_TYPES.has(path.extname(fileName).toLowerCase());
  const configured = override || (!isDocument && (process.env.VISUAL || process.env.EDITOR));
  if (configured) {
    const [name, ...args] = splitCommand(configured);
    const command = findExecutable(name);
    if (!command) {
      throw new Error(`Editor not found: ${name}. Install it, or choose another with --editor or the EDITOR variable.`);
    }
    return { command, args };
  }
  const editor = isDocument ? systemOpener() : defaultTextEditor();
  if (!editor) throw new Error("No editor found. Choose one with --editor or the EDITOR variable.");
  return editor;
}

class InterruptedError extends Error {
  constructor(signal) {
    super(`Editing interrupted (${signal}).`);
    this.signal = signal;
    this.exitCode = signalExitCode(signal);
  }
}

// Runs `action` with signals turned into an abort, so that the caller can
// still save a recovery copy and delete the plaintext before exiting.
export async function withInterrupts(action) {
  const controller = new AbortController();
  const restore = delegateSignals(signal => controller.abort(new InterruptedError(signal)));
  try {
    return await action(controller.signal);
  } finally {
    restore();
  }
}

export async function openEditor(filePath, editor, abort, isUnchanged) {
  const started = Date.now();
  await runEditor(filePath, editor, abort);
  abort.throwIfAborted();
  const returnedAtOnce = Date.now() - started < QUICK_EXIT_MS && await isUnchanged();
  if (!editor.detached && !returnedAtOnce) return;

  // The application is probably still open: `code` without --wait, for example.
  console.log("Save your changes and CLOSE the file in its application first.");
  try {
    await input({ message: "Then press Enter here:" }, { signal: abort });
  } catch (error) {
    throw abort.aborted ? abort.reason : error;
  }
}

function runEditor(filePath, { command, args, detached }, abort) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, [...args, filePath], {
      stdio: "inherit",
      shell: false,
      windowsHide: false
    });
    let timer;
    const onAbort = () => {
      child.kill(abort.reason.signal);
      // Ctrl+C may be handled by the editor itself, so wait for it to exit.
      if (abort.reason.signal === "SIGINT") return;
      timer = setTimeout(() => { child.unref(); finish(reject, abort.reason); }, INTERRUPT_GRACE_MS);
    };
    const finish = (settle, value) => {
      clearTimeout(timer);
      abort.removeEventListener("abort", onAbort);
      settle(value);
    };
    abort.addEventListener("abort", onAbort, { once: true });
    if (abort.aborted) onAbort();
    child.once("error", error => finish(reject, new Error(`Could not start the editor: ${error.message}`)));
    child.once("exit", (code, signal) => {
      if (abort.aborted) finish(reject, abort.reason);
      // The Windows opener does not report a useful exit code.
      else if (code === 0 || (detached && process.platform === "win32")) finish(resolve);
      else finish(reject, new Error(`Editor exited unsuccessfully (code=${code}, signal=${signal ?? "none"}).`));
    });
  });
}
