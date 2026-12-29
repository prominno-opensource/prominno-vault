import { describe, test, after } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import { existsSync, readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));
const cli = path.join(here, "../src/index.js");
const PW = "correct horse battery";
const ASK = ["Master password:", PW];
const NEW = ["Master password:", PW, "Confirm master password:", PW];
const skip = process.platform === "win32" || spawnSync("expect", ["-v"]).error
  ? "needs the `expect` program" : false;
const root = await fs.mkdtemp(path.join(os.tmpdir(), "vault-cli-"));
after(() => fs.rm(root, { recursive: true, force: true }));

function vault(box, steps, ...args) {
  const child = spawn("expect", [path.join(here, "drive.exp"), ...steps, "--", process.execPath, cli, ...args], {
    cwd: box.dir, env: { ...process.env, TMPDIR: box.tmp, EDITOR: "", VISUAL: "", ...box.env }
  });
  let output = "";
  child.stdout.on("data", data => { output += data; });
  child.stderr.on("data", data => { output += data; });
  return new Promise(resolve => child.on("close", code => resolve({ code, output })));
}

async function sandbox({ encrypted = true, mode = 0o644 } = {}) {
  const dir = await fs.mkdtemp(path.join(root, "box-"));
  const box = { dir, tmp: path.join(dir, "tmp"), file: path.join(dir, "a.txt") };
  await fs.mkdir(box.tmp);
  await fs.writeFile(box.file, "original\n");
  await fs.chmod(box.file, mode);
  if (encrypted) ok(await vault(box, NEW, "encrypt", box.file));
  return box;
}

const ok = result => assert.equal(result.code, 0, result.output);
const modeOf = async file => (await fs.stat(file)).mode & 0o777;
const header = file => readFileSync(file).subarray(0, 8).toString("latin1");
const leftInTmp = box => fs.readdir(box.tmp);
const recovered = async box => (await fs.readdir(box.dir)).filter(name => name.includes(".recovered-"));
async function editor(box, body) {
  const file = path.join(box.dir, "editor.sh");
  await fs.writeFile(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
  return ["--editor", `"${file}"`];
}
async function contents(box, file = box.file) {
  const out = path.join(box.dir, "out-" + Math.random());
  ok(await vault(box, ASK, "decrypt", file, "-o", out));
  return fs.readFile(out, "utf8");
}
async function waitFor(check) {
  for (let i = 0; i < 200; i++) {
    if (check()) return;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  assert.fail("timed out");
}

describe("vault", { concurrency: 4, skip }, () => {
  test("encrypts, edits and decrypts in place, keeping the executable bit", async () => {
    const box = await sandbox({ mode: 0o755 });
    assert.equal(header(box.file), "LEVLT001");
    assert.equal(await modeOf(box.file), 0o500);
    ok(await vault(box, ASK, "open", box.file, ...await editor(box, 'echo EDITED >> "$1"')));
    assert.equal(await modeOf(box.file), 0o500);
    ok(await vault(box, ASK, "decrypt", box.file));
    assert.equal(await fs.readFile(box.file, "utf8"), "original\nEDITED\n");
    assert.equal(await modeOf(box.file), 0o700);
    assert.deepEqual(await leftInTmp(box), []);
    assert.deepEqual((await fs.readdir(box.dir)).filter(name => name.startsWith(".")), []);
  });

  test("a wrong password changes nothing", async () => {
    const box = await sandbox();
    const before = await fs.readFile(box.file);
    const result = await vault(box, ["Master password:", "wrong"], "decrypt", box.file);
    assert.equal(result.code, 1);
    assert.match(result.output, /wrong master password/);
    assert.ok(before.equals(await fs.readFile(box.file)));
    assert.equal(await modeOf(box.file), 0o400);
  });

  test("a weak new password is refused before encrypting", async () => {
    const box = await sandbox({ encrypted: false });
    const result = await vault(box, ["Master password:", "x", "Use at least 12", "\u0003"], "encrypt", box.file);
    assert.notEqual(result.code, 0);
    assert.equal(await fs.readFile(box.file, "utf8"), "original\n");
  });

  test("passwd changes the password", async () => {
    const box = await sandbox();
    const next = "another long phrase";
    ok(await vault(box, [...ASK, "New password:", next, "Confirm new password:", next], "passwd", box.file));
    assert.equal((await vault(box, ASK, "decrypt", box.file)).code, 1);
    ok(await vault(box, ["Master password:", next], "decrypt", box.file));
    assert.equal(await fs.readFile(box.file, "utf8"), "original\n");
  });

  test("a failed editor leaves an encrypted recovery copy", async () => {
    const box = await sandbox();
    const result = await vault(box, ASK, "open", box.file, ...await editor(box, 'echo EDITED >> "$1"; exit 1'));
    assert.equal(result.code, 1);
    const [name, ...rest] = await recovered(box);
    assert.deepEqual(rest, []);
    assert.equal(header(path.join(box.dir, name)), "LEVLT001");
    assert.equal(await contents(box, path.join(box.dir, name)), "original\nEDITED\n");
    assert.equal(await contents(box), "original\n");
    assert.deepEqual(await leftInTmp(box), []);
  });

  test("edits survive when the protected file changed meanwhile", async () => {
    const box = await sandbox();
    const result = await vault(box, ASK, "open", box.file,
      ...await editor(box, `echo EDITED >> "$1"; touch -t 202001010000 "${box.file}"`));
    assert.equal(result.code, 1);
    assert.match(result.output, /File changed during operation/);
    assert.equal(await contents(box, path.join(box.dir, (await recovered(box))[0])), "original\nEDITED\n");
  });

  test("an unwritable folder keeps the edits and says where they are", { skip: process.getuid?.() === 0 }, async () => {
    const box = await sandbox();
    const result = await vault(box, ASK, "open", box.file,
      ...await editor(box, `echo EDITED >> "$1"; chmod 500 "${box.dir}"`));
    await fs.chmod(box.dir, 0o700);
    assert.equal(result.code, 1);
    assert.match(result.output, /UNENCRYPTED in/);
    const [folder] = await leftInTmp(box);
    assert.equal(await fs.readFile(path.join(box.tmp, folder, "a.txt"), "utf8"), "original\nEDITED\n");
  });

  test("files an application adds beside the plaintext are deleted too", async () => {
    const box = await sandbox();
    ok(await vault(box, ASK, "open", box.file, ...await editor(box, 'cp "$1" "$1.backup"; echo EDITED >> "$1"')));
    assert.deepEqual(await leftInTmp(box), []);
  });

  test("waits when the editor returns at once", async () => {
    const box = await sandbox();
    // The edit lands after the launcher has already exited, like `code` without --wait.
    ok(await vault({ ...box, env: { REPLY_DELAY: "2000" } }, [...ASK, "press Enter here:", ""], "open", box.file,
      ...await editor(box, '(sleep 1; echo LATE >> "$1") & exit 0')));
    assert.equal(await contents(box), "original\nLATE\n");
  });

  test("a missing editor fails before asking for the password", async () => {
    const box = await sandbox();
    const result = await vault(box, [], "open", box.file, "--editor", "no-such-editor");
    assert.equal(result.code, 1);
    assert.match(result.output, /Editor not found/);
    assert.doesNotMatch(result.output, /Master password/);
  });

  for (const [signal, code] of [["SIGINT", 130], ["SIGTERM", 143], ["SIGHUP", 129]]) {
    test(`${signal} while editing saves the edits and removes the plaintext`, async () => {
      const box = await sandbox();
      const pidFile = path.join(box.dir, "pid");
      const running = vault(box, ASK, "open", box.file,
        ...await editor(box, `echo EDITED >> "$1"; echo $PPID > "${pidFile}.tmp"; mv "${pidFile}.tmp" "${pidFile}"; exec sleep 15`));
      await waitFor(() => existsSync(pidFile));
      process.kill(Number(readFileSync(pidFile, "utf8")), signal);
      const result = await running;
      assert.equal(result.code, code, result.output);
      assert.deepEqual(await leftInTmp(box), []);
      assert.deepEqual((await fs.readdir(box.dir)).filter(name => name.endsWith(".vault-lock")), []);
      assert.equal(await contents(box, path.join(box.dir, (await recovered(box))[0])), "original\nEDITED\n");
      assert.equal(await contents(box), "original\n");
    });
  }

  for (const [name, { text, body, hook = "", edited }] of Object.entries({
    "while the application has saved edits": {
      text: "press Enter here:", body: "exit 0", hook: 'echo EDITED | tee -a "$TMPDIR"/local-vault-*/a.txt', edited: true
    },
    "while the application has no saved edits": { text: "press Enter here:", body: "exit 0", edited: false },
    "while a blocking editor runs": {
      text: "READY", body: 'echo EDITED >> "$1"; echo READY; exec sleep 15', edited: true
    },
    "at the password prompt": { text: "Master password:", body: "exit 0", edited: false }
  })) {
    test(`closing the terminal ${name} leaves no plaintext`, async () => {
      const box = await sandbox();
      const quote = value => `'${value}'`;
      const args = [process.execPath, cli, "open", box.file, ...await editor(box, body)].map(quote).join(" ");
      const closed = spawnSync("expect", [path.join(here, "close.exp"), text, hook, PW, args], {
        env: { ...process.env, TMPDIR: box.tmp, EDITOR: "", VISUAL: "" }, encoding: "utf8"
      });
      assert.equal(closed.status, 0, closed.stdout + closed.stderr);
      await waitFor(() => !existsSync(path.join(box.dir, ".a.txt.vault-lock")));
      assert.deepEqual(await leftInTmp(box), []);
      const copies = await recovered(box);
      assert.equal(copies.length, edited ? 1 : 0);
      if (edited) assert.equal(await contents(box, path.join(box.dir, copies[0])), "original\nEDITED\n");
      assert.equal(await contents(box), "original\n");
    });
  }

  test("a lock blocks a second session; after SIGKILL it clears and cleanup finds the plaintext", async () => {
    const box = await sandbox();
    const pidFile = path.join(box.dir, "pid");
    const running = vault(box, ASK, "open", box.file,
      ...await editor(box, `echo $PPID > "${pidFile}.tmp"; mv "${pidFile}.tmp" "${pidFile}"; exec sleep 6`));
    await waitFor(() => existsSync(pidFile));
    const blocked = await vault(box, [], "decrypt", box.file);
    assert.equal(blocked.code, 1);
    assert.match(blocked.output, /Vault file locked/);
    assert.doesNotMatch(blocked.output, /WARNING/);

    process.kill(Number(readFileSync(pidFile, "utf8")), "SIGKILL");
    await running;
    assert.equal((await leftInTmp(box)).length, 1);
    const next = await vault(box, ASK, "decrypt", box.file);
    ok(next);
    assert.match(next.output, /Cleared a lock/);
    assert.match(next.output, /WARNING: An earlier Vault session/);
    ok(await vault(box, ["Permanently delete 1", "n"], "cleanup", box.dir));
    assert.equal((await leftInTmp(box)).length, 1);
    ok(await vault(box, ["Permanently delete 1", "y"], "cleanup", box.dir));
    assert.deepEqual(await leftInTmp(box), []);
  });

  test("a 2.2.0 lock directory is respected", async () => {
    const box = await sandbox();
    await fs.mkdir(path.join(box.dir, ".a.txt.vault-lock"));
    const result = await vault(box, [], "decrypt", box.file);
    assert.equal(result.code, 1);
    assert.match(result.output, /Vault file locked/);
  });

  test("-o refuses to overwrite without --force", async () => {
    const box = await sandbox();
    const out = path.join(box.dir, "out");
    await fs.writeFile(out, "keep");
    assert.equal((await vault(box, [], "decrypt", box.file, "-o", out)).code, 1);
    assert.equal(await fs.readFile(out, "utf8"), "keep");
    ok(await vault(box, ASK, "decrypt", box.file, "-o", out, "--force"));
    assert.equal(await fs.readFile(out, "utf8"), "original\n");
  });
});
