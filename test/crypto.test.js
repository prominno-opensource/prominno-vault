import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { decryptStream, encryptStream, resolvePassword } from "../src/crypto/encryption.js";
import { checkNewPassword } from "../src/utils/password.js";
import { chooseEditor } from "../src/utils/editor.js";

const fixtures = fileURLToPath(new URL("./fixtures/", import.meta.url));
const collect = async chunks => {
  const all = [];
  for await (const chunk of chunks) all.push(chunk);
  return Buffer.concat(all);
};
const dir = await fs.mkdtemp(path.join(os.tmpdir(), "vault-unit-"));
test.after(() => fs.rm(dir, { recursive: true, force: true }));
let counter = 0;
const store = async data => {
  const file = path.join(dir, String(counter++));
  await fs.writeFile(file, data);
  return file;
};

test("round trips around chunk boundaries", async () => {
  for (const size of [0, 1, 2 ** 20 - 1, 2 ** 20, 2 ** 20 + 1, 5_000_000]) {
    const plain = crypto.randomBytes(size);
    const file = await store(await collect(encryptStream([plain], "pw")));
    assert.ok((await collect(decryptStream(file, "pw"))).equals(plain), `size ${size}`);
  }
});

test("rejects a change to any byte, truncation and extension", async () => {
  const data = await collect(encryptStream([Buffer.from("secret")], "pw"));
  const rejects = async bytes => assert.rejects(collect(decryptStream(await store(bytes), "pw")));
  for (let i = 0; i < data.length; i++) {
    const changed = Buffer.from(data);
    changed[i] ^= 1;
    await rejects(changed);
  }
  await rejects(data.subarray(0, -1));
  await rejects(Buffer.concat([data, Buffer.from([0])]));
  await rejects(Buffer.alloc(0));
});

test("uses a fresh salt and nonce each time", async () => {
  const [a, b] = await Promise.all([1, 2].map(() => collect(encryptStream([Buffer.from("x")], "pw"))));
  assert.ok(!a.subarray(8, 24).equals(b.subarray(8, 24)));
  assert.ok(!a.subarray(24, 36).equals(b.subarray(24, 36)));
});

test("reads files made by 2.2.0", async () => {
  for (const [name, typed] of [["short-password", "x"], ["decomposed-password", "cafe\u0301"], ["decomposed-password", "caf\u00e9"]]) {
    const file = path.join(fixtures, `v2.2.0-${name}.vault`);
    const password = await resolvePassword(file, typed);
    assert.equal(String(await collect(decryptStream(file, password))), "made by 2.2.0\n");
  }
});

test("accented passwords work in either Unicode form", async () => {
  for (const [a, b] of [["caf\u00e9", "cafe\u0301"], ["cafe\u0301", "caf\u00e9"]]) {
    const file = await store(await collect(encryptStream([Buffer.from("hi")], a)));
    await resolvePassword(file, b);
    await assert.rejects(resolvePassword(file, "cafe"), /wrong master password/);
  }
});

test("rejects weak new passwords", () => {
  for (const weak of ["", "x", "elevenchars", "aaaaaaaaaaaaaaaa", "abababababababab"]) {
    assert.notEqual(checkNewPassword(weak), true, weak);
  }
  assert.equal(checkNewPassword("correct horse battery"), true);
});

test("chooses an editor by file type", { skip: process.platform === "win32" }, () => {
  const saved = { ...process.env };
  try {
    process.env.EDITOR = "sh -x";
    delete process.env.VISUAL;
    assert.match(chooseEditor("a.txt").command, /\/sh$/);
    assert.deepEqual(chooseEditor("a.txt").args, ["-x"]);
    if (process.platform === "darwin") assert.equal(chooseEditor("a.XLSX").command, "/usr/bin/open");
    assert.match(chooseEditor("a.xlsx", "sh").command, /\/sh$/);
    assert.throws(() => chooseEditor("a.txt", "no-such-editor --wait"), /Editor not found: no-such-editor/);
  } finally {
    process.env = saved;
  }
});
