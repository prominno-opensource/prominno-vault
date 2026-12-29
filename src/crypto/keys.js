import argon2 from "argon2";
import { ARGON2_OPTIONS } from "../constants.js";

export async function deriveKey(password, salt) {
  if (typeof password !== "string" || password.length === 0) {
    throw new Error("Master password cannot be empty.");
  }

  return argon2.hash(Buffer.from(password, "utf8"), {
    ...ARGON2_OPTIONS,
    salt,
    raw: true
  });
}
