import { password } from "@inquirer/prompts";
import { MIN_PASSWORD_LENGTH } from "../constants.js";

export function checkNewPassword(input) {
  const characters = [...input.normalize("NFC")];
  if (characters.length < MIN_PASSWORD_LENGTH) {
    return `Use at least ${MIN_PASSWORD_LENGTH} characters. Several random words work well.`;
  }
  if (new Set(characters).size < 5) return "Too repetitive. Use more varied characters.";
  return true;
}

export function askPassword(message = "Master password:") {
  return password({
    message,
    mask: "*",
    // Existing files may have shorter passwords, so only reject an empty one.
    validate: input => input.length > 0 || "Password cannot be empty."
  });
}

export async function askNewPassword(label = "master password") {
  const first = await password({
    message: `${label[0].toUpperCase()}${label.slice(1)}:`,
    mask: "*",
    validate: checkNewPassword
  });
  const second = await password({ message: `Confirm ${label}:`, mask: "*" });
  if (first.normalize("NFC") !== second.normalize("NFC")) throw new Error("Passwords do not match.");
  return first;
}
