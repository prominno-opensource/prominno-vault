import { password } from "@inquirer/prompts";

export async function askPassword({ confirmation = false, newPassword = false } = {}) {
  const value = await password({
    message: newPassword ? "New password:" : "Master password:",
    mask: "*",
    validate: (input) => input.length > 0 || "Password cannot be empty."
  });

  if (confirmation) {
    const second = await password({
      message: newPassword ? "Confirm new password:" : "Confirm master password:",
      mask: "*",
      validate: (input) => input.length > 0 || "Password cannot be empty."
    });
    if (value !== second) throw new Error("Master passwords do not match.");
  }
  return value;
}
