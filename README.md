# Prominno Vault

Encrypt files locally on Windows, macOS, and Ubuntu. Vault uses AES-256-GCM and Argon2id and keeps the original filename.

## Install

Requires Node.js 20 or later. On Windows, use an NTFS folder where you can set file permissions.

```sh
npm install -g @prominno_labs/prominno-valut
```

## Try it

Start with a sample file named `notes.txt`. Close it before encrypting.

```sh
vault encrypt notes.txt
vault status notes.txt
vault open notes.txt
```

Choose a password of at least 12 characters. **Vault replaces the file in place. There is no password recovery.** To keep the original, use `vault encrypt notes.txt -o notes.enc` instead.

Use `vault open` to edit a temporary copy. For an Excel workbook, run `vault open budget.xlsx` to launch the default spreadsheet app. Save and close the file before pressing Enter if prompted. Wait for Vault to confirm re-encryption.

| Command | What it does |
| --- | --- |
| `vault passwd notes.txt` | Change the password |
| `vault decrypt notes.txt` | Replace the encrypted file with plaintext |
| `vault cleanup .` | Review temporary files left by interrupted sessions |
| `vault --help` | List all commands |

Keep an independent backup of important files. Write protection cannot prevent every overwrite or deletion. If editing fails, check Vault’s message for an encrypted recovery copy or leftover plaintext.

[Report a bug](https://github.com/prominno-opensource/prominno-vault/issues) · [Report a security issue](https://github.com/prominno-opensource/prominno-vault/blob/main/SECURITY.md) · [MIT License](https://github.com/prominno-opensource/prominno-vault/blob/main/LICENSE)
