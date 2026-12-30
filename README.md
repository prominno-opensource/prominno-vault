# Local Encrypted File Vault CLI

Cross-platform local CLI for Windows, Ubuntu and macOS. Encrypt files with AES-256-GCM and derive a per-file key from a master password using Argon2id. No password or raw key is saved.

> Security note: this is an initial implementation, not a formally audited secrets manager. Review it, test it on your target systems, and obtain a security review before relying on it for production credentials.

## Requirements

- Node.js 20+
- Windows 10/11, Ubuntu or macOS

## Installation

```bash
npm install --global @prominno_labs/prominno-valut
vault --help
```

## Usage

**Version 2 changes the defaults.** Encrypting and decrypting replace the file at its original path. Use `-o` to keep the input unchanged. Back up important data before trying this workflow.

Start with an existing sample text file. Close any application that has it open.

```bash
vault encrypt example.txt
vault status example.txt
vault open example.txt
```

Enter and confirm a password during encryption. The filename stays the same. Opening the file directly in a text editor shows binary data. Do not save over that data. Use `vault open` to get the password prompt.

After unlocking, edit the temporary copy, save it, and close the editor. Vault encrypts the saved contents and replaces the protected file when the editor exits successfully. Check for the success message. Open only trusted files.

## New in 2.3

- **Edits are not lost.** If the editor fails, the protected file changed, or Vault is interrupted, saved edits go to an encrypted `<name>.recovered-<time>` file beside the original, with the same password. If that cannot be written, Vault keeps the plaintext and prints its location.
- **Interrupted sessions clean up.** Ctrl+C, termination and closing the terminal remove the temporary plaintext. Nothing can clean up after a forced kill or power loss, so the next command in that folder warns about leftovers. Run `vault cleanup <directory>` to review and delete them.
- **New passwords need at least 12 characters.** Existing files with shorter passwords still open. Use `vault passwd` to strengthen them.
- **Accented passwords work across platforms.**
- **Stale locks clear themselves** when the session that made them ran on this computer and has ended.
- **Files up to 64 GiB** are processed in small pieces. Encrypting needs free disk space for a second copy.
- **The owner's executable permission is kept.** Group and other access is deliberately removed.
- **Spreadsheets, documents, PDFs and images** open in their default application.

The file format is unchanged: 2.3 reads older files, and 2.2 reads files made by 2.3.

## Windows write protection in 2.2

On Windows, Vault uses the system icacls utility to deny direct overwrites and appends to newly encrypted files for all users. It checks that Windows blocks a write handle before setting the read-only attribute and replacing the original. If the folder cannot enforce this rule, Vault stops before replacement. Use a local NTFS directory where you can set file permissions.

Use **vault open** to edit. After authentication, Vault opens a temporary copy and replaces the encrypted file with a newly protected one on successful exit. The old file keeps its data-write restriction throughout. In-place decryption replaces it with ordinary plaintext. The status command reports the read-only flag only.

Installing this release does not change existing files. To upgrade an intact encrypted text file, run **vault open example.txt**, enter your password, and close the editor successfully. Check for the success message. A damaged file cannot be repaired this way.

Windows may show Access Denied or offer Save As. An editor with directory permissions may still delete or replace the file, and users who can change permissions can remove the restriction. This feature cannot prevent all data loss. Other platforms retain read-only permissions.

## File protection and locking

Vault decrypts the staged encrypted file and compares its bytes with the input before replacing the original. It marks encrypted output read-only. Use `vault status example.txt` to check the flag. To protect an older writable Vault file, open it with `vault open` and close the editor successfully. Decrypting in place restores writable plaintext.

Read-only mode discourages accidental saves. An editor with permission to replace files can still overwrite or delete them. On Windows, Vault briefly clears the old file's read-only flag during replacement. Vault does not keep backups. If `vault open` cannot save an edit normally, it tries to write an encrypted `.recovered-` copy and prints its location.

Vault creates a lock file beside each input and output during changes. Other Vault sessions fail immediately on a locked path. A lock left by a crash is cleared automatically if its session ran on this computer and has ended. Locks from 2.1 and 2.2, or from another computer, must be deleted by hand: do so only after confirming that no Vault session is using the file. Do not mix Vault versions on the same file at the same time.

## Commands

| Command | Effect |
| --- | --- |
| `vault passwd example.txt` | Verify the current password, then enter and confirm a new password. |
| `vault decrypt example.txt` | Remove protection and restore plaintext at the same path. |
| `vault encrypt example.txt -o example.txt.enc` | Create an encrypted copy while leaving the plaintext in place. |
| `vault decrypt example.txt.enc -o restored.txt` | Keep the encrypted file and create a plaintext copy. |
| `vault edit example.txt` | Alias for `vault open`. |
| `vault init ./vault` | Create an optional directory for protected files. |
| `vault cleanup .` | Review and delete temporary files left by killed sessions. |
| `vault list ./vault` | Scan files recursively for the Vault header regardless of extension. |

Use `--force` with `-o` only to replace an existing destination. Status and list inspect the header only. Successful decryption verifies integrity. Existing v1 encrypted files remain readable. To keep an old .enc file when decrypting, specify a separate output path.

## Editor configuration

Windows PowerShell, VS Code:

```powershell
$env:EDITOR = "code --wait"
vault edit .\vault\production.env.enc
```

Ubuntu, VS Code:

```bash
export EDITOR="code --wait"
vault edit ./vault/production.env.enc
```

Documents, spreadsheets, PDFs and images open in the system's default application, and Vault waits for you to press Enter. Close the file there first: changes saved after you press Enter are not protected or kept.

Other files use `--editor`, then `VISUAL`, then `EDITOR`. If none is set, Windows uses Notepad; other systems use VS Code if installed, then nano, vim or vi. If an editor returns immediately, Vault asks you to press Enter when you have finished.

## Security design

- AES-256-GCM authenticated encryption.
- Argon2id key derivation, 64 MiB memory, 3 iterations, parallelism 1.
- Fresh random 16-byte salt and 12-byte nonce for every encryption.
- The header (format identifier, salt, nonce) is authenticated as AES-GCM AAD.
- Decryption authenticates the whole file before writing any plaintext.
- The derived key buffer is cleared on a best-effort basis after use.
- Plaintext temporary files are created with restrictive permissions where supported.
- Encrypted output is written via a temporary file and then atomically published/replaced.

## Critical limitations and operating guidance

1. **There is no password recovery.** If the master password is lost, encrypted files cannot be recovered. Keep a secure offline recovery copy of the passphrase.
2. The CLI does not store the password or key. Each encrypted file includes its own random salt and nonce.
3. In-place replacement changes the file identity and removes group and other permissions. Earlier copies may remain in backups or storage.
4. Temporary plaintext cleanup is best-effort, not guaranteed secure erasure. SSD wear levelling, snapshots, swap/pagefile, backups, antivirus, editor recovery files, crash dumps and indexing may retain data.
5. Use full-disk encryption (BitLocker on Windows, LUKS on Ubuntu), avoid cloud-synced temp directories, and disable editor backup/swap/recovery for sensitive files.
6. Protect the encrypted files too: encryption at rest does not protect secrets after you decrypt them or while an editor/application is using them.
7. Do not pass passwords as CLI arguments or environment variables. This CLI prompts interactively.
8. The CLI currently targets ordinary files, not directories or symlink workflows. Do not edit an encrypted file concurrently from multiple processes.
9. Use `vault open` for routine changes. In-place decryption leaves the file unprotected.

## File format v1

`MAGIC (8) || SALT (16) || NONCE (12) || CIPHERTEXT || TAG (16)`

The magic value is `LEVLT001`. Format versioning allows future migrations.

## Development

```bash
npm install
npm test
node ./src/index.js --help
```


## Install from source

```bash
npm install
npm link
vault --help
```

Windows PowerShell also supports `npm link` from the package directory. If global npm permissions cause issues, use `npx` or configure npm's global prefix.

## Reporting problems

Report bugs in [GitHub issues](https://github.com/prominno-opensource/prominno-vault/issues). Never include passwords or private files. For security problems, follow [SECURITY.md](SECURITY.md) instead.

## Contributing

Suggest changes with a pull request. Run `npm test` first. A maintainer reviews every change before it is merged.

## License

[MIT](LICENSE). Built by [Prominno Labs](https://prominno.com).
