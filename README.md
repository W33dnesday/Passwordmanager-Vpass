# vpass

A local-first, zero-trust, single-file encrypted lightweight CLI password manager.

## Tech Stack

- Language: Rust (Edition 2021)
- Key Derivation (KDF): `argon2`
- Authenticated Encryption (AEAD): `chacha20poly1305` + `rand`
- Memory Safety: `zeroize`
- CLI Parsing: `clap` (derive)
- Serialization & Errors: `serde` / `serde_json` / `thiserror`
- Prompt & Clipboard: `rpassword` / `arboard`

## Installation & Build

Requires a local Rust toolchain (`cargo` / `rustc`):

```bash
# Build the release binary
cargo build --release

# Install to your global PATH (lets you run `vpass` from any directory)
cargo install --path .
```

## Usage

The default vault path is `~/.config/vpass/vault.enc` (`%USERPROFILE%\.config\vpass\vault.enc` on Windows). You can override it with `--vault <PATH>` or the `VPASS_VAULT` environment variable.

```bash
# 1. Initialize the vault and set a master password
vpass init

# 2. Interactively add an entry (username, hidden password input, notes)
vpass add github

# 3. List all entries (shows name, username, and last updated time; never shows passwords)
vpass list

# 4. Get a password (copied to clipboard by default and auto-cleared after 15s, no terminal echo)
vpass get github

#    Set a custom clipboard auto-clear delay in seconds (0 disables auto-clear)
vpass get github --clear-after 30

#    Print plaintext entry details directly in the terminal
vpass get github --show

# 5. Edit an existing entry (press Enter to keep the current value)
vpass edit github

# 6. Delete an entry after confirmation
vpass rm github
```

### Custom Vault Path

```bash
# Specify via CLI option
vpass --vault ./my_vault.enc init
vpass --vault ./my_vault.enc list

# Or via environment variable (Linux/macOS)
export VPASS_VAULT="$HOME/sync/vault.enc"
# Windows PowerShell
$env:VPASS_VAULT = "D:\backup\vault.enc"
```

## Security Notes

- All passwords are read via hidden terminal input. Plaintext CLI flags such as `-p` / `--password` are intentionally unsupported to keep secrets out of shell history.
- Vault updates use a temporary file, `sync_all`, and atomic rename to prevent corruption on unexpected crashes or power loss.
- This tool runs completely offline with no password recovery mechanism. Keep your master password safe and back up `vault.enc` regularly.
