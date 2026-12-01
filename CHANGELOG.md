# Changelog

## Unreleased

### Added

- `dc header restore-embedded` restores a damaged DC01 primary or hidden header directly from the container's embedded backup header slots after authenticating the backup header. Hidden-volume creation now also populates the embedded hidden backup slot.
- `--password-env` / `--hidden-password-env` / `--new-password-env` on `dc create`, `dc mount`, and `dc chpasswd`.
- Live FUSE (`--live`) now supports `setattr` (truncate/overwrite), `rmdir`, `rename`, and `statfs`.
- `dc status` and the GUI slot list now display the active volume's disk cipher.
- `sudo dc attach` maps an AES-256-XTS volume through a root `dc helper` process and `cryptsetup`. The master key stays on a pipe. Not run on a disk.
- Initramfs local-top calls `dc attach`. Windows mount requests and EFI module logic have host-side checks. No `.sys` or `.efi` was built or loaded.
- CI fuzz of decrypted header payloads and sector XTS (`header_payload`, `sector_xts`), with a crash policy. The KDF target stays local.
- `scripts/release-linux.sh` — locked release build, path remap, SHA256 sums, CycloneDX SBOM, and a same-toolchain hash check
- Classic main window (slot list, Volume field, Select File, Mount / Dismount / Create Volume). Password, creation, header backup/restore, and password change are dialogs. ML-KEM wrap and Argon2id benchmark stay under Tools.
- `dc bench` times DC01 Argon2id defaults; `--pim` times the VeraCrypt PIM mapping
- `dc keyfile` writes a random keyfile (mode 0600)
- `--wipe` prints a stderr progress meter
- Mount session keys prefer the user kernel keyring (`keyctl padd` on stdin) and fall back to the mode-0600 session file
- A wrong DC01 password no longer tries VeraCrypt's 416 MiB Argon2id. That mapping belongs to VeraCrypt headers only.
- `dc attach` checks a system-device helper request and then refuses. It does not call dmsetup or cryptsetup.
- `scripts/install-linux.sh` installs `dc`, `devicecryptor`, a man page, and a desktop launcher

### Changed

- ML-KEM-768 key wrap (`dc-crypto::keywrap`) now uses Encrypt-then-MAC (HMAC-SHA256 over encapsulated key and ciphertext, constant-time verified before decrypt) and writes decapsulation keys / unwrapped outputs mode `0600`.
- Session key store upgraded to `DCSESS02` so non-AES VeraCrypt ciphers and 2-cipher cascades (128-byte keys) dismount with the original cipher instead of failing or assuming AES-256-XTS (`DCSESS01` remains readable).
- Hardened Linux mount paths: strict mount-id validation (blocks traversal and duplicate active mount IDs), FAT checkout filename validation (blocks path traversal), checkout checkin skips symlinks, private `0700`/`0600` permissions on state/temp/mount directories, and strict sector-I/O bounds checks.
- GUI text rendering uses `lru` 0.16.4 via a pinned copy of iced_glyphon 0.6.0. That drops the vulnerable 0.12.5 release.
- DC01 format version 1 is the frozen on-disk contract (`docs/FORMAT.md`)
- Threat model signed off against the shipped Linux file-container features
- System encryption, initramfs attach, and Windows EFI stay a last stage and are not in this build
- VeraCrypt header and key CRC checks use a constant-time compare. Acceptance is unchanged.
- The 1.0 audit scope is the shipped crates. Boot and Windows drop off until that later stage.
- Public wording matches assurance: experimental unaudited containers with optional ML-KEM-768 **key wrap**, not a “post-quantum-ready VeraCrypt rewrite”
- Documented test/fuzz methodology and 1.0 assurance gates (`docs/ASSURANCE.md`, `docs/TESTING.md`)

## 0.2.0 — product ops for Linux containers

### Added

- `dc chpasswd` — change DC01 password/keyfiles without re-encrypting volume data
- `dc header backup` / `dc header restore` — primary + hidden header slot safety net
- Human-readable sizes for `--size` / `--hidden-size` (`16M`, `1G`, `512K`, …)
- Silent password prompts via `rpassword` (TTY); confirm on create/chpasswd
- Richer `dc info` / `dc status` output
- Unit + e2e coverage for chpasswd and header backup/restore

### Changed

- Workspace version **0.2.0**
- Default create size CLI default is now `16M` (same 16 MiB as before)
- README + ROADMAP updated for the usable Linux file-container slice

### Security notes

- Prefer omit `--password` or use `--password-env` to avoid argv leakage
- Mount session keys remain in `~/.local/state/devicecryptor/*.session` (mode 0600) while mounted — see `docs/SECURITY.md`

## 0.1.0 — initial public tree

- DC01 format, VeraCrypt compat open, Linux FAT checkout mounts, GUI scaffold, ML-KEM wrap
