# offline-integrity-usb

An integrity check for a Debian-family Linux computer that runs **from a USB stick, outside the system it checks**.
The stick boots the distro's official live ISO (unmodified), unlocks your disk read-only, and proves every installed
package file against the distro's **signed** archives — not against the local package database, which an attacker
who controlled the system could have rewritten. What cannot be proven is shown to you once, then pinned. A guided
text-mode session asks only YES/NO questions; a repair puts back proven files, saves every old file first, and can
be undone.

| Distro | Status |
|---|---|
| Ubuntu 26.04 | **tested** end to end on real hardware (casper live ISO, LUKS+LVM, dracut) |
| Debian 13 | **experimental** — implemented and unit-tested, not yet run on a real boot (live-boot: no boot pinning/text mode yet) |
| Linux Mint 22 | **experimental** — implemented and unit-tested, not yet run on a real boot |

On Debian 13 and Mint 22 the live system's Python is older than 3.14; zstd initrds are then decoded with the live
system's `zstd` program (tested against Python 3.14's decoder). If a live ISO lacks that program, the initrd shows
as *cannot verify* (never OK).

UEFI machines only; root (and a separate /boot, if any) must be ext4; disk layouts LUKS+LVM, LUKS, or unencrypted.

## What it checks

- **Packages** — every file of every installed package vs a fresh signature-checked download from the distro
  (older installed versions from the distro's signed *snapshot* archive). Permissions and owners too.
- **Files no package explains** under `/usr`, `/boot` and security-relevant parts of `/etc`; rebuilt caches
  (module indexes, MIME, GSettings, Python bytecode) are rebuilt and compared.
- **initrd** — unpacked exactly like the kernel does; every file proven, rebuilt, or shown.
- **Bootloader** — EFI binaries vs proven shim/grub, `grub.cfg` changes in full.
- **SUID/SGID and file capabilities**, **accounts and admin groups**, **library cache**, **snaps** (vs the Snap
  Store's signatures), **firmware** (fwupd security report, measured firmware fingerprint), and a **baseline** of
  every system file vs your last approval.
- Optionally **Claude Code configuration** (rules file, hooks, MCP servers) if the computer uses it.

The stick also protects itself: it boots **only from itself** (GRUB menu and live root pinned to the stick's USB
id, casper-based distros), and `tools/verify-stick.sh` proves the stick is still exactly the signed ISO plus the
tool you tested.

## Quick start

1. Download the official live ISO of **the distro and release installed on this computer**, with the distro's
   signed checksum files, into one folder:

   | Distro | Files next to the ISO | Signing key |
   |---|---|---|
   | Ubuntu | `SHA256SUMS`, `SHA256SUMS.gpg` | already on Ubuntu (`ubuntu-keyring`) |
   | Debian (experimental) | `SHA256SUMS`, `SHA256SUMS.sign` | `sudo apt install debian-keyring` |
   | Linux Mint (experimental) | `sha256sum.txt`, `sha256sum.txt.gpg` | a key file, passed as a second argument (below) |

   Linux Mint key file, as the Mint installation guide gets it:
   `gpg --keyserver hkp://keys.openpgp.org:80 --recv-key 27DEB15644C6B3CF3BD7D291300F846BA25BAE09`, then
   `gpg --export 27DEB15644C6B3CF3BD7D291300F846BA25BAE09 > mint-iso-key.gpg`. Where the key file comes from does
   not matter: it is accepted only if the signature is made by the key pinned by fingerprint in `profiles/mint.json`.
2. Plug in a USB stick (≥ ISO size + 1 GB; it will be erased) and run on the computer to be protected:
   ```bash
   sudo bash tools/build-usb.sh /path/to/live.iso
   ```
   Linux Mint: `sudo bash tools/build-usb.sh /path/to/live.iso mint-iso-key.gpg`.
   How the ISO is checked: [docs/design.md](docs/design.md#verifying-the-live-iso).
3. Make and print the card with the fingerprint the build printed: `bash tools/card.sh <fingerprint>`.
4. To check: shut down, boot the stick, keep the first menu entry. Answer the questions. Approve only what you did.
5. After changing the tool: `sudo bash tools/update-stick.sh`, then `sudo bash tools/verify-stick.sh /path/to/live.iso`
   (Linux Mint: add the key file as for the build).

Optional: `sudo bash tools/install-initramfs-hook.sh` (rebuild the initrd after library updates).
The stick's own manual is [src/README.txt](src/README.txt).

## Read before trusting it

- [docs/threat-model.md](docs/threat-model.md) — what it defends against, what it does not.
- [docs/design.md](docs/design.md) — how proof works, boot pinning, distro profiles.
- [docs/security-reviews.md](docs/security-reviews.md) — what eight review rounds found and how it was fixed.

## Repository layout

| Folder | What it holds |
|---|---|
| `src/` | what goes onto the stick: engine `integrity.py`, wrapper `integrity`, guided `start`, boot pinning `stick-boot/` |
| `tools/` | run on your normal computer: build, update, verify the stick; fetch reports; card |
| `profiles/` | one file per distro: signed archives, keyring, snapshot archive, live system |
| `tests/` | offline suites (`bash tests/run_all.sh`; `SKIP_ONLINE=1` skips the network suite) |
| `docs/` | threat model, design, security review history |
| `map/` | ICM system map for agents and maintainers: *what is X, what breaks if I change X* |

Agents start at [CLAUDE.md](CLAUDE.md). Contributions welcome: [CONTRIBUTING.md](CONTRIBUTING.md) — real-boot tests of Debian and Mint help most.

## License

GPL-3.0-or-later — see [LICENSE](LICENSE). Security reports: [SECURITY.md](SECURITY.md).
