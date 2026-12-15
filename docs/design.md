# Design

## The stick

| Partition | Content | Written by |
|---|---|---|
| 1–3 | the official live ISO, byte for byte (hybrid ISO layout) | `dd` in `tools/build-usb.sh` |
| ESP of the ISO | plus `GRUB.CFG`, `CASPER.IMG` (boot pinning, casper distros) | `src/stick-boot/make-stick-boot.sh` |
| 4, ext4, label `INTEGRITY` | the tool, `config.json`, `profile.json`, `reference/`, `baseline/`, `reports/`, `sessions/` | build / update / accept |

`config.json` records **this computer's** disk: the layout (`luks-lvm`, `luks` or `plain`), the UUIDs and
PARTUUIDs of the LUKS container / root / `/boot` / EFI partitions, the disk's by-id name, the home folder, the
keyboard layout, and which parts of Claude Code exist to check. `profile.json` is the distro profile.

The **fingerprint** is `sha256(integrity.py + integrity + config.json + start [+ profile.json])[:16]`. It is shown
on the first screen and printed on the card.

## One check, step by step

1. **Boot.** On casper distros, the stick's own GRUB menu (pinned to the stick's USB id) boots the live system
   with the live root pinned to the stick too, so a look-alike system on the internal disk can't take over.
   Text mode starts `start` on tty1.
2. **`start`** (guided, YES/NO) brings up the network (a Wi-Fi picker or cable), shows the fingerprint, and runs
   the wrapper.
3. **`integrity`** (wrapper, root) copies the tool into RAM. It finds the disk by its recorded IDs and refuses
   duplicates or anything not on the recorded disk. It unlocks LUKS read-only if there is one, activates only
   the recorded VG, and mounts root, `/boot` and EFI read-only with `nodev,nosuid,noexec`. Then it runs
   `integrity.py check`.
4. **`integrity.py check`** reads the installed package list from the target. It downloads the distro's signed
   indexes with the **live** keyring (never the target's), then fetches every installed `.deb` and compares it
   file by file. Versions no longer in the archive come from the snapshot archive at the moment they were
   current. Each section ends OK / WARN / FAIL / SKIP; any gap in coverage makes the whole run **INCOMPLETE**,
   never OK.
5. **Report**: the report goes to the stick (`reports/`), with a session record (`sessions/`) for later analysis.
6. **`accept`** shows everything that is not proven, in full ("IN SHORT" first). A YES pins it as the new
   reference: the baseline, approvals, boot copies and package versions.
7. **`restore`** puts back proven or approved files. Each old file is saved first, the plan has a hash that you
   confirm, and `undo` reverses it. Boot files are restored only if no package changed since the approval.

## What counts as proof

- **Package file**: the same hash as the file inside the `.deb` whose index line is signed by the distro.
- **Generated file** (module index, MIME cache, GSettings schema, Python bytecode, initrd member): rebuilt from
  proven inputs and compared, or traced to a proven source (the same content under a known name).
- **Configuration** (`/etc`): from a package's conffile hash, from a verified maintainer script that writes it, or
  from your approval.
- Everything else counts as **not proven**: it is shown and needs your approval. It is never silently trusted.

## Distro profiles

`profiles/<id>.json` tells the engine where proof comes from:

| Field | Meaning |
|---|---|
| `archives[]` | `url`, `suites` (`{c}` = archive codename, `{v}` = release codename), optional `components`, `keyring` |
| `snapshot[]` | snapshot archive: `url` with `{stamp}`, `suite`, optional apt `options` |
| `codename_key` | which os-release key gives `{c}` (Mint: `UBUNTU_CODENAME`) |
| `keyring` | default signing keyring **path on the live system** |
| `official_hosts_regex` | which download hosts count as the distro itself |
| `esm_marker`, `esm_note` | versions that the stick cannot fetch (Ubuntu Pro) |
| `live` | `casper` (Ubuntu, Mint: boot pinning + text mode) or `live-boot` (Debian: not yet) |
| `iso` | how the live ISO is verified: `pattern` (official file name), `sums` + `sig` (checksum and signature file names), `fingerprints` (pinned signing keys), `keyrings` (default: `keyring`), `key_hint` |

Without `profile.json`, the built-in default is Ubuntu, so sticks built before profiles existed keep working.
The profile is loaded only from the stick and validated: unknown keys or a non-HTTPS URL are refused.

**Debian**: its snapshot archive (`snapshot.debian.org`) serves old `Release` files whose `Valid-Until` has
passed, so the profile sets `check-valid-until=no` for the snapshot only. The signature is still checked. The
release suite itself is included, because Debian point releases change it.
**Mint**: the Ubuntu base archive (`{c}` = Ubuntu codename) plus Mint's own signed repository (`{v}`). Mint has
no snapshot archive, so older versions of Mint's own packages show as "cannot be verified".

## Verifying the live ISO

`tools/iso-verify.sh` runs before `build-usb.sh` writes anything and before `verify-stick.sh` compares anything:

1. The checksum and signature files named in the profile are read **once** into a private temporary folder;
   everything after that uses only these copies, so swapping files in the download folder during the check
   changes nothing.
2. `gpgv` checks the detached signature. The verdict is read from its machine-readable status lines (`VALIDSIG`,
   `BADSIG`, `EXPKEYSIG`, `REVKEYSIG`), never from its translated messages. Any bad signature refuses the ISO.
3. Debian and Mint **pin** their ISO signing keys by full fingerprint (from debian.org/CD/verify and the Linux Mint
   installation guide). Only a valid signature whose signing key or primary key is pinned counts, so a key file
   from a keyserver, a download or a USB stick is safe to use: a different key cannot produce that fingerprint.
   An expired or revoked pinned key refuses the ISO. Ubuntu pins nothing and accepts a valid signature from the
   keyring the system already has (`ubuntu-archive-keyring.gpg`, which holds the Ubuntu CD image key).
4. The ISO's file name must match the profile's `pattern`, and `build-usb.sh` also requires this computer's
   release (`VERSION_ID`) in it. The signed checksum file must have exactly one line for exactly that name, and
   the ISO's own bytes are hashed against it.
5. The script prints the signed SHA-256. `build-usb.sh` hashes what it wrote **to the stick** against it, and
   `verify-stick.sh` opens the ISO once, checks that hash, and reads every compared byte from that same open file.

What it cannot catch: a distro signing key that was itself stolen, and a wrong ISO that is genuinely signed for
the same release (another edition from the same checksum file). Tests: `tests/iso_verify_test.sh`.

## Boot pinning (casper)

casper looks for its live root on **any** disk. An attacker who controlled the installed system could place a
look-alike live system there. `make-stick-boot.sh` writes a GRUB menu that searches only the stick's USB id. It
adds a small initrd layer (`CASPER.IMG`, reproducible cpio) that removes casper's netboot fallback and swap
activation, waits for the stick, and adds the tty1 text-mode launcher. `tools/verify-stick.sh` rebuilds these
files and compares them byte for byte. Debian's `live-boot` has no equivalent yet.

## Why not the existing tools

`debsums` and `dpkg --verify` compare against the md5sums in the **local** dpkg database, which an attacker can
rewrite, and they run on the system being checked. AIDE and Tripwire detect change since their own database was
made, but they don't prove that the original was what the distro shipped. paketkoll (Rust) checks package
files against package manager data at speed, and is related work. This tool combines an offline boot, proof from
signed archives, explained generated files, and guided approval and repair.
