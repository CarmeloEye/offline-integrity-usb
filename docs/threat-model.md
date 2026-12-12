# Threat model

## The situation it is built for

Someone had control of the installed system (malware, a stolen-and-returned laptop, an "evil maid"). The question:
**is every system file still what the distro shipped, and if not, what changed?** Asked from the running system,
the answer cannot be trusted — the system may lie about itself. So the check runs from a separate, read-only
environment: the distro's official live ISO on a USB stick, plus this tool on the same stick.

## Trusted

- The stick: the official live ISO (byte-for-byte, checked by `tools/verify-stick.sh`) and the tool files you
  tested. Keep the stick out of untrusted computers; plug it into the protected computer only while it is shut down.
- The distro's signing keys **as shipped on the live ISO** (never the keyring on the checked disk).
- The distro's archives and snapshot archive (over HTTPS; apt checks the signatures).
- fwupd on the live system, for what firmware reports about itself.

## Untrusted

Everything on the checked disk: files, symlinks, the dpkg database and logs, `/etc/os-release`, the initrd, the
EFI and `/boot` partitions (unencrypted on most installations), partition IDs and labels.

## Defended (examples)

- Modified or replaced package files, permissions or owners; planted files in system folders.
- A tampered initrd (passphrase logger) or bootloader, including content hidden in unusual initrd structure.
- New SUID programs or file capabilities, extra root accounts, group passwords, userdb records.
- A forged dpkg database or log (proof always comes from the signed index + file hash, never from local records).
- Decoy partitions that copy the IDs of yours; an attempt to boot the stick into a look-alike "live system" placed
  on the internal disk (boot pinning, casper-based distros).
- A repair that would undo legitimate updates (boot files are restored only with no package change since approval,
  unless they contain content nothing explains).

## Not defended (limits)

- **Firmware that lies about itself**, and the stick's own hardware. fwupd sees only what firmware reports.
- **Extended-support (e.g. Ubuntu Pro/ESM) versions** cannot be fetched by the stick: shown as not verifiable.
- **Data and most of your home folder** are not checked (only listed start-up and configuration items are).
- **Consistent rewriting of all disk IDs and the firmware boot entry**: the identity step cannot see it, but the
  EFI and `/boot` content checks still compare contents.
- **The fingerprint on screen is printed by the tool itself.** A stick tampered with in an untrusted computer
  could print a fake one; `tools/verify-stick.sh` from a trusted machine is the real check.
- **Debian (live-boot)**: no boot pinning and no text mode yet — the stick boots like the plain ISO.
- **Debian 13 / Mint 22**: their live Python (< 3.14) has no zstd decoder; the live system's `zstd` program is
  used instead. Without it, a zstd initrd is reported as *cannot verify* instead of being checked.
- Approval is a human decision: the tool shows everything that cannot be proven, but it cannot know whether a
  change was yours.
