INTEGRITY USB: offline check (and restore) of this computer and of the Claude rules
(Written for Ubuntu, the tested distro. On Debian or Linux Mint - experimental - read "Ubuntu" as your distro.)
==================================================================================

WHY FROM A USB
  A compromised system can lie to programs running on it. Booted from this stick, your
  installed system is switched off and is only read, as plain files. Everything read from
  it is treated as possibly hostile. Trust comes only from: this stick's own Ubuntu key and
  tools, files rebuilt from verified inputs, and states YOU approved (pinned by hash).

THE SIMPLE WAY (every step is a YES/NO question - nothing to type but the Wi-Fi password and your disk passphrase)
  1. Shut the computer down completely (not hibernate/suspend).
  2. Plug in the stick, power on, open the boot menu (often F12, Esc or F9), choose the USB stick. The menu must
     say "(integrity stick: boots only from this stick)" - if not, shut down. Keep the first entry,
     "Integrity check - text mode" (Enter, or wait 15 s): no desktop, your keyboard layout
     from boot on. On the first text screen the stick mounts its own INTEGRITY partition (by its
     USB id) and runs start by itself. Wi-Fi: start offers a list of networks and asks the password.
  3. Fallback, only if text mode fails: choose "Try or Install" (your keyboard layout is
     active from boot here too), open a terminal (Ctrl+Alt+T) and type this ONE line from your
     paper card (only from the card - a file or drive named INTEGRITY could be faked):
         sudo sh -c 'mount /dev/$(lsblk -no PKNAME $(findmnt -no SOURCE /cdrom))4 /mnt && bash /mnt/start'
     It mounts partition 4 of the very stick the live system booted from (/cdrom), never a
     drive picked by name or label. start then re-checks that it runs from that stick.
  4. Answer the questions:
       - "Is this the fingerprint you wrote down?"  - compare it; NO stops everything.
       - "Check this computer now?"                 - type your disk passphrase when asked.
       - the result is shown, then:
           OK    nothing to do;
           WARN  "see what approving would record?" shows EVERYTHING that would be approved,
                 in full; YES approves exactly that list (NO is preselected). If boot files
                 (bootloader / initrd) changed although NO package changed since you approved
                 them, it warns first and offers the repair plan; after a repair nothing is
                 approved until you check again. Boot changes right after updates are normal:
                 the report says so, and they are part of the approval list;
           FAIL  a repair plan is shown; YES applies exactly that plan (every old file is saved
                 on the stick first and can be undone). If the ONLY problem is that you changed
                 your rules file on purpose, it offers to approve the new rules instead.
           After a repair: a result screen (what was repaired, what was NOT, and why), then
           "Check again now?" to confirm it worked.
       Every step acts on the report THIS check wrote, never an older one. If the check did not
       finish, it says NO RESULT and offers nothing.
       - "Undo the last repair?" (only when no check ran now and the last repair is not undone)
       - "Lock the disk and shut down?"  - if the disk cannot be fully locked it says so;
         shutting down locks it anyway.
     Nothing is ever changed by a NO, and a YES applies only the exact plan you were shown: if
     anything changed in between, it refuses.

THE STICK BOOTS ONLY FROM ITSELF
  The ISO's own GRUB takes its menu from the FIRST disk with a /.disk/info file, and the live system
  (casper) takes its root image from the first disk that looks like a live medium - your internal disk
  comes first. Whoever controlled your installed system could put look-alike files on its unencrypted
  /boot or EFI partition and run THEIR "live system". So the stick has two extra files on its EFI
  partition (BOOT/GRUB/GRUB.CFG and CASPER.IMG, written by update-stick.sh): GRUB reads its menu
  there, boots the stick's own Ubuntu partition, and casper uses ONLY this stick (by its USB id);
  if it is not found within 60 s it stops ("Unable to find a medium ...") - shut down then. It never
  falls back to other disks or to a network download. The live system also never switches on a
  swap partition of your internal disk (that would write to it). The text-mode entry starts the
  guided check by itself from THIS stick's INTEGRITY partition (by its USB id), with the keyboard
  of your computer; the check shows each step, its start time and progress every 15 seconds.
  The boot menu must say "(integrity stick: boots only from this stick)". If it does not: shut down.
  Tested in a virtual machine with Secure Boot (right id: boots; wrong id: stops, no other disk used).

SESSION RECORDS (to analyse a run later)
  Every guided run leaves a folder on the stick: sessions/<date_time>/ with
    terminal.log + terminal.timing   everything shown on the screen (what you TYPE is never recorded:
                                     passphrase and Wi-Fi password stay out); replay it in real time:
                                     scriptreplay -t terminal.timing terminal.log
    logs/                            each step's log (check, approve, repair, undo, plans, summaries)
    system.txt                       date, text mode or not, boot options, disks, network state
    kernel-messages.txt.gz, boot-journal.txt.gz   the live system's own messages of that boot
    report-of-this-session.txt       which report in reports/ this run wrote
  It is saved at the end, on Ctrl+C and before shutdown. fetch-report.sh copies the newest one to
  your computer (folder report/session-<date_time>). Old ones stay until you delete them.

IS THE STICK ITSELF STILL INTACT?  (on your normal computer, stick plugged in, read-only)
         sudo bash verify-stick.sh        (in the integrity-usb folder on your computer)
  It checks that the Ubuntu ISO on your computer is the one Ubuntu signed, that the stick's Ubuntu
  part (boot code + all three Ubuntu partitions) is byte-for-byte that ISO - except the files on the
  small EFI partition, which are compared file by file: the ISO's boot programs unchanged plus exactly
  the two boot-pinning files (rebuilt here for this stick and compared; anything unusual in that
  partition's folders is refused, never guessed) - that the partitions are where the ISO has them,
  and that the tool on the stick is identical to the tested files (plain files, no links). Only the
  partition table itself is not compared (the build added INTEGRITY to it on purpose). It ends with
  "STICK OK" or lists each problem; then rebuild the stick. Do this now and then, and whenever the
  stick was out of your hands.

KEYBOARD AND LANGUAGE
  Menus are English. The stick uses the keyboard layout of the computer it was built on (recorded in
  config.json), from boot on, so the passphrase types normally. The live part of the stick is not
  changed for this (it stays exactly the signed ISO).

RUN A CHECK BY HAND (the same steps with commands)
  1.-2. as above.
  3. Terminal. Find the stick by its USB port, never by its name (a fake "INTEGRITY" could exist
     on your disk):
         lsblk -o NAME,TRAN,SIZE,LABEL
     The disk with TRAN "usb" has a partition labelled INTEGRITY (usually sda4). Mount and run:
         sudo mount /dev/sda4 /mnt
         sudo bash /mnt/integrity check
     The tool first checks that your encrypted partition, root, /boot and EFI are each found
     exactly once, on the internal disk recorded at build time (a planted decoy copy is refused).
     Type your disk passphrase. The disk is unlocked READ-ONLY (at /run/integrity-target, in RAM).
     A full run takes roughly 30-90 minutes (it downloads ~2-3 GB of Ubuntu packages to compare).
  4. Compare the printed "Tool fingerprint" with the one noted at build time. It covers the
     tool, its settings and the guided start.
  5. Read the report: /mnt/reports/<date>.txt
  6. sudo bash /mnt/integrity close   then shut down, remove the stick.
  accept / restore / undo also take --plan-only (show what would happen, change nothing).

VERDICTS
  OK          every check ran and everything is proven or approved and unchanged.
  WARN        something needs your review (NEW / CHANGED items, missing updates, ...).
  FAIL        proof of tampering, a crashed check, a CHANGED privileged program, or your
              rules file differs from the approved copy.
  INCOMPLETE  some check could not run (no internet, first run without baseline, partial run).
              It is added to the verdict ("WARN + INCOMPLETE") and is never "clean".

FIRST RUN AND APPROVALS
  The first report lists everything that cannot be proven automatically: your config edits
  (with the exact diff against Ubuntu's original), generated files, files no package owns,
  third-party repositories, the initrd leftovers, grub.cfg, privileged programs, ...
  Read them. If every item is something you expect:
         sudo bash /mnt/integrity accept
  This pins every reviewed item to its exact hash, records a baseline of all checked files,
  your Claude configuration, and copies of /boot (initrd, grub.cfg) and the EFI files.
  Any later change to an approved item shows up again as "CHANGED since approval".
  accept only works right after a complete, ONLINE check in the same USB session: it refuses
  if any check was skipped or incomplete, if there are FAILs, if a restore or undo ran since,
  or if ANY recorded file differs from what that check saw. It writes everything to a staging
  folder first and only then swaps it in: a failed accept leaves the stick exactly as it was.
  It also refuses while CLAUDE.md or another Claude item is a symlink, or while your home folder,
  ~/.claude or any other watched home item (or a folder above it) is a symlink.
  If the only FAIL is that you changed CLAUDE.md on purpose (still a plain file), accept shows
  the diff and asks you to type NEW RULES.
  Third-party repositories (vendors outside your distro) are not contacted
  until you approve them; after that their packages are verified with the repo's own key
  (read from your disk: weaker than Ubuntu's key, and labelled so). If a vendor's server refuses
  the direct download, the package is fetched with apt (as your system does) and its hash checked
  the same way. A package that still cannot be fetched makes the result INCOMPLETE.

AFTER UPDATES OR WHEN YOU CHANGE YOUR RULES ON PURPOSE
  Run check, read what changed, then accept.

RESTORE (writes to your disk - only when you decide)
         sudo bash /mnt/integrity restore
  Uses the latest check report of this session (or exactly --report /mnt/reports/<date>.json.gz)
  and shows a plan first; you type YES once.
  It can put back:
    - ~/.claude/CLAUDE.md (read-only again), the Documents backup copy, Claude settings,
      hooks, agents, commands, skills and plugin list from the approved copy (with their approved
      permissions); removes hook files and MCP servers that were not approved (or whose settings
      changed). If ~/.claude.json is a symlink or cannot be read as JSON, MCP servers are NOT
      cleaned and the plan says so: fix that file by hand.
    - every file that failed the official check, from a freshly downloaded, signature-checked
      Ubuntu package (no package scripts are run). Edited config files are NOT reset unless
      you add --configs.
    - /boot initrd, grub.cfg and EFI files that the check FLAGGED, from the copies approved at
      accept time - but ONLY if no package was installed, updated or removed since then.
      After any update, grub.cfg and the initrds are rewritten on purpose (new kernel, initrd
      rebuild): putting back an old copy would undo the update (the
      computer would then start the older kernel). Then the plan only notes it, and the report
      shows the differences for you to approve.
  It runs nothing from your disk. Before changing anything it saves the old file on this
  stick (restore-backups/). Symlinked folders are not followed; such items are refused.
  Huge or sparse files (over 1 GB, or mostly holes) are not backed up and therefore not
  touched; one failed item never stops the others.
  Undo:  sudo bash /mnt/integrity undo        (or: undo <stamp>)
  Undo shows the list first and puts back the state from BEFORE the restore, including any
  tampered files the restore had replaced. Items it cannot undo are listed, never skipped silently.
  Then run check again.

WHAT IS CHECKED
  Rules       CLAUDE.md vs the approved copy + Documents backup, read-only, not a symlink;
              Claude hooks, MCP servers (incl. their settings/env, by hash), plugins.
  Packages    every installed package's files, symlinks, hard links and maintainer scripts vs
              a fresh copy from Ubuntu's archive (signature checked with THIS stick's key).
              An installed version that has since been updated is fetched from Ubuntu's signed
              SNAPSHOT archive (the archive as it was on the day you installed it; the day comes
              from your dpkg log, a hint only - proof is always the signed index + file hash).
              Links managed by update-alternatives must end in a proven program or in a folder a
              verified package ships (the choices are pinned). SUID/SGID bits set after install
              count as explained only by ONE command line in the package's verified install script
              naming exactly that mode and file, or by a dpkg-statoverride entry with exactly that
              owner, group, mode and file - the statoverride list on your disk is pinned, and once
              approved, a changed list explains nothing. A SUID/capability program that its
              package UPDATED (new file proven by Ubuntu's signature) with exactly the mode and
              capabilities you approved is fine, not a FAIL;
              conffile edits shown as diffs, half-installed packages, missing security
              updates, dpkg diversions. Permissions and owners of proven files, edited config
              files and package folders are compared with the package (a folder only when it
              became more open or changed owner); anything newly writable by everyone = FAIL.
  Accounts    every account and group from passwd/group/shadow: id, shell, whether a password is
              set (never the password hashes), and who is in an admin group (sudo, adm, ...).
              Pinned when you approve; every later change shown. A second uid/gid 0, a duplicate
              name or id, a hash inside /etc/passwd or an EMPTY password = FAIL.
  Rebuilt     aspell hashes, kernel module indexes (depmod), MIME database, GSettings schemas,
              Python bytecode (.pyc recompiled and compared), microcode in the initrd.
  Unowned     every file, symlink and special file under /usr, /boot and the security-relevant
              parts of /etc that no verified package provides; every dpkg maintainer script;
              package files reached through an unexpected symlinked folder. Hard links of proven
              files are listed (pinned as a set); in /etc, /boot and /usr/local each is shown alone.
  Libraries   every ld.so.cache entry must point to a proven library; ld.so.preload must be empty.
  initrd      parsed exactly as the kernel unpacks it (built by dracut or initramfs-tools) (every archive and compressed stream,
              hard links by the kernel's rules); each file must be a proven package file at
              its literal path, rebuilt identical, or an unchanged copy of a baselined file -
              everything else, plus its symlinks and device nodes, is shown to you. Ambiguous
              structure (duplicates, files below a symlink, odd names, mismatched hard links)
              is flagged; malformed headers or a stream that unpacks to more than ~2 GB make the
              image "cannot be verified". A symlink, folder or device named initrd.img-* in
              /boot is always shown. The initrd is unpacked into RAM without ever following a
              link inside it. Files that equal an OLDER genuine version of their package (the one
              installed when the initrd was built, fetched from the snapshot archive) are reported
              as a STALE initrd with the command to rebuild it - outdated, not tampered.
  Bootloader  EFI binaries must equal proven shim/grub/fwupd files; grub.cfg is pinned.
  Snaps       each snap file must have a signed Snap Store record for that snap and revision.
  Privileged  every SUID/SGID program and file capability on the system.
  Firmware    fwupd's security report, read from the hardware by the live system: Secure Boot,
              BIOS write/rollback protection, SPI/SMM locks, IOMMU, TPM presence, ... and the
              version of every internal firmware (BIOS, Secure Boot keys, SSD, CPU microcode).
              Pinned at accept; a protection that was on and is now off = FAIL, a new firmware
              version = WARN (normal after a BIOS update). Settings not at the recommended value
              are listed for information. Online, fwupd fetches the vendors' signed firmware list
              (LVFS) and the report lists available BIOS/firmware and Secure Boot revocation (dbx)
              updates with the security issues they fix. An approved item that fwupd stops
              reporting is never dropped silently: WARN with a strong note for BIOS measurement and
              protections (approve it only if YOU changed BIOS settings or the firmware). Approving
              that it is gone keeps its last value: if it comes back weaker, that is still FAIL. If fwupd
              fails to answer, accept is refused; if the check did not run, accept KEEPS the old
              firmware approvals. With the TPM on, the firmware's measured
              fingerprint (PCR0) is pinned with its version: the SAME version with a DIFFERENT
              measurement means the firmware code changed without an update = FAIL. (Vendors rarely publish
              reference measurements, so this detects change since accept.)
  Baseline    /boot /etc /usr /root /opt /srv, cron/anacron, polkit, and in your home: ~/.claude
              (not session logs), autostart, systemd user units, shell start files, ~/.ssh,
              ~/.local/bin, and your personal GNOME extensions (they run inside your desktop).

WHAT LEAVES THE MACHINE
  - Ubuntu's archive and snapshot archive (https): the package indexes and one download of each
    installed package (older versions from the snapshot archive), so Ubuntu's servers can see
    which packages and versions you have.
  - LVFS (fwupd.org): fwupd downloads the public firmware list; it sends nothing about you.
  - Approved third-party repositories: the same for their packages.
  - The Snap Store: the hash of each snap file and its snap id.
  No personal files, no file lists, nothing else.

WHAT IS STORED ON THIS STICK (protect it like your disk)
  Reports (they quote config diffs and MCP commands/URLs, which can contain secrets), the
  baseline (hashes only), approvals, copies of your Claude config files (settings.json may
  contain tokens or API keys in "env"), copies of /boot and EFI files, and the old versions of
  files changed by restore. All of it is readable by root only.

LIMITS
  - Ubuntu Pro (ESM) package versions cannot be verified: the stick does not use your Pro
    subscription token. They are listed as "not verifiable" and pinned by hash.
  - Firmware is checked only as far as fwupd can see it (settings and versions it reports);
    firmware that lies about itself, and the stick's own hardware, are not checked. If the
    live system has no fwupd, the check says "SKIP" and firmware is not checked at all.
  - Disk identity: every ID on your disk can be rewritten by whoever controlled it. The tool
    refuses duplicates and anything not on the recorded disk with the recorded partition IDs,
    but someone who rewrites ALL of those consistently (and the firmware boot entry) is not
    caught by this step - the EFI and /boot checks still compare the contents.
  - Files in your home other than those listed, /var (except the parts above) and your
    data are not checked.
  - The tool fingerprint is printed by the tool itself: a tampered tool could print a fake
    one. The real protection is never plugging this stick into the running computer
    (except to rebuild it). To be sure, compare the files' sha256 from another machine.
  - Restoring the initrd only works for kernels that existed at the last accept.
  - A file replaced via a fake dpkg "diversion" is detected and shown, but restore does not
    edit dpkg's records: remove the diversion and reinstall the package by hand.
  - restore never writes through a symlinked folder; such items are listed to fix by hand.
  - Before mounting your disk, the tool copies itself into RAM and runs from that copy; it
    refuses if /boot or /boot/efi on your disk is a symlink, and mounts with nodev,nosuid,noexec.
