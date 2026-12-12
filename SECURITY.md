# Security policy

This is a security tool: a bug can mean a false "OK". Please report vulnerabilities **privately** through
GitHub's "Report a vulnerability" (Security tab) rather than a public issue.

Useful in a report: the distro and version, the disk layout, the exact scenario (what an attacker who controlled
the installed system writes to its disk), what the tool reported, and what it should have reported.

In scope: anything that lets content on the checked disk produce a false OK or approval, run code, write outside
the target or onto the stick, steer the boot of the stick, or make a repair damage the system.
Out of scope: the limits listed in [docs/threat-model.md](docs/threat-model.md).
