# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities by opening a [GitHub Security Advisory](https://github.com/ollykeran/sshush/security/advisories/new) (preferred) or by emailing the maintainer privately. Do not open a public issue for security vulnerabilities.

## Secrets in memory

sshush keeps passphrases, the vault's master key and private keys out of what a dump of its processes' memory would hold: after `sshush lock`, none of them; while unlocked, no private key, and the master key only sealed. What it does on each platform, and what is left, is in [docs/vault.md](docs/vault.md#what-a-memory-dump-can-reveal). `sshush doctor` reports how the running agent keeps them.

A secret found in a memory dump of an sshush process where that page says there should be none is a vulnerability: please report it as above.
