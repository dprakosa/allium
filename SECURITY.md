# Security policy

Allium is a security tool, so reports are very welcome.

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub's private vulnerability reporting](https://github.com/dprakosa/ShellGuard/security/advisories/new) rather
than in a public issue. Include what you did, what you expected Allium to prevent, and what happened.

Particularly valuable reports show a way for code running in the sandbox, a repository's contents, or a participant
to:

- read or modify files outside the staged workspace, or reach credentials and host state;
- reach the network other than through a granted destination;
- cause a change to the real workspace without an `apply` of the reviewed change set;
- make a capability take effect without a covering grant;
- alter the journal without `allium log --verify` detecting it.

## Scope

[docs/security.md](docs/security.md) states what Allium enforces and what it does not claim. In particular, kernel
exploits, the confidentiality of the workspace itself, and processes running as the operator outside the sandbox are
outside the model. Reports in those areas are still read, but may lead to documentation changes rather than fixes.

## Supported versions

Allium is pre-1.0; fixes go to the latest release and `main`.
