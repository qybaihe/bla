# Security Policy

## Scope

BLA (`bla-agents`, published alongside the `bla-shield` alias) is a defensive software-protection toolkit. We take the functional integrity and safety of protected artifacts seriously, and we treat the tool's own honesty as part of its security surface: a report that claims protection the tool did not apply is in scope, because downstream release gates and agents make decisions from it.

The following are in scope: the `bla` CLI; the MCP stdio server (`npx bla-agents mcp`, every tool it exposes, including the paths each tool writes); the bundler plugins for Vite, Rollup, Webpack and esbuild; the `bla-readonly` package; the format parsers and shields for every supported artifact; the generated runtime and loader hooks that get emitted into a protected artifact; and the manifest signing and verification path.

## Reporting a vulnerability

Report privately through GitHub Security Advisories on this repository, using the "Report a vulnerability" button on the Security tab. Do not open a public issue for a suspected vulnerability: this project protects shipping software, so a public report is a disclosure before a fix exists.

Please include a minimal reproducible example where you can, the exact version you tested (`bla --version`), your platform and Node version, and what you expected to happen. If the issue is in a parser, a truncated or otherwise hostile input file is more useful than a description of it.

If you are unsure whether something is in scope, report it privately and ask. We would rather triage a report that turns out to be expected behaviour than miss one.

## What we consider a vulnerability

1. A bug where protecting an artifact changes its runtime behaviour or output, or corrupts the container it is stored in.
2. A defect in a format parser reachable from an artifact we are asked to harden: out-of-bounds reads, unhandled malformed input, a crash, or an unbounded resource use.
3. A path, permission or write-safety defect: writing outside the admitted output root, overwriting a source file during `apply`, following a symlink out of the tree, or a backup that cannot be restored.
4. A bypass where an automated reverse-engineering agent recovers literal secrets without hitting the resource-limit tripwires the tool reports as tripped.
5. A case where the tool reports work it did not do: decoy counts, countered vectors, a defense score, a "protected" status or a clean scan result for an artifact or tree that was left unchanged or was not fully inspected.
6. A defect in the manifest signing or verification path, in the MCP request handling, or in the setup/uninstall code that writes into a user's agent configuration.

## What we do not consider a vulnerability

The deception, exhaustion and misdirection payloads are the product, not a defect: hardened artifacts are intended to mislead an automated reverse-engineering agent, and text that does so is in scope only when it breaks the protected program or leaks real credentials. The opt-in LLM-directive layer follows the same rule and is off by default.

Synthetic canary values planted in artifacts (`AKIAIOSFODNN7EXAMPLE`-shaped strings and similar) are decoys, not credentials. Reports about them being flagged by a secret scanner are welcome as usability issues, not as credential exposure.

## Supported versions

Fixes land on the latest published minor line. The table below reflects what receives security releases; older minors may receive a fix at the maintainer's discretion when the change is small and self-contained.

| Version | Supported |
| --- | --- |
| 3.17.x | Yes |
| 3.16.x and earlier | No |

## What to expect

We aim to acknowledge a private report within five business days and to tell you whether we consider it a vulnerability and what we intend to do. We will keep you updated as a fix progresses and credit you in the release notes unless you ask us not to. Please give us a reasonable window to ship a fix before any public disclosure, and coordinate the disclosure date with us so users have a version to upgrade to.
