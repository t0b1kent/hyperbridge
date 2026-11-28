# Security Policy

HyperBridge is an x86/x86-64 → ARM64 translator based on [FEX-Emu](https://github.com/FEX-Emu/FEX), used by [MacRunner](https://github.com/t0b1kent/macrunner-app) to run Windows software through Wine on Apple Silicon. It is maintained by one developer, [Timur Ravilov](https://macrunner.app/about/).

## Supported versions

Security fixes go to the `main` branch and the latest [release](https://github.com/t0b1kent/hyperbridge/releases). Older releases are not patched.

## Reporting a vulnerability

**Please do not report security problems in public issues, discussions or pull requests.**

Report privately in one of these ways:

1. **GitHub private vulnerability reporting (preferred):** open the [Security tab](https://github.com/t0b1kent/hyperbridge/security) and choose **Report a vulnerability**, or go straight to [this form](https://github.com/t0b1kent/hyperbridge/security/advisories/new). Only you and the maintainer can see the report.
2. **Email:** zaryadradostitobi@gmail.com, subject starting with `HyperBridge security`.

Please include:

- the commit or release you tested and how you built or obtained it;
- the host (Mac model, macOS version) and, if relevant, the Wine/MacRunner version;
- what an attacker can do and under which conditions;
- steps to reproduce, or a proof of concept (a small guest program is ideal).

## What happens next

- I aim to acknowledge reports within 7 days. This is a one-person project, so replies can occasionally take longer.
- I will confirm the problem, work on a fix and agree a disclosure date with you. For confirmed issues I can publish a GitHub security advisory and credit you if you wish.
- There is no paid bug bounty.

## Scope and threat model

HyperBridge translates guest code so that it runs **inside the same process and with the same permissions** as the host program. It is **not a security boundary or sandbox**: guest code is expected to be able to do anything the process itself can do. Reports that guest code can reach host memory, files or system calls available to that process are therefore usually not vulnerabilities in themselves.

In scope, for example:

- a mistake in translation, memory protection or code-cache handling that lets data become executable code the guest program did not intend, or bypasses a protection that the guest program or OS relies on;
- memory-safety bugs in HyperBridge's own code that untrusted input (such as a crafted executable or data file) can trigger;
- problems in the build scripts or release artifacts published in this repository.

Out of scope:

- bugs that exist unchanged in upstream FEX-Emu: please report them to the [FEX-Emu project](https://github.com/FEX-Emu/FEX). Tell me as well if HyperBridge ships the affected code;
- vulnerabilities in Wine, DXMT or other third-party components (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md));
- issues in the MacRunner app, which has its own policy in [t0b1kent/macrunner-app](https://github.com/t0b1kent/macrunner-app/security/policy). Either repository is fine if you are unsure where an issue belongs.
