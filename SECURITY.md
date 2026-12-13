# Security policy

## Supported versions

Only the `main` branch is maintained. Fixes are not backported.

## Reporting a vulnerability

Please report security problems privately, not in a public issue:

- **GitHub:** use [private vulnerability reporting](https://github.com/aitanibadova-commits/detection-rules/security/advisories/new)
  (Security tab → "Report a vulnerability"), or
- **Email:** aitanibadova@gmail.com with "security: detection-rules" in the subject.

Include the version or commit, the steps or input that trigger the problem, and what you expected
instead. For crashes on crafted input, attach the smallest input you have, or a script that
generates it.

I will acknowledge the report, keep you updated while I work on a fix, and credit you in the
release notes unless you prefer otherwise. Please give me a reasonable time to release a fix
before disclosing details publicly.

## Scope

In scope for **detection-rules**: rules that can be made to hang or exhaust memory in YARA or a SIEM backend (catastrophic regular expressions), and test samples that are dangerous to store.

Out of scope: problems that need an already-compromised machine or account, and findings from
automated scanners without a demonstrated impact.
