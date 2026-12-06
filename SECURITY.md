# Security policy

## Reporting a vulnerability

Please do not report exploitable vulnerabilities in a public issue. Use [GitHub's private vulnerability reporting](https://github.com/FFPRIMEOS/agent-seatbelt/security/advisories/new) for this repository. Include affected versions, operating systems, reproduction steps, and impact. Redact secrets and personal data.

## Scope

Reports are welcome for policy bypasses, secret exposure, unsafe filesystem access, network isolation failures, and audit or snapshot integrity issues. Agent hooks are advisory integrations; the operating-system process sandbox is the boundary for commands launched through `seatbelt run`. Review the README for platform requirements and limitations.
