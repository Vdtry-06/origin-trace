# Security policy

## Contact

For pilot feedback and general questions, write to tunhoipro0306@gmail.com. See [running a pilot](docs/pilot.md#sending-feedback) for what to send.

This address is not for security problems: report those as below.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability):
open the repository's **Security** tab and choose **Report a vulnerability**.

Do not open a public issue for a security problem.

Include what you found, how to reproduce it, and the version (`origin-trace version`) or commit you tested.

## How we disclose

A bug that lets untrusted input (a graph, an attestation, an event or a report) mislead `verify`, `coverage`, `audit` or `impact` is handled as a security problem.

- **Until the first release meant for external pilots** (planned with the GitHub Action release): maintainers track such bugs in public issues labeled `security` (for example #33 and #43), and fix them in the open. Reports from others still go through private vulnerability reporting.
- **From the first release meant for external pilots:** such bugs are handled in a private security advisory first, and made public once a fixed release is out.
