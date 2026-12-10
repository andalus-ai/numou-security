# Security policy

Numou Security is security-sensitive infrastructure. Please report suspected vulnerabilities privately and avoid public disclosure until a fix or mitigation is available.

## Reporting a vulnerability

1. Open the repository's **Security** tab and use **Report a vulnerability** / private vulnerability reporting when available.
2. If private vulnerability reporting is not enabled, contact a repository maintainer through a private channel listed in the repository's GitHub organization profile. Do not include exploit details, credentials, personal data, or proof-of-concept payloads in a public issue or pull request.
3. Include the affected version or commit, impact, reproduction conditions, and any suggested mitigation. Share only the minimum information needed to investigate.

If you cannot find a private reporting route, ask a maintainer to enable GitHub private vulnerability reporting before sending sensitive details.

## Supported versions

- The latest released version is the supported security-fix line.
- Development on main receives fixes through reviewed pull requests.
- Older releases are not guaranteed to receive backports; consumers should upgrade to the latest supported release.

## Response

Maintainers will acknowledge reports as soon as practical, assess severity and affected versions, coordinate a fix, and publish an advisory when disclosure is appropriate. Do not assume a report is fixed until a release or advisory explicitly says so.

## Scope

This policy covers this repository's Security and Vault artifacts, their build/release workflows, and published package supply chain. For vulnerabilities in Core, Identity, or a business capability, report to that capability's own repository.
