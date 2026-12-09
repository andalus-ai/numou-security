# Contributing to Numou Security

## Before changing code

- Read the repository README and docs/EXTRACTION-AND-CUTOVER.md.
- Keep this repository a reusable security capability. Do not move tenant lifecycle, canonical identity records, or business audit facts into Security.
- Preserve the dependency direction: Core and Identity contracts may be consumed here; Core must not depend on Security.
- Treat tenant context as verified input. Tenant membership is not an implicit application role.
- Keep authorization decisions contextual: authenticated subject, verified tenant, resource, action, and applicable policy context.

## Required local checks

Use Java 21 and Maven. Run the checks relevant to the changed paths:

    python3 tools/verify-maven-topology.py
    python3 tools/verify-repository-governance.py
    mvn -B -ntp verify

A clean Maven build requires the documented Core parent, BOM, and platform artifacts to be available. Do not replace a failed clean-room or package-consumer check with an unverified local-cache build.

## Security-sensitive changes

Pull requests affecting authentication, authorization, audit, Vault, cryptography, persistence, or CI/release policy must include:

- Threat/abuse cases considered and fail-closed behavior.
- Tenant isolation and cross-tenant access tests where applicable.
- Authorization tests for allow, deny, missing context, and malformed context.
- Audit behavior, including replay/idempotency and failure semantics where applicable.
- Secret handling, redaction, key lifecycle, and zeroization considerations where applicable.
- Compatibility and migration impact for public contracts, persisted data, and published artifacts.

Never commit credentials, private keys, tokens, production data, or real secret values. Use test fixtures and environment-backed configuration.

## Pull requests

- Keep changes focused and group related work into meaningful milestones.
- Explain the security impact, design boundary, and operational consequences.
- Add or update tests and documentation with behavior changes.
- Report commands actually run and their results; distinguish local checks from GitHub Actions results.
- Do not claim a release, package publication, attestation, or successful deployment unless verified.
- Request review from the configured CODEOWNERS.
