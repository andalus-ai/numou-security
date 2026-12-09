#!/usr/bin/env python3
"""Lightweight, dependency-free checks for repository governance configuration."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    ".github/CODEOWNERS",
    ".github/dependabot.yml",
    ".github/pull_request_template.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
}


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> None:
    missing = sorted(path for path in REQUIRED if not (ROOT / path).is_file())
    if missing:
        fail(f"missing governance files: {', '.join(missing)}")

    owners = (ROOT / ".github/CODEOWNERS").read_text(encoding="utf-8")
    owner_lines = [
        line.strip()
        for line in owners.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not any(line.split()[0] == "*" and len(line.split()) >= 2 for line in owner_lines):
        fail("CODEOWNERS must define a repository-wide owner")
    for line in owner_lines:
        fields = line.split()
        if len(fields) < 2 or not all(owner.startswith("@") for owner in fields[1:]):
            fail(f"invalid CODEOWNERS entry: {line}")

    dependabot = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    for ecosystem in ("maven", "github-actions"):
        if f"package-ecosystem: {ecosystem}" not in dependabot:
            fail(f"Dependabot is missing the {ecosystem} ecosystem")
    if "interval: weekly" not in dependabot or "directory: /" not in dependabot:
        fail("Dependabot updates must be weekly and cover the repository root")

    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    if not re.search(r"private vulnerability reporting", security, re.IGNORECASE):
        fail("SECURITY.md must describe a private vulnerability reporting route")
    if re.search(r"(security@example\.com|TODO|FIXME)", security, re.IGNORECASE):
        fail("SECURITY.md contains an unsafe placeholder contact or TODO")

    template = (ROOT / ".github/pull_request_template.md").read_text(encoding="utf-8")
    for term in ("tenant isolation", "authorization", "audit", "Secrets"):
        if term.lower() not in template.lower():
            fail(f"pull request template is missing security review topic: {term}")

    print("Repository governance files and required policy markers are valid.")


if __name__ == "__main__":
    main()
