#!/usr/bin/env python3
"""Fail-closed checks for high-risk GitHub Actions workflow configuration."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def fail(message: str) -> None:
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(1)


def checkout_steps_have_no_persisted_credentials(path: Path, lines: list[str]) -> None:
    for index, line in enumerate(lines):
        if not re.search(r"uses:\\s*actions/checkout@", line):
            continue
        indent = len(line) - len(line.lstrip())
        body = []
        for following in lines[index + 1:]:
            stripped = following.lstrip()
            current_indent = len(following) - len(stripped)
            if stripped.startswith("- ") and current_indent <= indent:
                break
            if stripped and current_indent < indent:
                break
            body.append(following)
        if not any(re.search(r"persist-credentials:\\s*false", item) for item in body):
            fail(f"{path.relative_to(ROOT)}:{index + 1}: checkout must set persist-credentials: false")


def main() -> None:
    if not WORKFLOWS.is_dir():
        fail("missing .github/workflows directory")

    workflow_files = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    if not workflow_files:
        fail("no workflow files found")

    for path in workflow_files:
        content = path.read_text(encoding="utf-8")
        if "pull_request_target:" in content:
            fail(f"{path.relative_to(ROOT)} uses pull_request_target; use pull_request unless privileged execution is formally reviewed")
        checkout_steps_have_no_persisted_credentials(path, content.splitlines())

    release_path = WORKFLOWS / "release.yml"
    if not release_path.is_file():
        fail("missing release.yml")
    release = release_path.read_text(encoding="utf-8")
    if not re.search(r"(?m)^  push:\\s*$", release) or not re.search(r"(?m)^    tags:\\s*$", release):
        fail("release workflow must be triggered by version tags")
    if re.search(r"(?m)^  workflow_dispatch:", release):
        fail("publishing must not be manually dispatched against an arbitrary branch/tag")
    if "packages: write" not in release or "attestations: write" not in release or "id-token: write" not in release:
        fail("release workflow is missing narrowly required package/provenance permissions")

    supply_chain_path = WORKFLOWS / "security-supply-chain.yml"
    supply_chain = supply_chain_path.read_text(encoding="utf-8")
    top_level_permissions = re.search(r"(?ms)^permissions:\\n(.*?)(?=^concurrency:|^jobs:)", supply_chain)
    if top_level_permissions and re.search(r"\\b(?:write-all|[a-z-]+:\\s*write)\\b", top_level_permissions.group(1)):
        fail("supply-chain workflow must scope write permissions to individual jobs")

    print(f"Validated {len(workflow_files)} workflows: no privileged PR trigger, checkout credentials disabled, release tag-gated, and write permissions scoped.")


if __name__ == "__main__":
    main()
