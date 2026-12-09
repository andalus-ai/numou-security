#!/usr/bin/env python3
"""Ensure every expected Numou Security artifact was resolved in the consumer classpath."""
import sys
from pathlib import Path

expected = {
    "numou-security-domain", "numou-security-spi", "numou-security-application",
    "numou-security-adapter", "numou-security-audit-postgres",
    "numou-security-vault-domain", "numou-security-vault-spi",
    "numou-security-vault-application", "numou-security-vault-postgres",
    "numou-security-vault-crypto",
}
classpath = Path(sys.argv[1]).read_text(encoding="utf-8")
resolved = {name for name in expected if name in classpath}
missing = sorted(expected - resolved)
if missing:
    raise SystemExit("Published artifacts missing from resolved classpath: " + ", ".join(missing))
print(f"Verified all {len(expected)} Numou Security artifacts in the downstream classpath.")
