#!/usr/bin/env python3
"""Generate a clean downstream Maven consumer for published Numou artifacts."""
import os
import re
from pathlib import Path
from xml.sax.saxutils import escape

def version(name):
    value = os.environ.get(name, "").strip()
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.-]*", value):
        raise SystemExit(f"{name} must be a Maven version without whitespace or XML characters")
    return escape(value)

security = version("SECURITY_VERSION")
core = version("CORE_VERSION")
artifacts = [
    "numou-security-domain",
    "numou-security-spi",
    "numou-security-application",
    "numou-security-adapter",
    "numou-security-audit-postgres",
    "numou-security-vault-domain",
    "numou-security-vault-spi",
    "numou-security-vault-application",
    "numou-security-vault-postgres",
    "numou-security-vault-crypto",
]
dependencies = "\\n".join(
    f'      <dependency><groupId>tech.kayys.numou</groupId><artifactId>{a}</artifactId></dependency>'
    for a in artifacts
)
pom = f'''<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>tech.kayys.numou.verification</groupId>
  <artifactId>numou-security-published-consumer</artifactId>
  <version>1.0.0</version>
  <repositories>
    <repository><id>github</id><url>https://maven.pkg.github.com/andalus-ai/numu</url><snapshots><enabled>true</enabled></snapshots></repository>
    <repository><id>github</id><url>https://maven.pkg.github.com/andalus-ai/numou-security</url><snapshots><enabled>true</enabled></snapshots></repository>
  </repositories>
  <dependencyManagement><dependencies>
    <dependency>
      <groupId>tech.kayys.numou</groupId><artifactId>numou-security-bom</artifactId>
      <version>{security}</version><type>pom</type><scope>import</scope>
    </dependency>
  </dependencies></dependencyManagement>
  <dependencies>
{dependencies}
  </dependencies>
</project>
'''
directory = Path(os.environ.get("RUNNER_TEMP", "/tmp")) / "security-package-consumer"
directory.mkdir(parents=True, exist_ok=True)
(directory / "pom.xml").write_text(pom, encoding="utf-8")
print(f"Generated independent consumer for Security {security}, Core {core}; {len(artifacts)} direct artifacts requested.")
