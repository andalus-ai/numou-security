#!/usr/bin/env python3
"""Fail closed unless a Git tag matches a fully versioned Security reactor."""
import os
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

NS = {"m": "http://maven.apache.org/POM/4.0.0"}
tag = os.environ.get("GITHUB_REF_NAME", "")
if not re.fullmatch(r"v[0-9]+\\.[0-9]+\\.[0-9]+(?:-[0-9A-Za-z.-]+)?", tag):
    sys.exit(f"Invalid release tag: {tag!r}; expected vMAJOR.MINOR.PATCH[-prerelease]")
release_version = tag[1:]
root = ET.parse("pom.xml").getroot()
version = root.findtext("m:version", namespaces=NS)
if version != release_version:
    sys.exit(f"Tag {tag} does not match root Maven version {version!r}")
parent = root.find("m:parent", NS)
parent_version = parent.findtext("m:version", namespaces=NS) if parent is not None else None
if not parent_version or "SNAPSHOT" in parent_version.upper():
    sys.exit(f"Release requires a published, non-SNAPSHOT numou-parent; found {parent_version!r}")
modules = [n.text for n in root.findall("m:modules/m:module", NS) if n.text and n.text != "bom"]
for module in ["bom", *modules]:
    pom = ET.parse(Path(module) / "pom.xml").getroot()
    artifact = pom.findtext("m:artifactId", namespaces=NS)
    explicit = pom.findtext("m:version", namespaces=NS)
    if explicit and explicit != release_version:
        sys.exit(f"{module}/pom.xml ({artifact}) declares {explicit}, expected {release_version}")
    inherited_parent = pom.find("m:parent", NS)
    if inherited_parent is not None:
        inherited_version = inherited_parent.findtext("m:version", namespaces=NS)
        if inherited_version and "SNAPSHOT" in inherited_version.upper():
            sys.exit(f"{module}/pom.xml inherits SNAPSHOT parent {inherited_version}")
print(f"Validated release tag {tag}, parent {parent_version}, and {len(modules) + 1} reactor modules")
