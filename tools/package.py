#!/usr/bin/env python3
"""Build a versioned offline ZIP from an explicit list. Never publish or overwrite."""

import argparse
import hashlib
from pathlib import Path
import re
import stat
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = "JMC-Privacy-Inspector.command"
FILES = (
    ".gitattributes", ".gitignore", ".github/ISSUE_TEMPLATE/observation.md",
    ".github/pull_request_template.md",
    SCRIPT, "LICENSE", "README.md", "README.fr.md", "SECURITY.md",
    "CONTRIBUTING.md", "CHANGELOG.md",
    "docs/guide.en.md", "docs/guide.fr.md", "docs/status.en.svg", "docs/status.fr.svg",
    "docs/technical.en.md", "docs/technical.fr.md",
    "examples/synthetic.json", "examples/report.en.txt", "examples/report.fr.txt",
    "native/About.jpg", "native/Inspector.swift", "native/Icon.swift", "native/build.py", "native/README.md",
    "tests/test_verdict.py", "tests/test_inspector17.py", "tests/test_native.py", "tests/test_choices.py", "tests/test_languages.py", "tests/test_release.py",
    "tests/test_scan.py", "tools/example.pl", "tools/package.py",
)


def inputs():
    result = {}
    for name in sorted(FILES):
        path = ROOT / name
        if not path.is_file() or path.resolve() != path:
            raise SystemExit(f"Missing file or symlink: {name}")
        data = path.read_bytes()
        if name == "native/About.jpg":
            if not data.startswith(b"\xff\xd8\xff") or not data.endswith(b"\xff\xd9"):
                raise SystemExit("Expected a JPEG illustration")
            result[name] = data
            continue
        data.decode("utf-8")
        if not data or b"\0" in data:
            raise SystemExit(f"Expected nonempty text: {name}")
        result[name] = data
    return result


def build(dest):
    files = inputs()
    match = re.search(rb"^use constant VERSION_DIAG => '(\d+\.\d+\.\d+)';", files[SCRIPT], re.M)
    if not match:
        raise SystemExit("Missing version")
    folder = "jmc-privacy-inspector-" + match.group(1).decode("ascii")
    dest.mkdir(parents=True, exist_ok=True)
    package = dest / (folder + ".zip")
    checksum = dest / (package.name + ".sha256")
    if checksum.exists() or checksum.is_symlink() or package.exists() or package.is_symlink():
        raise SystemExit("Output already exists. Choose a new --output folder.")
    with zipfile.ZipFile(package, "x", compression=zipfile.ZIP_DEFLATED) as out:
        for name, data in files.items():
            entry = zipfile.ZipInfo(folder + "/" + name, date_time=(2026, 12, 31, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | (0o755 if name == SCRIPT else 0o644)) << 16
            out.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(package) as check:
        if check.testzip() is not None or len(check.namelist()) != len(files):
            raise SystemExit("Archive check failed")
        for name, data in files.items():
            if check.read(folder + "/" + name) != data:
                raise SystemExit("Archive differs from source")
    line = hashlib.sha256(package.read_bytes()).hexdigest() + "  " + package.name
    with checksum.open("x", encoding="ascii") as output:
        output.write(line + "\n")
    print(line)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    build(parser.parse_args().output)
