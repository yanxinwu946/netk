"""Build the single-file artifact: ``dist/netk.pyz`` (stdlib ``zipapp``).

Source stays a normal package (importable, testable, typed); the artifact keeps the
original promise of "one file you can scp to an offline box". No third-party build
tooling involved::

    python tools/build_single.py
    python dist/netk.pyz dns github.com A
"""

from __future__ import annotations

import os
import pathlib
import sys
import zipapp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
DIST = os.path.join(ROOT, "dist")
TARGET = os.path.join(DIST, "netk.pyz")


def _package_only(path: pathlib.Path) -> bool:
    """Keep bytecode caches and build metadata out of the artifact."""
    if "__pycache__" in path.parts or any(part.endswith(".egg-info") for part in path.parts):
        return False
    return path.is_dir() or path.suffix == ".py" or path.name == "py.typed"


def main() -> int:
    package = os.path.join(SRC, "netk")
    if not os.path.isdir(package):
        print(f"netk: no package at {package}", file=sys.stderr)
        return 2
    os.makedirs(DIST, exist_ok=True)
    zipapp.create_archive(
        SRC,
        TARGET,
        interpreter="/usr/bin/env python3",
        main="netk.cli:main",
        compressed=True,
        filter=_package_only,
    )
    size = os.path.getsize(TARGET)
    print(f"built {TARGET} ({size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
