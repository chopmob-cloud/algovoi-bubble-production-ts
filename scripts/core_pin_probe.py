# SPDX-License-Identifier: Apache-2.0
"""Check the algovoi-bubble-production conftest core-source pin.

Prints the digest the production conftest.py pins and the digest computed
with its own algorithm over the published core src tree, and reports whether
they agree. Run with any Python 3 (3.12 + cryptography not required).
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
PROD_DEFAULT = Path(
    os.environ.get("ALGOVOI_PRODUCTION_ROOT", str(HERE.parent / "algovoi-bubble-production"))
)
CORE_DEFAULT = Path(
    os.environ.get("ALGOVOI_CORE_SRC", str(HERE.parent / "algovoi-bubble-f4f5" / "src"))
)


def core_source_digest(root: Path) -> str:
    digest = hashlib.sha256()
    paths = [
        path
        for path in root.rglob("*")
        if path.is_file()
        and "__pycache__" not in path.parts
        and path.suffix != ".pyc"
        and not any(part.endswith(".egg-info") for part in path.relative_to(root).parts)
    ]
    for path in sorted(paths, key=lambda item: item.relative_to(root).as_posix()):
        rel = path.relative_to(root).as_posix()
        digest.update(rel.encode("utf-8") + b"\0")
        digest.update(path.read_bytes() + b"\0")
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--production", default=str(PROD_DEFAULT))
    parser.add_argument("--core", default=str(CORE_DEFAULT))
    args = parser.parse_args()
    conftest = Path(args.production) / "conftest.py"
    try:
        text = conftest.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"production conftest unreadable: {conftest} ({exc.strerror or exc})")
        return 2
    match = re.search(r'BUBBLE_CORE_SOURCE_SHA256 = "([0-9a-f]{64})"', text)
    if not match:
        print("pin not found in", conftest)
        return 2
    core_root = Path(args.core)
    if not core_root.is_dir():
        print(f"core source directory not found: {core_root}")
        return 2
    pinned = match.group(1)
    computed = core_source_digest(core_root)
    print(f"pinned   {pinned}")
    print(f"computed {computed}")
    print("MATCH" if pinned == computed else "MISMATCH")
    return 0 if pinned == computed else 1


if __name__ == "__main__":
    raise SystemExit(main())
