#!/usr/bin/env python3
"""Render the project-review diagrams from their Graphviz sources.

Usage: python scripts/build_review_figures.py
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

FIGURES = Path(__file__).resolve().parent.parent / "docs" / "review" / "figures"
DPI = 300


def main() -> int:
    dot = shutil.which("dot")
    if dot is None:
        raise SystemExit("Graphviz 'dot' was not found on PATH")
    sources = sorted(FIGURES.glob("*.dot"))
    if not sources:
        raise SystemExit(f"no .dot sources found in {FIGURES}")
    for src in sources:
        dst = src.with_suffix(".png")
        subprocess.run(
            [dot, "-Tpng", f"-Gdpi={DPI}", str(src), "-o", str(dst)],
            check=True,
        )
        print(f"{src.name} -> {dst.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
