"""CLI entry point for `python3 -m evals.experiments`."""

from __future__ import annotations

from .ablation import main

if __name__ == "__main__":
    raise SystemExit(main())
