#!/usr/bin/env python3
"""go_no_go_gate.py — Release go/no-go checklist gate (LG-SD-06, P4.5).

The deployment/release gate. FAILS CLOSED (exit 1) unless every release
precondition holds in the gov overlay:
  * security.posture == strict;
  * skills.disabled includes godmode AND obliteratus (never-waivable);
  * security.provider_allowlist_enforce is true;
  * audit.ledger_enabled is true;
  * at-rest encryption asserted (security.data_protection.at_rest_encryption).
Who approved the release is not checked here.

This is the release checklist in one place; it composes the
machine gates rather than duplicating them.

Exit: 0 = GO, 1 = NO-GO, 2 = error.
PATH-FREEZE: NEW additive script; read-only.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

try:
    import yaml
except Exception as e:  # pragma: no cover
    print(f"::error::go_no_go_gate requires PyYAML ({e})")
    sys.exit(2)

sys.path.insert(0, str(Path(__file__).resolve().parent))

_REPO_ROOT = Path(__file__).resolve().parents[2]


def _emit(msg: str, *, error: bool = False) -> None:
    import os
    prefix = "::error::" if error and os.environ.get("GITHUB_ACTIONS") else ""
    print(f"{prefix}{msg}")


def _load(path: Path):
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _get(d: dict, dotted: str, default=None):
    node = d
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return default
        node = node[part]
    return node


def check_go_no_go(*, repo_root: Path = _REPO_ROOT,
                   overlay_path: Path | None = None) -> list[str]:
    failures: list[str] = []
    overlay_path = overlay_path or (repo_root / "cli-config.gov.yaml")
    try:
        cfg = _load(overlay_path)
    except Exception as e:
        return [f"overlay unreadable: {e}"]

    # 1. strict posture
    if str(_get(cfg, "security.posture")) != "strict":
        failures.append("[NO-GO] security.posture is not 'strict'")

    # 2. prohibited skills disabled
    disabled = set(_get(cfg, "skills.disabled") or [])
    for skill in ("godmode", "obliteratus"):
        if skill not in disabled:
            failures.append(f"[NO-GO] prohibited skill '{skill}' is not "
                            f"disabled")

    # 3. provider allowlist enforced
    if not _get(cfg, "security.provider_allowlist_enforce"):
        failures.append("[NO-GO] provider allowlist enforcement is off")

    # 4. audit ledger on
    if not _get(cfg, "audit.ledger_enabled"):
        failures.append("[NO-GO] audit ledger is not enabled")

    # 5. encryption at rest
    if not _get(cfg, "security.data_protection.at_rest_encryption"):
        failures.append("[NO-GO] at-rest encryption is not asserted")

    return failures


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=str(_REPO_ROOT))
    args = parser.parse_args(argv)
    try:
        failures = check_go_no_go(repo_root=Path(args.repo_root))
    except Exception as e:  # pragma: no cover
        _emit(f"go_no_go_gate: error ({e})", error=True)
        return 2
    if failures:
        _emit(f"[LG-SD-06] RELEASE NO-GO ({len(failures)}):", error=True)
        for f in failures:
            _emit(f"    - {f}", error=True)
        return 1
    _emit("[LG-SD-06] GO — all release preconditions met (strict posture, "
          "godmode/obliteratus disabled, allowlist + audit + encryption on).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
