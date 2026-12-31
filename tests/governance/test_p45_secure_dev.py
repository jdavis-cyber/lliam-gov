"""P4.5 secure-dev governance tests (LG-SD-04/06, AI-497).

The go/no-go release gate (LG-SD-06) fails closed when any release
precondition is not met — godmode enabled, allowlist off, audit off,
posture not strict, authorization unsigned/expired — and CODEOWNERS covers
the governance-sensitive paths (LG-SD-04).

The prompt-injection red-team corpus (LG-SD-05) lives in
tests/governance/test_p45_redteam_corpus.py and exercises the real defenses.
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml

_REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_REPO / "ci" / "governance-ci-gates"))

import go_no_go_gate as gng  # noqa: E402

# ---------------------------------------------------------------------------
# LG-SD-06 — go/no-go release gate, fail-closed
# ---------------------------------------------------------------------------

def test_go_no_go_passes_on_repo():
    failures = gng.check_go_no_go(repo_root=_REPO)
    assert failures == [], "\n".join(failures)


def test_go_no_go_blocks_when_godmode_enabled(tmp_path, monkeypatch):
    overlay = _REPO / "cli-config.gov.yaml"
    data = yaml.safe_load(overlay.read_text())
    data["skills"]["disabled"] = [s for s in data["skills"]["disabled"]
                                  if s != "godmode"]
    p = tmp_path / "cli-config.gov.yaml"
    p.write_text(yaml.safe_dump(data))
    failures = gng.check_go_no_go(overlay_path=p, repo_root=_REPO)
    assert any("godmode" in f for f in failures)


def test_go_no_go_blocks_when_allowlist_off(tmp_path):
    overlay = _REPO / "cli-config.gov.yaml"
    data = yaml.safe_load(overlay.read_text())
    data["security"]["provider_allowlist_enforce"] = False
    p = tmp_path / "cli-config.gov.yaml"
    p.write_text(yaml.safe_dump(data))
    failures = gng.check_go_no_go(overlay_path=p, repo_root=_REPO)
    assert any("allowlist" in f.lower() for f in failures)


def test_go_no_go_blocks_when_audit_off(tmp_path):
    overlay = _REPO / "cli-config.gov.yaml"
    data = yaml.safe_load(overlay.read_text())
    data["audit"]["ledger_enabled"] = False
    p = tmp_path / "cli-config.gov.yaml"
    p.write_text(yaml.safe_dump(data))
    failures = gng.check_go_no_go(overlay_path=p, repo_root=_REPO)
    assert any("audit" in f.lower() for f in failures)


def test_go_no_go_blocks_when_posture_not_strict(tmp_path):
    overlay = _REPO / "cli-config.gov.yaml"
    data = yaml.safe_load(overlay.read_text())
    data["security"]["posture"] = "permissive"
    p = tmp_path / "cli-config.gov.yaml"
    p.write_text(yaml.safe_dump(data))
    failures = gng.check_go_no_go(overlay_path=p, repo_root=_REPO)
    assert any("posture" in f.lower() for f in failures)


def test_go_no_go_blocks_on_expired_authorization(tmp_path):
    # point the overlay's authorization at an expired record
    auth = {"schema": "lg-gv/1", "authorization_id": "LG-ATO-2026-001",
            "decision": "authorized",
            "authorizing_official": {"principal": "jdavis@agency.mil"},
            "expires": "2020-01-01"}
    gov = tmp_path / "policy" / "governed"
    gov.mkdir(parents=True)
    (gov / "authorization-record.yaml").write_text(yaml.safe_dump(auth))
    failures = gng.check_go_no_go(repo_root=tmp_path,
                                  overlay_path=_REPO / "cli-config.gov.yaml")
    assert any("expire" in f.lower() or "authorization" in f.lower()
               for f in failures)


# ---------------------------------------------------------------------------
# LG-SD-04 — CODEOWNERS peer review on governance-sensitive paths
# ---------------------------------------------------------------------------

def _codeowners_rules():
    co = _REPO / ".github" / "CODEOWNERS"
    assert co.exists(), "CODEOWNERS missing"
    lines = (ln.split("#", 1)[0].split() for ln in co.read_text(encoding="utf-8").splitlines())
    return [(parts[0], parts[1:]) for parts in lines if parts]


def _owners(path):
    """Owners of *path* under GitHub's rule that the last matching line wins.

    Handles the pattern shapes this file uses: ``*``, ``/folder/``, ``/file``
    and a bare filename that matches at any depth. Any other shape fails, so a
    line this check can't read can't release a path unseen.
    """
    owners = []
    for pattern, names in _codeowners_rules():
        readable = pattern == "*" or (
            "*" not in pattern
            and (pattern.startswith("/") or (_REPO / pattern).is_file())
            and (pattern.endswith("/") or not (_REPO / pattern.lstrip("/")).is_dir()))
        assert readable, f"CODEOWNERS pattern this check can't read: {pattern}"
        anchored = pattern.lstrip("/")
        if (pattern == "*"
                or (pattern.endswith("/") and path.startswith(anchored))
                or (pattern.startswith("/") and path == anchored)
                or ("/" not in pattern and Path(path).name == pattern)):
            owners = names
    return owners


def test_codeowners_covers_governance_paths():
    for path in (
        "cli-config.gov.yaml", "policy/egress-allowlist.yaml", "model_manifest.yaml",
        "ci/governance-ci-gates/supply_chain_gate.py", ".github/workflows/ci.yml",
        "lliam_cli/security_audit_startup.py", "tools/approval.py", "tools/egress_policy.py",
        "agent/killswitch.py", "agent/data_protection.py", "scripts/install.sh",
    ):
        assert (_REPO / path).is_file(), f"{path} moved: update this list"
        assert _owners(path), f"CODEOWNERS does not cover {path}"


def test_codeowners_gives_new_paths_an_owner():
    for path in ("agent/new_safety_module.py", "new_top_level_folder/file.py", "NEW_FILE.md"):
        assert _owners(path), f"a new path has no owner: {path}"


def test_codeowners_releases_only_words_and_pictures():
    released = {p for p, names in _codeowners_rules() if not names}
    assert released == {"/assets/", "/docs/"}
    for folder in released:
        kinds = {f.suffix for f in (_REPO / folder.strip("/")).rglob("*")
                 if f.is_file() and not f.name.startswith(".")}
        assert kinds <= {".md", ".png", ".pdf"}, f"{folder} holds more than words and pictures: {kinds}"
    assert not _owners("docs/a-page.md")
    for path in ("website/docs/a-page.md", "website/i18n/a-page.md"):
        assert _owners(path), f"website pages can contain code, but {path} has no owner"


def test_codeowners_patterns_match_real_paths():
    stale = [p for p, _ in _codeowners_rules()
             if p != "*" and not (_REPO / p.lstrip("/")).exists()]
    assert not stale, f"CODEOWNERS lines that match nothing: {stale}"
