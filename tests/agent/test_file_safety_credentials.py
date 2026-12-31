"""Tests for HERMES_HOME credential-file read blocking in file_safety.

Regression for https://github.com/NousResearch/hermes-agent/issues/17656 —
``read_file`` was previously only sandboxed against ``HERMES_HOME`` itself,
which left ``auth.json`` and ``.anthropic_oauth.json`` (plaintext provider
keys + OAuth tokens) readable by the agent. A prompt-injection reaching
``read_file`` could exfiltrate active credentials.

These tests verify that ``get_read_block_error`` returns a denial message
for the credential stores while leaving arbitrary ``HERMES_HOME`` files
readable, and that the existing ``skills/.hub`` deny still applies.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest


@pytest.fixture()
def fake_home(tmp_path, monkeypatch):
    """Point ``_lliam_home_path()`` at a tmp dir for isolated checks."""
    import agent.file_safety as fs

    home = tmp_path / "hermes_home"
    home.mkdir()
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: home)
    return home


def _create(home: Path, rel: str | Path) -> Path:
    """Create the file (with parents) so realpath() resolves it."""
    p = home / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("dummy", encoding="utf-8")
    return p


def test_auth_json_blocked(fake_home):
    from agent.file_safety import get_read_block_error

    auth = _create(fake_home, "auth.json")
    err = get_read_block_error(str(auth))
    assert err is not None
    assert "credential store" in err
    assert "auth.json" in err


def test_auth_lock_blocked(fake_home):
    from agent.file_safety import get_read_block_error

    lock = _create(fake_home, "auth.lock")
    err = get_read_block_error(str(lock))
    assert err is not None
    assert "credential store" in err


def test_anthropic_oauth_json_blocked(fake_home):
    from agent.file_safety import get_read_block_error

    oauth = _create(fake_home, ".anthropic_oauth.json")
    err = get_read_block_error(str(oauth))
    assert err is not None
    assert "credential store" in err


def test_google_oauth_json_blocked(fake_home):
    """Gemini OAuth tokens live under auth/google_oauth.json — blocked."""
    from agent.file_safety import get_read_block_error

    oauth = _create(fake_home, Path("auth") / "google_oauth.json")
    err = get_read_block_error(str(oauth))
    assert err is not None
    assert "credential store" in err


def test_arbitrary_lliam_home_file_not_blocked(fake_home):
    """Non-credential files inside HERMES_HOME stay readable."""
    from agent.file_safety import get_read_block_error

    safe = _create(fake_home, "session_log.txt")
    assert get_read_block_error(str(safe)) is None


def test_subdirectory_named_auth_json_not_blocked(fake_home):
    """Only the top-level auth.json is the credential store; a file with the
    same name in a subdirectory (e.g., a skill mock) must remain readable."""
    from agent.file_safety import get_read_block_error

    nested = _create(fake_home, Path("skills") / "my-skill" / "auth.json")
    assert get_read_block_error(str(nested)) is None


def test_skills_hub_block_still_applies(fake_home):
    """Regression guard: the original skills/.hub deny must keep working."""
    from agent.file_safety import get_read_block_error

    hub_file = _create(fake_home, "skills/.hub/manifest.json")
    err = get_read_block_error(str(hub_file))
    assert err is not None
    assert "internal Lliam-GOV cache file" in err


def test_path_traversal_resolves_to_blocked(fake_home, tmp_path):
    """A path that traverses through a sibling dir back into HERMES_HOME's
    auth.json must still be caught — the check resolves through realpath."""
    from agent.file_safety import get_read_block_error

    _create(fake_home, "auth.json")
    sibling = tmp_path / "elsewhere"
    sibling.mkdir()
    traversal = sibling / ".." / "hermes_home" / "auth.json"
    err = get_read_block_error(str(traversal))
    assert err is not None
    assert "credential store" in err


def test_symlink_to_auth_json_blocked(fake_home, tmp_path):
    """A symlink pointing at HERMES_HOME/auth.json from outside the home
    must be blocked — readlink-resolution catches the indirection."""
    from agent.file_safety import get_read_block_error

    target = _create(fake_home, "auth.json")
    link = tmp_path / "shim.json"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not supported on this platform/filesystem")
    err = get_read_block_error(str(link))
    assert err is not None
    assert "credential store" in err


def test_read_file_tool_blocks_relative_path_under_terminal_cwd(
    fake_home, tmp_path, monkeypatch
):
    """Bypass guard: a relative path like ``"auth.json"`` resolved by
    ``read_file_tool`` against ``TERMINAL_CWD == HERMES_HOME`` must still
    be blocked, even though ``get_read_block_error``'s own ``resolve()``
    is anchored at the (different) Python process cwd.
    """
    import json

    import tools.file_tools as ft

    _create(fake_home, "auth.json")
    # Force the file_tools resolver to anchor relative paths at HERMES_HOME
    # while the Python process cwd remains tmp_path (a different directory).
    monkeypatch.setenv("TERMINAL_CWD", str(fake_home))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        ft, "_get_live_tracking_cwd", lambda task_id="default": None
    )

    out = json.loads(ft.read_file_tool("auth.json"))
    assert "error" in out
    assert "credential store" in out["error"]


def test_read_file_tool_blocks_nested_google_oauth_path(
    fake_home, tmp_path, monkeypatch
):
    """The real read_file tool must not return Gemini OAuth token material."""
    import json

    import tools.file_tools as ft

    oauth = _create(fake_home, Path("auth") / "google_oauth.json")
    oauth.write_text(
        json.dumps(
            {
                "refresh": "REFRESH_TOKEN_MARKER",
                "access": "ACCESS_TOKEN_MARKER",
                "email": "user@example.com",
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(
        ft, "_get_live_tracking_cwd", lambda task_id="default": None
    )

    out = json.loads(ft.read_file_tool(str(oauth), task_id="google-oauth-test"))
    assert "error" in out
    assert "credential store" in out["error"]
    assert "REFRESH_TOKEN_MARKER" not in json.dumps(out)
    assert "ACCESS_TOKEN_MARKER" not in json.dumps(out)


# ---------------------------------------------------------------------------
# Widening: .env, webhook_subscriptions.json, mcp-tokens/
# ---------------------------------------------------------------------------


def test_dotenv_blocked(fake_home):
    """.env in HERMES_HOME holds API keys — blocked."""
    from agent.file_safety import get_read_block_error

    env = _create(fake_home, ".env")
    err = get_read_block_error(str(env))
    assert err is not None
    assert "credential store" in err


def test_webhook_subscriptions_blocked(fake_home):
    """webhook_subscriptions.json holds per-route HMAC secrets — blocked."""
    from agent.file_safety import get_read_block_error

    subs = _create(fake_home, "webhook_subscriptions.json")
    err = get_read_block_error(str(subs))
    assert err is not None
    assert "credential store" in err


def test_mcp_tokens_file_blocked(fake_home):
    """Files under mcp-tokens/ hold OAuth tokens — blocked."""
    from agent.file_safety import get_read_block_error

    tok = _create(fake_home, Path("mcp-tokens") / "github.json")
    err = get_read_block_error(str(tok))
    assert err is not None
    assert "MCP token" in err


def test_mcp_tokens_nested_blocked(fake_home):
    """Nested files inside mcp-tokens/ are also blocked."""
    from agent.file_safety import get_read_block_error

    tok = _create(fake_home, Path("mcp-tokens") / "providers" / "azure.json")
    err = get_read_block_error(str(tok))
    assert err is not None
    assert "MCP token" in err


def test_mcp_tokens_dir_itself_blocked(fake_home):
    """The mcp-tokens directory itself is blocked (listing is exfiltrating)."""
    from agent.file_safety import get_read_block_error

    tokens_dir = fake_home / "mcp-tokens"
    tokens_dir.mkdir(parents=True, exist_ok=True)
    err = get_read_block_error(str(tokens_dir))
    assert err is not None
    assert "MCP token" in err


def test_identically_named_lliam_files_outside_home_not_blocked(
    fake_home, tmp_path
):
    """Lliam-GOV-specific filenames (``auth.json``, ``mcp-tokens/``, ``google_oauth.json``)
    outside HERMES_HOME must remain readable — the gate is per-location for
    those, not per-filename. ``.env`` is the exception: it's blocked anywhere
    on disk (see test_project_local_env_blocked) because the basename always
    means \"secret-bearing environment file\" regardless of directory."""
    from agent.file_safety import get_read_block_error

    project = tmp_path / "myproject"
    project.mkdir()
    # auth.json outside HERMES_HOME — readable (per-location gate).
    p = project / "auth.json"
    p.write_text("not secret here", encoding="utf-8")
    assert get_read_block_error(str(p)) is None, (
        "auth.json outside HERMES_HOME should NOT be blocked"
    )

    google_oauth = project / "auth" / "google_oauth.json"
    google_oauth.parent.mkdir()
    google_oauth.write_text("not really a token", encoding="utf-8")
    assert get_read_block_error(str(google_oauth)) is None

    tokens = project / "mcp-tokens"
    tokens.mkdir()
    tok_file = tokens / "token.json"
    tok_file.write_text("not really a token", encoding="utf-8")
    assert get_read_block_error(str(tok_file)) is None


def test_non_secret_auth_subtree_file_not_blocked(fake_home):
    """Only the known Google OAuth token path is blocked, not all auth/*."""
    from agent.file_safety import get_read_block_error

    note = _create(fake_home, Path("auth") / "notes.json")
    assert get_read_block_error(str(note)) is None


def test_config_yaml_not_blocked(fake_home):
    """config.yaml is NOT a credential file — agent should still be
    able to read it for debugging.  (Writes are denied separately by
    is_write_denied; reads stay allowed.)"""
    from agent.file_safety import get_read_block_error

    cfg = _create(fake_home, "config.yaml")
    assert get_read_block_error(str(cfg)) is None


def test_profile_mode_blocks_root_credentials(tmp_path, monkeypatch):
    """Under a profile, HERMES_HOME = <root>/profiles/<name>, but
    <root>/auth.json must ALSO be blocked — credentials at root are
    inherited by every profile."""
    import agent.file_safety as fs

    root = tmp_path / "hermes"
    profile = root / "profiles" / "coder"
    profile.mkdir(parents=True)
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: profile)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)

    from agent.file_safety import get_read_block_error

    # Profile-local credential store: blocked
    profile_auth = profile / "auth.json"
    profile_auth.write_text("x")
    assert "credential store" in (get_read_block_error(str(profile_auth)) or "")

    # Root-level credential store: ALSO blocked (this is the widening)
    root_auth = root / "auth.json"
    root_auth.write_text("x")
    assert "credential store" in (get_read_block_error(str(root_auth)) or "")

    # Root-level .env: blocked too
    root_env = root / ".env"
    root_env.write_text("x")
    assert "credential store" in (get_read_block_error(str(root_env)) or "")

    # Root-level Google OAuth token store: blocked too
    root_google_oauth = root / "auth" / "google_oauth.json"
    root_google_oauth.parent.mkdir(parents=True, exist_ok=True)
    root_google_oauth.write_text("x")
    assert "credential store" in (
        get_read_block_error(str(root_google_oauth)) or ""
    )

    # Root-level mcp-tokens: blocked
    root_tok = root / "mcp-tokens" / "gh.json"
    root_tok.parent.mkdir(parents=True, exist_ok=True)
    root_tok.write_text("x")
    assert "MCP token" in (get_read_block_error(str(root_tok)) or "")


# ---------------------------------------------------------------------------
# auth.json writes (CVE-2026-82020)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["auth.json", "AUTH.JSON", "./auth.json", "auth/google_oauth.json", "Auth/Google_OAuth.json"])
@pytest.mark.parametrize("exists", [True, False])
def test_auth_json_write_denied_in_every_profile_and_root(tmp_path, monkeypatch, name, exists):
    """File tools must not replace the credential store of either home."""
    import agent.file_safety as fs

    root = tmp_path / "hermes"
    profile = root / "profiles" / "coder"
    profile.mkdir(parents=True)
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: profile)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    for home in (profile, root, root / "profiles" / "other", root / "Profiles" / "other"):
        if exists:
            _create(home, "auth.json")
            _create(home, "auth/google_oauth.json")
        assert fs.is_write_denied(f"{home}/{name}")
    assert not fs.is_write_denied(str(tmp_path / "project" / "auth.json"))
    assert not fs.is_write_denied(str(profile / "project" / "auth.json"))


def test_auth_json_write_denied_through_symlink(tmp_path, fake_home):
    import agent.file_safety as fs

    _create(fake_home, "auth.json")
    link = tmp_path / "notes.json"
    link.symlink_to(fake_home / "auth.json")
    assert fs.is_write_denied(str(link))


STORES = ["auth.json", "auth/google_oauth.json", ".anthropic_oauth.json", "mcp-tokens/server.json",
          "pairing/telegram.json", "keys/data.key", "logs/agent-audit.log", "killswitch.state"]


@pytest.mark.parametrize("name", STORES + [name.upper() for name in STORES])
def test_credential_stores_write_denied_in_another_profile(tmp_path, monkeypatch, name):
    import agent.file_safety as fs

    root = tmp_path / ".lliam"
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root / "profiles" / "coder")
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    for home in (root, root / "profiles" / "coder", root / "profiles" / "other"):
        assert fs.is_write_denied(f"{home}/{name}")
    assert not fs.is_write_denied(f"{root}/profiles/other/project/{name}")


@pytest.mark.parametrize("name", STORES)
def test_credential_stores_write_denied_in_a_symlinked_profile(tmp_path, monkeypatch, name):
    """A profile kept elsewhere is protected by its link and by its real path."""
    import agent.file_safety as fs

    root, elsewhere = tmp_path / ".lliam", tmp_path / "elsewhere"
    (root / "profiles").mkdir(parents=True)
    elsewhere.mkdir()
    (root / "profiles" / "linked").symlink_to(elsewhere, target_is_directory=True)
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    assert fs.is_write_denied(f"{root}/profiles/linked/{name}")
    assert fs.is_write_denied(f"{elsewhere}/{name}")
    assert not fs.is_write_denied(f"{elsewhere}/notes.txt")


@pytest.mark.parametrize("name", STORES + ["skills/x/SKILL.md"])
def test_stores_write_denied_when_the_profiles_folder_is_a_link(tmp_path, monkeypatch, name):
    """Holds for a profile that does not exist yet, named by its real path."""
    import agent.file_safety as fs

    root, elsewhere = tmp_path / ".lliam", tmp_path / "elsewhere"
    root.mkdir()
    elsewhere.mkdir()
    (root / "profiles").symlink_to(elsewhere, target_is_directory=True)
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    assert fs.is_write_denied(f"{elsewhere}/new/{name}")
    assert fs.is_write_denied(f"{root}/profiles/new/{name}")
    assert not fs.is_write_denied(f"{elsewhere}/new/project/{name}")


@pytest.mark.parametrize("name", [name for name in STORES if name.endswith(("auth.json", "oauth.json", ".state"))])
def test_store_write_denied_through_a_hard_link(tmp_path, monkeypatch, name):
    import agent.file_safety as fs

    root = tmp_path / ".lliam"
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    for home in (root, root / "profiles" / "other"):
        store = _create(home, name)
        link = tmp_path / f"{home.name}-{store.name}.txt"
        os.link(store, link)
        assert fs.is_write_denied(str(link))


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS path aliases")
@pytest.mark.parametrize("exists", [True, False])
def test_write_denied_through_macos_path_aliases(tmp_path, monkeypatch, exists):
    import agent.file_safety as fs

    user = Path(os.path.realpath(tmp_path)) / "us\u00e9r"
    root = user / ".lliam"
    root.mkdir(parents=True)
    (user / ".ssh").mkdir()
    monkeypatch.setenv("HOME", str(user))
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    names = [".lliam/auth.json", ".lliam/logs/agent-audit.log", ".lliam/profiles/new/auth.json",
             ".ssh/id_rsa", ".ssh/new_key", ".netrc"]
    if exists:
        for name in names:
            _create(user, name)
    info = user.stat()
    homes = [f"/System/Volumes/Data{user}", f"/.vol/{info.st_dev}/{info.st_ino}",
             str(user).replace("\u00e9", "e\u0301")]
    assert all(os.path.samefile(home, user) for home in homes)
    for home in homes:
        for name in names:
            assert fs.is_write_denied(f"{home}/{name}"), (home, name)
        assert not fs.is_write_denied(f"{home}/notes.txt")
    for folder in (".lliam/skills/x", ".lliam/logs/old", ".aws/sso", "project"):
        (user / folder).mkdir(parents=True)
        info = (user / folder).stat()
        by_inode = f"/.vol/{info.st_dev}/{info.st_ino}"
        assert fs.is_write_denied(f"{by_inode}/new.txt") == (folder != "project"), folder
        assert fs.is_write_denied(f"{by_inode}/.env")
    env = _create(user, "project/.env").stat()
    assert fs.is_write_denied(f"/.vol/{env.st_dev}/{env.st_ino}")
    # The kernel climbs from the real folder; realpath() climbs the text of the path.
    info = (user / ".lliam/skills/x").stat()
    climb = f"/.vol/{info.st_dev}/{info.st_ino}/../.."
    assert os.path.samefile(climb, root)
    assert fs.is_write_denied(f"{climb}/auth.json")
    assert fs.is_write_denied(f"{climb}/../.netrc")
    assert not fs.is_write_denied(f"{climb}/../notes.txt")


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS path aliases")
def test_checking_a_named_pipe_does_not_open_it(tmp_path, monkeypatch):
    """Opening it, even for a moment, lets a waiting writer go on and then breaks it."""
    import agent.file_safety as fs

    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    opened, real_open = [], os.open
    monkeypatch.setattr(os, "open", lambda path, *a, **k: opened.append(os.fspath(path)) or real_open(path, *a, **k))
    assert not fs.is_write_denied(str(pipe))
    assert opened and not [path for path in opened if path.endswith("/pipe")]


@pytest.mark.skipif(sys.platform != "darwin" or os.geteuid() == 0, reason="macOS path aliases; root reads everything")
def test_write_denied_when_an_inode_path_cannot_be_named(tmp_path):
    """A folder that can be written but not read can't be opened, so its real path stays unknown."""
    import agent.file_safety as fs

    folder = tmp_path / "drop"
    folder.mkdir()
    info = folder.stat()
    folder.chmod(0o300)
    try:
        assert fs.is_write_denied(f"/.vol/{info.st_dev}/{info.st_ino}/new.txt")
        assert not fs.is_write_denied(str(folder / "new.txt"))
    finally:
        folder.chmod(0o700)


def test_policy_calls_a_protected_file_sensitive_inside_a_safe_root(tmp_path, monkeypatch):
    import agent.file_safety as fs
    from tools import tool_policy

    root = Path(os.path.realpath(tmp_path)) / ".lliam"
    root.mkdir()
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    monkeypatch.setattr(fs, "get_safe_write_roots", lambda: {str(root.parent)})
    assert tool_policy._classify_file_write(str(root / "killswitch.state")) == "file_write.sensitive_path"
    assert tool_policy._classify_file_write(str(root / "notes.txt")) == "file_write.in_safe_root"


def test_policy_calls_a_protected_file_sensitive_outside_the_safe_root(tmp_path, monkeypatch):
    import agent.file_safety as fs
    from tools import tool_policy

    base = Path(os.path.realpath(tmp_path))
    root, project = base / ".lliam", base / "project"
    root.mkdir()
    project.mkdir()
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    monkeypatch.setattr(fs, "get_safe_write_roots", lambda: {str(project)})
    assert tool_policy._classify_file_write(str(root / "killswitch.state")) == "file_write.sensitive_path"
    assert tool_policy._classify_file_write(str(root / "notes.txt")) == "file_write.outside_safe_root"
    assert tool_policy._classify_file_write(str(project / "notes.txt")) == "file_write.in_safe_root"


# The strict lists are read from the home before the installed copy, and a change
# takes effect mid-session: an agent that can write one approves its own provider.
@pytest.mark.parametrize("name", [
    "policy/provider-allowlist.yaml", "policy/governed/model-cards.yaml", "Policy/tool-risk-policy.yaml",
    "provider-allowlist.yaml", "mcp-allowlist.yaml", "egress-allowlist.yaml", "model-cards.yaml",
    "model_manifest.yaml",
])
@pytest.mark.parametrize("where", ["", "profiles/other"])
def test_policy_files_write_denied_in_every_profile(tmp_path, monkeypatch, where, name):
    import agent.file_safety as fs

    root = tmp_path / ".lliam"
    root.mkdir()
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    assert fs.is_write_denied(str(root / where / name))
    assert not fs.is_write_denied(str(tmp_path / "project" / name))


def test_policy_files_named_in_the_configuration_write_denied(tmp_path, monkeypatch):
    import agent.file_safety as fs
    from lliam_cli import config as cfg_mod

    root, custom = tmp_path / ".lliam", tmp_path / "custom"
    root.mkdir()
    custom.mkdir()
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    monkeypatch.setattr(cfg_mod, "load_config", lambda *a, **k: {"security": {
        "provider_allowlist_path": str(custom / "providers.yaml"),
        "mcp_allowlist_path": "lists/mcp.yaml",
        "model_cards_path": str(custom / "cards.yaml"),
        "model_manifest_path": str(custom / "manifest.yaml"),
        "egress": {"policy_path": str(custom / "egress.yaml")},
        "tool_risk_policy": {"policy_path": str(custom / "tool-risk.yaml")},
    }})
    monkeypatch.setenv("LLIAM_CONFIG", str(custom / "overlay.yaml"))
    monkeypatch.setenv("LLIAM_SKILL_POLICY", str(custom / "skills.yaml"))
    monkeypatch.setenv("LLIAM_INPUT_POLICY", str(custom / "input.yaml"))
    for denied in ("providers.yaml", "PROVIDERS.yaml", "cards.yaml", "manifest.yaml", "egress.yaml", "tool-risk.yaml",
                   "overlay.yaml", "skills.yaml", "input.yaml", "policy/input-trust-policy.yaml"):
        assert fs.is_write_denied(str(custom / denied)), denied
    assert fs.is_write_denied(str(root / "lists/mcp.yaml"))
    assert not fs.is_write_denied(str(custom / "notes.txt"))


@pytest.mark.parametrize("broken", [
    "strict", ["a"], {"egress": "strict"}, {"egress": ["a"]}, {"tool_risk_policy": "policy/x.yaml"},
    {"mcp_allowlist_path": "~nosuchuser/x.yaml"}, {"mcp_allowlist_path": "a\0b"},
])
def test_a_malformed_security_block_neither_breaks_writes_nor_drops_protection(tmp_path, monkeypatch, broken):
    import agent.file_safety as fs
    from lliam_cli import config as cfg_mod

    root, custom = tmp_path / ".lliam", tmp_path / "custom"
    root.mkdir()
    custom.mkdir()
    monkeypatch.setattr(fs, "_lliam_home_path", lambda: root)
    monkeypatch.setattr(fs, "_lliam_root_path", lambda: root)
    if isinstance(broken, dict):
        broken = {**broken, "provider_allowlist_path": str(custom / "providers.yaml")}
    monkeypatch.setattr(cfg_mod, "load_config", lambda *a, **k: {"security": broken})
    monkeypatch.setenv("LLIAM_CONFIG", "~nosuchuser/overlay.yaml")
    assert not fs.is_write_denied(str(custom / "notes.txt"))
    assert fs.is_write_denied(str(root / "policy/provider-allowlist.yaml"))
    if isinstance(broken, dict):
        assert fs.is_write_denied(str(custom / "providers.yaml"))


def test_the_installed_policy_folder_write_denied():
    import agent.file_safety as fs

    install = Path(fs.__file__).resolve().parent.parent
    assert fs.is_write_denied(str(install / "policy" / "provider-allowlist.yaml"))
    assert not fs.is_write_denied(str(install / "README.md"))


@pytest.mark.parametrize("command", [
    "echo x > ~/.hermes/policy/provider-allowlist.yaml",
    "cp evil.yaml $HERMES_HOME/mcp-allowlist.yaml",
    "sed -i s/a/b/ ~/.hermes/policy/tool-risk-policy.yaml",
    "echo x | tee ~/.hermes/model_manifest.yaml",
])
def test_terminal_writes_to_policy_files_need_approval(command):
    from tools.approval import detect_dangerous_command

    assert detect_dangerous_command(command)[0]


def test_reading_policy_files_in_the_terminal_needs_no_approval():
    from tools.approval import detect_dangerous_command

    assert not detect_dangerous_command("cat ~/.hermes/policy/provider-allowlist.yaml")[0]
