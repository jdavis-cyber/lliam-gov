"""Shared file safety rules used by both tools and ACP shims.

Reads and writes block .env, every .env.* name, and .envrc, except the
documented example shapes .env.example and .env.sample. Matching applies
NFKC, backslash, NTFS stream, trailing space/dot, and case normalization
before checking names, so case variants of the examples remain allowed.
"""

from __future__ import annotations

import os
import sys
import unicodedata
from lliam_cli.env_compat import getenv_compat
from pathlib import Path
from typing import Optional


def _lliam_home_path() -> Path:
    """Resolve the active HERMES_HOME (profile-aware) without circular imports."""
    try:
        from lliam_constants import get_lliam_home  # local import to avoid cycles
        return get_lliam_home()
    except Exception:
        return Path(os.path.expanduser("~/.hermes"))


def _lliam_root_path() -> Path:
    """Resolve the Lliam-GOV root dir (always the parent of any profile, never per-profile)."""
    try:
        from lliam_constants import get_default_lliam_root  # local import to avoid cycles
        return get_default_lliam_root()
    except Exception:
        return Path(os.path.expanduser("~/.hermes"))


def build_write_denied_paths(home: str) -> set[str]:
    """Return exact sensitive paths that must never be written."""
    lliam_home = _lliam_home_path()
    lliam_root = _lliam_root_path()
    return {
        os.path.realpath(p)
        for p in [
            os.path.join(home, ".ssh", "authorized_keys"),
            os.path.join(home, ".ssh", "id_rsa"),
            os.path.join(home, ".ssh", "id_ed25519"),
            os.path.join(home, ".ssh", "config"),
            # Active profile .env (or top-level .env when not in profile mode).
            str(lliam_home / ".env"),
            # Top-level .env, even when running under a profile — overwriting it
            # leaks credentials across every profile that inherits from root (#15981).
            str(lliam_root / ".env"),
            # Active profile Anthropic PKCE credential store.
            str(lliam_home / ".anthropic_oauth.json"),
            # Top-level Anthropic PKCE credential store remains sensitive even
            # when a profile is active; default/non-profile sessions still read it.
            str(lliam_root / ".anthropic_oauth.json"),
            os.path.join(home, ".netrc"),
            os.path.join(home, ".pgpass"),
            os.path.join(home, ".npmrc"),
            os.path.join(home, ".pypirc"),
            os.path.join(home, ".git-credentials"),
            "/etc/sudoers",
            "/etc/passwd",
            "/etc/shadow",
        ]
    }


def build_write_denied_prefixes(home: str) -> list[str]:
    """Return sensitive directory prefixes that must never be written."""
    return [
        os.path.realpath(p) + os.sep
        for p in [
            os.path.join(home, ".ssh"),
            os.path.join(home, ".aws"),
            os.path.join(home, ".gnupg"),
            os.path.join(home, ".kube"),
            "/etc/sudoers.d",
            "/etc/systemd",
            os.path.join(home, ".docker"),
            os.path.join(home, ".azure"),
            os.path.join(home, ".config", "gh"),
            os.path.join(home, ".config", "gcloud"),
        ]
    ]


def get_safe_write_roots() -> set[str]:
    """Return resolved HERMES_WRITE_SAFE_ROOT paths. Supports multiple directories
    separated by ``os.pathsep`` (``:`` on Unix, ``;`` on Windows).
    E.g., ``/opt/data:/var/www/html`` on Unix, ``C:\\data;D:\\www`` on Windows."""
    env = getenv_compat("WRITE_SAFE_ROOT", "")
    if not env:
        return set()
    roots: set[str] = set()
    for path in env.split(os.pathsep):
        if path:
            try:
                resolved = os.path.realpath(os.path.expanduser(path))
                roots.add(resolved)
            except (OSError, ValueError):
                continue
    return roots


def get_write_block_error(path: str, *, cwd: str) -> Optional[str]:
    """Return why this write is refused: a protected file, or outside the safe roots."""
    error = get_protected_write_error(path, cwd=cwd)
    if error:
        return error
    resolved = os.path.realpath(os.path.join(cwd, os.path.expanduser(str(path))))
    roots = get_safe_write_roots()
    if roots and not any(resolved == root or resolved.startswith(root + os.sep) for root in roots):
        return f"Write denied: '{path}' is a protected system/credential file."
    return None


def get_protected_write_error(path: str, *, cwd: str) -> Optional[str]:
    """Return the denial reason for a protected file, whatever the safe roots are.

    Relative paths are anchored at the operation's cwd. Check both the supplied
    name and the real target, including dangling symlinks used to create files.
    Environment-file denials have no override.
    """
    expanded = os.path.join(cwd, os.path.expanduser(str(path)))
    resolved = os.path.realpath(expanded)
    canonical = macos_canonical_paths(expanded)
    if any(candidate.casefold().startswith("/.vol/") for candidate in canonical):
        return f"Write denied: the real location of '{path}' can't be read; use its ordinary path."
    if any(
        is_project_env_basename(os.path.basename(candidate))
        for candidate in (expanded, resolved, *canonical)
    ):
        return (
            f"Write denied: {path} is a protected environment file "
            "and cannot be created, overwritten, patched, moved, or deleted by file tools."
        )
    home = os.path.realpath(os.path.expanduser("~"))
    denied = f"Write denied: '{path}' is a protected system/credential file."

    policy_files, policy_folders = _configured_policy_paths()
    denied_paths = build_write_denied_paths(home) | policy_files
    prefixes = build_write_denied_prefixes(home) + policy_folders
    bases = _store_bases()
    known = {home, *denied_paths, *prefixes, *bases, *_area_roots(bases, _PROTECTED_AREAS + _SKILL_STORE_AREAS)}
    targets = {resolved, *canonical, os.path.abspath(expanded)}
    for spelling in (resolved, *canonical):
        targets |= _other_spellings(spelling, known)
    if targets & denied_paths or any(t.startswith(p) for t in targets for p in prefixes):
        return denied
    # Case-folded for the reason _in_home_area gives: the file may not exist yet.
    folded = {target.casefold() for target in targets}
    if folded & {name.casefold() for name in policy_files} or any(
        t.startswith(p.casefold()) for t in folded for p in policy_folders
    ):
        return denied

    if _in_home_area(targets, _PROTECTED_AREAS):
        return denied

    if _in_home_area(targets, _SKILL_STORE_AREAS):
        return (
            f"Write denied: '{path}' is in the skill library or the "
            "pending-approval store. Propose skill changes with "
            "skill_manage; they apply after operator approval."
        )

    return None


# AI-1183 (DEF-021): skills and pending approvals change only through
# skill_manage staging plus operator approval, in every profile.
_SKILL_STORE_AREAS = ("skills", "pending")

# Credentials of every profile (CVE-2026-82020). keys/ is the at-rest encryption
# key store (LG-DP-08): the subject it protects must not rewrite it. logs/ holds
# the governance audit ledger (LG-AU-07): the subject of the audit must not
# rewrite its own record; system loggers write there directly, not through tools.
# killswitch.state (LG-IR-01): the halted agent must not release its own halt.
_PROTECTED_AREAS = ("auth.json", "auth/google_oauth.json", ".anthropic_oauth.json",
                    "mcp-tokens", "pairing", "keys", "logs", "killswitch.state",
                    # The strict policy files. They are read from here before the
                    # installed copy, so writing one would approve anything (KGS-1141).
                    "policy", "provider-allowlist.yaml", "mcp-allowlist.yaml", "egress-allowlist.yaml",
                    "model-cards.yaml", "model_manifest.yaml")


def _configured_policy_paths() -> tuple[set[str], list[str]]:
    """Policy files the configuration names, and policy folders outside the home."""
    def mapping(value) -> dict:
        return value if isinstance(value, dict) else {}

    try:
        from lliam_cli.config import load_config
        security = mapping(load_config().get("security"))
    except Exception:
        security = {}
    install = Path(__file__).resolve().parent.parent
    overlay = getenv_compat("CONFIG")
    names = [getenv_compat("SKILL_POLICY"), getenv_compat("INPUT_POLICY"), overlay]
    names += [security.get(key) for key in (
        "provider_allowlist_path", "mcp_allowlist_path", "model_cards_path", "model_manifest_path")]
    names += [mapping(security.get(key)).get("policy_path") for key in ("egress", "tool_risk_policy")]
    files, folders = set(), [os.path.realpath(install / "policy") + os.sep]
    for name in names:
        if not name or not str(name).strip():
            continue
        try:
            path = Path(str(name).strip()).expanduser()
            files |= {os.path.realpath(base / path) for base in (_lliam_home_path(), install)}
            if name == overlay:
                folders.append(os.path.realpath(path.parent / "policy") + os.sep)
        except (OSError, RuntimeError, ValueError):
            continue  # an unusable name protects nothing, and must not unprotect the rest
    return files, folders


def macos_canonical_paths(path: str) -> set[str]:
    """Where macOS says an absolute ``path`` leads; empty on other systems.

    The path is asked about both as given and after realpath(). realpath() reads
    ``..`` after /.vol/<device>/<inode> as text, while the kernel goes to the real
    parent folder. Only realpath() follows a symlink whose target doesn't exist.
    """
    if sys.platform != "darwin":
        return set()
    return {os.path.normpath(_macos_canonical(p)) for p in (path, os.path.realpath(path))}


def _macos_canonical(path: str) -> str:
    """The path macOS itself reports for ``path``.

    realpath() leaves /System/Volumes/Data/..., /.vol/<device>/<inode>, another
    letter case and another Unicode form as they are. A part that does not exist
    yet keeps its spelling.
    """
    import fcntl
    import stat

    current, rest = path, ""
    while True:
        try:
            # Opening a pipe or terminal affects the program using it, so those keep
            # their name under the real folder. O_EVTONLY (0x8000) asks for no read access.
            mode = os.stat(current).st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                raise OSError("not a file or folder")
            fd = os.open(current, 0x8000 | os.O_NONBLOCK | os.O_NOCTTY)
        except (OSError, ValueError):
            parent, name = os.path.split(current)
            if parent == current:
                return path
            current, rest = parent, os.path.join(name, rest) if rest else name
            continue
        try:
            found = os.fsdecode(fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024)).split(b"\0", 1)[0])
        except OSError:
            return path
        finally:
            os.close(fd)
        return os.path.join(found, rest) if rest else found


def _other_spellings(resolved: str, known: set[str]) -> set[str]:
    """``resolved`` as it reads from each known path that is the same file or a folder above it.

    Finds a hard link to a known file, and a known path that is itself spelled
    differently from the one on disk. A hard link to a file inside a known folder
    is not found.
    """
    by_identity: dict[tuple[int, int], list[str]] = {}
    for path in known:
        try:
            info = os.stat(path)
        except (OSError, ValueError):
            continue
        by_identity.setdefault((info.st_dev, info.st_ino), []).append(path)
    spellings: set[str] = set()
    current, rest = resolved, ""
    while True:
        try:
            info = os.stat(current)
            for path in by_identity.get((info.st_dev, info.st_ino), ()):
                spellings.add(os.path.join(path, rest) if rest else path)
        except (OSError, ValueError):
            pass
        parent, name = os.path.split(current)
        if parent == current:
            return spellings
        current, rest = parent, os.path.join(name, rest) if rest else name


def _store_bases() -> set[str]:
    """Literal and resolved Lliam-GOV home and root paths."""
    bases: set[str] = set()
    for base in (_lliam_home_path(), _lliam_root_path()):
        try:
            bases.update({os.path.abspath(base), os.path.realpath(base)})
        except Exception:
            continue
    return bases


def _area_roots(bases: set[str], areas: tuple[str, ...]) -> set[str]:
    """Paths of these home areas, for every profile.

    Each area is listed by its literal path and by its realpath, so a store
    that is a symlink to a directory outside the home is still protected
    (Codex P1 on #143): the incoming target is already resolved.
    """
    homes = set(bases)
    for base in bases:
        try:
            with os.scandir(os.path.join(base, "profiles")) as entries:
                homes.update(e.path for e in entries if e.is_dir())
        except OSError:
            continue
    roots: set[str] = set()
    for home in homes:
        for area in areas:
            store = os.path.join(home, area)
            roots.add(os.path.abspath(store))
            try:
                roots.add(os.path.realpath(store))
            except (OSError, ValueError):
                pass
    return roots


def _in_home_area(candidates, areas: tuple[str, ...]) -> bool:
    """True when any candidate path is one of these home areas or inside one.

    Also matches <base>/profiles/<name>/<area> for profiles that
    do not exist yet. Case-folded because the default macOS file system opens
    the same file under any casing, while realpath keeps the caller's."""
    bases = _store_bases()
    roots = {root.casefold() for root in _area_roots(bases, areas)}
    names = [tuple(area.split("/")) for area in areas]
    # The profiles folder may itself be a link to somewhere else.
    parents = [(base, False) for base in bases]
    parents += [(os.path.realpath(os.path.join(base, "profiles")), True) for base in bases]
    for candidate in candidates:
        folded = candidate.casefold()
        if any(folded == root or folded.startswith(root + os.sep) for root in roots):
            return True
        for base, holds_profiles in parents:
            try:
                rel = os.path.relpath(folded, base.casefold())
            except ValueError:  # different drive on Windows
                continue
            parts = Path(rel).parts
            if not parts or parts[0] == os.pardir:
                continue
            if holds_profiles:
                in_home = parts[1:]
            else:
                in_home = parts[2:] if parts[0] == "profiles" else parts
            if any(in_home[:len(name)] == name for name in names):
                return True
    return False


def is_write_denied(path: str) -> bool:
    """Return True if path is blocked by the write denylist or safe root."""
    return get_write_block_error(path, cwd=os.getcwd()) is not None


# Common secret-bearing project-local environment file basenames.
# This is not exhaustive: the shared predicate also blocks every .env.* name
# except .env.example and .env.sample, for both reads and writes.
_BLOCKED_PROJECT_ENV_BASENAMES: set[str] = {
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.test",
    ".env.staging",
    ".envrc",
}


def is_project_env_basename(name: str) -> bool:
    """Block normalized .env / .env.* / .envrc names, except example shapes."""
    name = unicodedata.normalize("NFKC", name)
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = name.split(":", 1)[0].rstrip(" .")
    name = name.casefold()
    return name in _BLOCKED_PROJECT_ENV_BASENAMES or (
        name.startswith(".env.") and name not in {".env.example", ".env.sample"}
    )


def get_read_block_error(path: str) -> Optional[str]:
    """Return an error message when a read targets a denied Lliam-GOV path.

    Three categories are blocked:

      * Internal Lliam-GOV cache files under ``HERMES_HOME/skills/.hub`` —
        readable metadata that an attacker could use as a prompt-injection
        carrier.
      * Credential / secret stores under HERMES_HOME and the global Lliam-GOV
        root: ``auth.json``, ``auth.lock``, ``.anthropic_oauth.json``,
        ``.env``, ``webhook_subscriptions.json``, ``auth/google_oauth.json``,
        and anything under ``mcp-tokens/``. These hold plaintext provider keys,
        OAuth tokens, and HMAC secrets that the agent never needs to read
        directly — provider tools / gateway adapters consume them through
        internal channels.
      * Project-local environment files anywhere on disk: ``.env``, every
        ``.env.*`` name, and ``.envrc``. These routinely hold
        API keys, database passwords, and other credentials for the user's
        own projects. The agent helping debug a project shouldn't normally
        need to read these — only ``.env.example`` and ``.env.sample`` are
        documented-shape exceptions, readable and writable after normalization.

    **This is NOT a security boundary.** The terminal tool runs as the
    same OS user with shell access; the agent can still ``cat auth.json``
    or ``cat ~/.hermes/.env`` and exfiltrate the file. The read-deny exists
    as defense-in-depth that:

      * Returns a clear error to models that respect tool denials, which
        empirically prompts most modern models to stop rather than reach
        for the shell.
      * Surfaces a visible audit trail when something tries to read
        credentials — easier to spot in logs than a generic ``cat``.

    Treat any user-visible framing around this as "may help" rather than
    "stops attackers." A determined model or malicious instruction can
    always shell out.

    Callers that resolve relative paths against a non-process cwd
    (e.g. ``TERMINAL_CWD`` in ``tools/file_tools.py``) MUST pre-resolve
    and pass the absolute path string.  This function's own ``resolve()``
    is anchored at the Python process cwd, so a relative input like
    ``"auth.json"`` would otherwise miss the denylist when the task's
    terminal cwd differs from the process cwd.
    """
    resolved = Path(path).expanduser().resolve()

    # Resolve BOTH the active HERMES_HOME (profile-aware) AND the global
    # Lliam-GOV root so credential stores at <root>/auth.json etc. are also
    # blocked when running under a profile (HERMES_HOME points at
    # <root>/profiles/<name> in profile mode). Same shape as the write
    # deny widening (#15981, #14157).
    lliam_dirs: list[Path] = []
    for base in (_lliam_home_path(), _lliam_root_path()):
        try:
            real = base.resolve()
            if real not in lliam_dirs:
                lliam_dirs.append(real)
        except Exception:
            continue

    # Skills .hub: prompt-injection carriers.
    for hd in lliam_dirs:
        blocked_dirs = [
            hd / "skills" / ".hub" / "index-cache",
            hd / "skills" / ".hub",
        ]
        for blocked in blocked_dirs:
            try:
                resolved.relative_to(blocked)
            except ValueError:
                continue
            return (
                f"Access denied: {path} is an internal Lliam-GOV cache file "
                "and cannot be read directly to prevent prompt injection. "
                "Use the skills_list or skill_view tools instead."
            )

    # Credential / secret stores. Exact-file matches under either
    # HERMES_HOME or <root>.
    credential_file_names = (
        "auth.json",
        "auth.lock",
        ".anthropic_oauth.json",
        ".env",
        "webhook_subscriptions.json",
        os.path.join("auth", "google_oauth.json"),
        # Bitwarden Secrets Manager disk cache: stores plaintext secret values
        # to avoid re-fetching across back-to-back CLI invocations. The file
        # was introduced by #31968 but not added to this guard.
        os.path.join("cache", "bws_cache.json"),
    )
    for hd in lliam_dirs:
        for name in credential_file_names:
            try:
                blocked = (hd / name).resolve()
            except Exception:
                continue
            if resolved == blocked:
                return (
                    f"Access denied: {path} is a Lliam-GOV credential store "
                    "and cannot be read directly. Provider tools consume "
                    "these credentials through internal channels. "
                    "(Defense-in-depth — not a security boundary; the "
                    "terminal tool can still bypass.)"
                )

    # mcp-tokens/: directory prefix match — anything inside is OAuth
    # token material.
    for hd in lliam_dirs:
        try:
            mcp_tokens = (hd / "mcp-tokens").resolve()
        except Exception:
            continue
        if resolved == mcp_tokens:
            return (
                f"Access denied: {path} is the Lliam-GOV MCP token directory "
                "and cannot be read directly. (Defense-in-depth — not a "
                "security boundary; the terminal tool can still bypass.)"
            )
        try:
            resolved.relative_to(mcp_tokens)
        except ValueError:
            continue
        return (
            f"Access denied: {path} is a Lliam-GOV MCP token file "
            "and cannot be read directly. (Defense-in-depth — not a "
            "security boundary; the terminal tool can still bypass.)"
        )

    # Block .env, every .env.* name, and .envrc anywhere on disk, except
    # normalized .env.example and .env.sample, using the same rule as writes.
    # The agent helping a user with their project rarely needs to read raw
    # .env contents — .env.example is the documented-shape substitute. The
    # terminal tool can still ``cat .env``; this is defense-in-depth, not a
    # boundary (see get_read_block_error's docstring).
    if any(
        is_project_env_basename(name)
        for name in (Path(path).name, resolved.name)
    ):
        return (
            f"Access denied: {path} is a secret-bearing environment file "
            "and cannot be read to prevent credential leakage. "
            "If you need to check the file structure, read .env.example instead. "
            "(Defense-in-depth — not a security boundary; the terminal tool can still bypass.)"
        )

    return None


# ---------------------------------------------------------------------------
# Cross-profile write guard (#TBD)
#
# Lliam-GOV profiles are separate HERMES_HOME dirs under
# ``<root>/profiles/<name>/``. Each profile has its own skills/, plugins/,
# cron/, memories/. When an agent runs under one profile, writing into
# ANOTHER profile's directories is almost always wrong — those skills /
# plugins / cron jobs / memories affect a different session the user runs
# from a different shell.
#
# Soft guard, NOT a security boundary: the agent runs as the same OS user
# and has unrestricted terminal access, so this returns a warning the model
# can choose to honor or override with ``cross_profile=True``. Same shape
# as the dangerous-command approval flow — the agent is told the boundary
# exists, and explicit user direction is required to cross it.
#
# Reference: May 2026 incident where a hermes-security profile session
# edited skills under both ``~/.hermes/profiles/hermes-security/skills/``
# AND ``~/.hermes/skills/`` (the default profile's skills) without realizing
# the second path belonged to a different profile.
# ---------------------------------------------------------------------------

# Profile-scoped directories under HERMES_HOME / <root> / <root>/profiles/<X>/
# that should be guarded. Adding a new area here extends the guard with no
# other code change.
PROFILE_SCOPED_AREAS = ("skills", "plugins", "cron", "memories")


def _resolve_active_profile_name() -> str:
    """Return the active profile name derived from HERMES_HOME.

    ``~/.hermes``              -> ``"default"``
    ``~/.hermes/profiles/X``  -> ``"X"``

    Falls back to ``"default"`` on any resolution failure so the guard
    never raises into the tool path.
    """
    try:
        home_real = _lliam_home_path().resolve()
        root_real = _lliam_root_path().resolve()
    except (OSError, RuntimeError):
        return "default"
    profiles_dir = root_real / "profiles"
    try:
        rel = home_real.relative_to(profiles_dir)
        parts = rel.parts
        if len(parts) >= 1:
            return parts[0]
    except ValueError:
        pass
    return "default"


def classify_cross_profile_target(path: str) -> Optional[dict]:
    """Classify a write target as cross-profile if it lands in another
    profile's scoped area (skills/plugins/cron/memories).

    Returns ``None`` when the target is outside Lliam-GOV scope, or is inside
    the ACTIVE profile, or doesn't hit a profile-scoped area. Otherwise
    returns a dict with:

      * ``active_profile``: name of the profile the agent is running as
      * ``target_profile``: name of the profile the path belongs to
      * ``area``: which scoped area (``"skills"``, ``"plugins"``, etc.)
      * ``target_path``: the resolved path string

    The caller decides what to do with the result — surface a warning to
    the model, prompt the user, or (with explicit consent /
    ``cross_profile=True``) proceed anyway.
    """
    try:
        target = Path(os.path.expanduser(str(path))).resolve()
        root_real = _lliam_root_path().resolve()
    except (OSError, RuntimeError):
        return None

    target_profile: Optional[str] = None
    area: Optional[str] = None

    try:
        rel = target.relative_to(root_real)
    except ValueError:
        return None

    parts = rel.parts
    if not parts:
        return None

    if parts[0] in PROFILE_SCOPED_AREAS:
        # ``<root>/<area>/...`` → default profile.
        target_profile = "default"
        area = parts[0]
    elif (
        parts[0] == "profiles"
        and len(parts) >= 3
        and parts[2] in PROFILE_SCOPED_AREAS
    ):
        # ``<root>/profiles/<name>/<area>/...`` → named profile.
        target_profile = parts[1]
        area = parts[2]
    else:
        return None

    active_profile = _resolve_active_profile_name()
    if target_profile == active_profile:
        # In-profile write — not a cross-profile event.
        return None

    return {
        "active_profile": active_profile,
        "target_profile": target_profile,
        "area": area,
        "target_path": str(target),
    }


def get_cross_profile_warning(path: str) -> Optional[str]:
    """Return a model-facing warning string when ``path`` is cross-profile.

    Returns ``None`` when the write is in-scope (same profile) or outside
    Lliam-GOV entirely. Caller is expected to surface the warning to the
    agent as a tool-result error, NOT to silently allow the write — the
    agent must either get explicit user direction to proceed, or pass
    ``cross_profile=True`` to its write tool.

    This is defense-in-depth: the terminal tool runs as the same OS user
    and can write any of these paths without going through this guard.
    Treat the guard as a confusion-reducer, not a security boundary.
    """
    info = classify_cross_profile_target(path)
    if info is None:
        return None
    return (
        f"Cross-profile write blocked by soft guard: {info['target_path']} "
        f"belongs to Lliam-GOV profile {info['target_profile']!r}, but the "
        f"agent is running under profile {info['active_profile']!r}. "
        f"Editing another profile's {info['area']}/ will affect that "
        f"profile's future sessions, not the one you are currently in. "
        f"Confirm with the user before proceeding. To bypass this guard "
        f"after explicit user direction, retry the call with "
        f"``cross_profile=True``. (Defense-in-depth — not a security "
        f"boundary; the terminal tool can still bypass.)"
    )


# ---------------------------------------------------------------------------
# Sandbox-mirror write guard (#32049)
#
# Non-local terminal backends (Docker, Daytona, etc.) bind a sandbox-local
# directory to the container's ``$HOME``. The on-disk layout looks like
#
#   <HERMES_HOME>/profiles/<name>/sandboxes/<backend>/<task>/home/.hermes/...
#
# When the agent (running host-side) speculates that authoritative profile
# state lives at one of those sandbox-mirror paths, the write lands on the
# mirror — never read by the host process — while the host file is left
# untouched. The agent reports success, the user sees no change, and on
# disk two divergent copies accumulate. See #32049 for evidence.
#
# This guard is path-shape-only: it detects the
# ``…/sandboxes/<backend>/<task>/home/.hermes/…`` segment and warns
# regardless of which Lliam-GOV profile is active. It does NOT cover the
# inner-container case where the bind mount strips the ``sandboxes/`` prefix
# (the agent's view inside the container is plain ``/root/.hermes/...``);
# that case needs a separate dispatch-layer or host-side ``profile_state``
# tool.
# ---------------------------------------------------------------------------


def _find_sandbox_mirror_segments(parts: tuple) -> Optional[int]:
    """Return the index of the inner ``.hermes`` part in a sandbox-mirror path.

    Matches ``…/sandboxes/<backend>/<task>/home/.hermes/…`` and returns the
    index where the inner Lliam-GOV-state portion starts. Returns ``None`` for
    paths that do not contain the sandbox-mirror shape.
    """
    for i, part in enumerate(parts):
        if part != "sandboxes":
            continue
        # Need at least: sandboxes / <backend> / <task> / home / .hermes / <thing>
        if i + 5 >= len(parts):
            continue
        if parts[i + 3] == "home" and parts[i + 4] == ".hermes":
            return i + 4
    return None


def classify_sandbox_mirror_target(path: str) -> Optional[dict]:
    """Classify a write target as a sandbox-mirror of authoritative Lliam-GOV state.

    Returns ``None`` when the path does not match the sandbox-mirror shape.
    Otherwise returns a dict with:

      * ``target_path``: the resolved path string
      * ``mirror_root``: the ``…/sandboxes/<backend>/<task>/home/.hermes``
        prefix (so callers can show users which sandbox owns the mirror)
      * ``inner_path``: the portion under the mirror's ``.hermes`` (what the
        agent likely meant to address on the host)

    Detection is path-shape-only — does not require any Lliam-GOV resolver to
    succeed, so it works correctly even when called from contexts where
    HERMES_HOME resolution would be ambiguous.
    """
    try:
        target = Path(os.path.expanduser(str(path))).resolve()
    except (OSError, RuntimeError):
        return None

    parts = target.parts
    inner_idx = _find_sandbox_mirror_segments(parts)
    if inner_idx is None:
        return None

    mirror_root = str(Path(*parts[: inner_idx + 1]))
    inner_path = str(Path(*parts[inner_idx + 1 :])) if inner_idx + 1 < len(parts) else ""

    return {
        "target_path": str(target),
        "mirror_root": mirror_root,
        "inner_path": inner_path,
    }


def get_sandbox_mirror_warning(path: str) -> Optional[str]:
    """Return a model-facing warning when ``path`` lands in a sandbox mirror.

    Returns ``None`` when the path is not a sandbox-mirror target. Caller
    is expected to surface the warning to the agent as a tool-result
    error. The bypass kwarg (``cross_profile=True``) is shared with the
    cross-profile guard: both are soft "I know what I'm doing" overrides
    a user can authorise.

    Defense-in-depth, NOT a security boundary: the terminal tool runs as
    the same OS user and can write the mirror path directly. The guard
    exists to surface the misclassification before the silent-success +
    divergent-copy footgun in #32049 fires.
    """
    info = classify_sandbox_mirror_target(path)
    if info is None:
        return None
    return (
        f"Sandbox-mirror write blocked by soft guard: {info['target_path']} "
        f"sits under {info['mirror_root']!r}, which is a per-task mirror "
        f"created by a non-local terminal backend (docker/daytona/etc.). "
        f"Writes here land on a copy that the host Lliam-GOV process never "
        f"reads — the authoritative file is likely {info['inner_path']!r} "
        f"under the real HERMES_HOME. Use the host-side tool for "
        f"authoritative state (e.g. ``memory`` for memories), or address "
        f"the host path directly. To bypass this guard after explicit "
        f"user direction, retry the call with ``cross_profile=True``. "
        f"(Defense-in-depth — not a security boundary; the terminal tool "
        f"can still bypass.)"
    )


# ---------------------------------------------------------------------------
# Container-context mirror guard (inner-container case — #32049 follow-up)
#
# Brian's shape-based detector (#32213) catches paths that still carry the
# full ``…/sandboxes/<backend>/<task>/home/.hermes/…`` prefix on the host.
# But when file tools execute *inside* the container the bind-mount strips
# that prefix: the agent sees plain ``/root/.hermes/…``.  The root:root
# ownership on the divergent SOUL.md in #32049 confirms this is the primary
# failure mode.
#
# Fix: file_tools passes the active Docker mirror prefix when the terminal
# backend is docker + persistent. This catches the very first file-tool call,
# before a DockerEnvironment object necessarily exists.
# ---------------------------------------------------------------------------


def classify_container_mirror_target(
    path: str,
    mirror_prefix: str | None = None,
) -> Optional[dict]:
    """Classify a write target as a container-side sandbox mirror.

    ``mirror_prefix`` must be supplied by the caller after it has established
    that file tools are executing in a container whose home is a sandbox
    mirror. Returns ``None`` when no such context is active or the path is not
    under the mirror prefix. Otherwise returns:

      * ``target_path``: resolved path string
      * ``mirror_root``: the declared container mirror prefix
      * ``inner_path``: portion under the mirror root (what the agent
        likely meant to address in the host HERMES_HOME)
    """
    if not mirror_prefix:
        return None
    try:
        target = Path(os.path.expanduser(str(path))).resolve()
        mirror = Path(os.path.expanduser(mirror_prefix)).resolve()
        inner = target.relative_to(mirror)
    except (OSError, RuntimeError, ValueError):
        return None
    return {
        "target_path": str(target),
        "mirror_root": str(mirror),
        "inner_path": inner.as_posix(),
    }


def get_container_mirror_warning(
    path: str,
    mirror_prefix: str | None = None,
) -> Optional[str]:
    """Return a model-facing warning when *path* lands in the container's
    sandbox mirror of authoritative Lliam-GOV state.

    The caller supplies ``mirror_prefix`` only when the current file-tool
    backend is known to execute inside a Docker sandbox. Same contract as
    ``get_cross_profile_warning``: soft guard, returns ``None`` for
    non-mirror paths, caller surfaces as a tool-result error. Bypass via
    ``cross_profile=True`` after explicit user direction.
    """
    info = classify_container_mirror_target(path, mirror_prefix)
    if info is None:
        return None
    return (
        f"Sandbox-mirror write blocked by soft guard: {info['target_path']} "
        f"sits under {info['mirror_root']!r}, which is the container's "
        f"bind-mounted home — a per-task mirror that the host Lliam-GOV "
        f"process never reads. The authoritative file is "
        f"{info['inner_path']!r} under the real HERMES_HOME. Use the "
        f"host-side tool for authoritative state (e.g. ``memory`` for "
        f"memories), or address the host path directly. To bypass after "
        f"explicit user direction, retry with ``cross_profile=True``. "
        f"(Defense-in-depth — not a security boundary; the terminal tool "
        f"can still bypass.)"
    )
