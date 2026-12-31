"""Where a strict policy file named in the configuration may be read from."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, List

from lliam_cli.env_compat import getenv_compat

_INSTALL = Path(__file__).resolve().parent.parent


def policy_paths(configured: object, *, home_name: str = "", shipped: str = "",
                 extra: Iterable[Path] = ()) -> List[Path]:
    """Places to look, in order: the user's home, ``extra``, then the installed code.

    A relative path never means the working directory: that is whatever project
    the agent has open, and it must not supply its own policy. An absolute
    ``configured`` path is used as it is.
    """
    path = Path(str(configured or "").strip()).expanduser()
    named = path != Path()
    home = getenv_compat("HOME")
    found: List[Path] = []
    if home:
        base = Path(home).expanduser()
        found += [base / path] if named else []
        found += [base / home_name] if home_name else []
    elif path.is_absolute():
        found.append(path)
    found += extra
    found += [_INSTALL / path] if named else []
    found += [_INSTALL / shipped] if shipped else []
    return found
