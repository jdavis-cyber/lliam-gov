"""The sign-in tests must not open a page in the developer's browser (KGS-1160).

Two xAI sign-in tests ran the real login flow with browser opening left on, so
on a Mac every run of the suite opened two sign-in tabs that nobody asked for.
"""

import os
import shlex
import subprocess
import sys
from pathlib import Path

SIGN_IN_TESTS = Path(__file__).with_name("test_auth_manual_paste.py")
REPO_ROOT = SIGN_IN_TESTS.parents[2]


def _run(args, env):
    return subprocess.run([sys.executable, *args], cwd=REPO_ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


def test_sign_in_tests_open_no_browser(tmp_path):
    """Run the sign-in tests with a recorder standing in for the browser.

    ``webbrowser`` tries ``$BROWSER`` first on every platform, so an attempt
    lands in the recorder's log, also on a Linux machine with no display.
    """
    opened = tmp_path / "opened.txt"
    recorder = tmp_path / "recorder.py"
    recorder.write_text(
        "import sys\n"
        f"with open({str(opened)!r}, 'a') as log:\n"
        "    log.write(sys.argv[1] + '\\n')\n",
        encoding="utf-8",
    )
    # An SSH or cloud shell turns browser opening off, which would let this
    # test pass without checking anything.
    remote = ("SSH_CLIENT", "SSH_TTY", "CLOUD_SHELL", "CODESPACES",
              "CODESPACE_NAME", "GITPOD_WORKSPACE_ID", "REPL_ID", "STACKBLITZ")
    env = {k: v for k, v in os.environ.items() if k not in remote}
    env["BROWSER"] = f"{shlex.quote(sys.executable)} {shlex.quote(str(recorder))} %s"

    control = _run(["-c", (
        "import webbrowser; from lliam_cli import auth; "
        "assert not auth._is_remote_session() and auth._can_open_graphical_browser(); "
        "webbrowser.get().open('https://control.example/')"
    )], env)
    assert control.returncode == 0, control.stderr
    assert opened.read_text() == "https://control.example/\n", "the recorder must work"
    opened.unlink()

    # The outer session already guards the real home.
    result = _run(["-m", "pytest", str(SIGN_IN_TESTS), "-q", "-p", "no:cacheprovider",
                   "--real-home-guard=off"], env)

    assert not opened.exists(), f"opened in the browser:\n{opened.read_text()}"
    assert result.returncode == 0, result.stdout + result.stderr
