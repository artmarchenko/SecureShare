"""
Starting a fresh copy of the frozen (PyInstaller one-file) app.

A one-file build unpacks its libraries into a temporary _MEI folder and
tells its own Python process where that folder is through _PYI_*
environment variables. A process started from inside the app inherits
them, and if it is the same exe path, as after an update that replaced
the exe in place, its bootloader takes the old process's _MEI folder for
its own: the new version's code then runs on the old version's compiled
libraries (cryptography's _rust module did not match in 4.0.0 → 4.0.1),
and the folder is deleted as soon as the old process exits.

clean_env() gives the environment for starting a fresh copy, and
relaunch_if_foreign_bundle() repairs a start done by an older updater
that did not use it.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Optional

log = logging.getLogger(__name__)

# Written into the bundle by the .spec files: the version the bundled
# libraries were built with.
BUNDLE_VERSION_FILE = "bundle_version.txt"
# Set on the relaunched process, so that a failed repair cannot loop.
_RELAUNCHED = "SECURESHARE_RELAUNCHED"


def clean_env(base: Optional[dict[str, str]] = None) -> dict[str, str]:
    """The environment for starting a frozen exe as a new, separate app."""
    env = {k: v for k, v in (os.environ if base is None else base).items()
           if not k.startswith("_PYI_") and k != "_MEIPASS2"}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"  # PyInstaller >= 6.9
    return env


def bundle_version() -> Optional[str]:
    """The version of the unpacked libraries in use, or None if unknown."""
    folder = getattr(sys, "_MEIPASS", None)
    if not folder:
        return None
    try:
        return (Path(folder) / BUNDLE_VERSION_FILE).read_text(encoding="utf-8").strip()
    except OSError:
        return None


def relaunch_if_foreign_bundle(app_version: str) -> None:
    """If this frozen app runs on another version's unpacked libraries,
    start a fresh copy with a clean environment and exit.

    Does nothing when running from source, when the libraries are this
    version's, or when this process is already such a fresh copy.
    """
    if not getattr(sys, "frozen", False) or not getattr(sys, "_MEIPASS", None):
        return
    found = bundle_version()
    if found == app_version:
        return
    if os.environ.get(_RELAUNCHED):
        log.warning("Still on foreign unpacked libraries (%s) after a relaunch", found)
        return
    log.warning("Started on another version's unpacked libraries (%s, this is %s): "
                "restarting with a clean environment", found or "unknown", app_version)
    env = clean_env()
    env[_RELAUNCHED] = "1"
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
    subprocess.Popen([sys.executable, *sys.argv[1:]], env=env, creationflags=flags, close_fds=True)
    # before anything else (e.g. the UI) is started
    os._exit(0)
