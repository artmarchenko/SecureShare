#!/usr/bin/env python3
"""
Windows: does a new build start when an older version's updater starts it?

The updater of 4.0.0 / 4.0.1 starts the new exe at the same path with its
own environment, and a one-file build then picks up the old process's
unpacked libraries (_MEI folder) and fails (4.0.0 → 4.0.1: cryptography
import error). This plays that out with real exes:

  1. the old exe runs from <work>\\SecureShare.exe (its GUI, unpacked);
  2. the exe is renamed and the new one copied to the same path, as the
     updater does;
  3. the new exe starts with the old process's _PYI_* variables and
     --self-test; it must repair the start itself and pass the self-test.

    python scripts/update_relaunch_test.py --old <previous SecureShare.exe> --new dist/SecureShare.exe
"""

from __future__ import annotations

import argparse
import glob
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LOG = Path(os.environ.get("APPDATA", Path.home())) / "SecureShare" / "secureshare.log"


def log_size() -> int:
    return LOG.stat().st_size if LOG.exists() else 0


def log_since(offset: int) -> str:
    if not LOG.exists():
        return ""
    with open(LOG, encoding="utf-8", errors="replace") as f:
        f.seek(offset)
        return f.read()


def stop_all_from(folder: str) -> None:
    subprocess.run(["powershell", "-NoProfile", "-Command",
                    f"Get-Process SecureShare -EA SilentlyContinue | "
                    f"Where-Object {{ $_.Path -like '{folder}*' }} | Stop-Process -Force"],
                   capture_output=True)


def main() -> int:
    if sys.platform != "win32":
        sys.exit("Windows only")
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    args = ap.parse_args()

    work = os.path.normpath(tempfile.mkdtemp(prefix="ss-relaunch-"))
    target = os.path.join(work, "SecureShare.exe")  # backslashes: the bootloader compares paths
    shutil.copy2(args.old, target)
    temp = os.environ["TEMP"]
    before = set(glob.glob(os.path.join(temp, "_MEI*")))
    old = subprocess.Popen([target])
    try:
        mei = None
        for _ in range(90):
            time.sleep(1)
            fresh = [d for d in set(glob.glob(os.path.join(temp, "_MEI*"))) - before
                     if os.path.isfile(os.path.join(d, "base_library.zip"))]
            if fresh:
                mei = fresh[0]
                break
        if not mei:
            print("FAILED: the old exe did not unpack")
            return 1
        time.sleep(5)  # let it finish starting
        print(f"old exe running (pid {old.pid}), unpacked in {mei}")

        os.replace(target, target + ".bak")
        shutil.copy2(args.new, target)
        env = {**os.environ, "_PYI_APPLICATION_HOME_DIR": mei, "_PYI_ARCHIVE_FILE": target,
               "_PYI_PARENT_PROCESS_LEVEL": "1"}
        offset = log_size()
        new = subprocess.Popen([target, "--self-test"], env=env)
        try:
            code = new.wait(timeout=90)
        except subprocess.TimeoutExpired:
            new.kill()
            print("FAILED: the new exe hung (error dialog?)")
            print(log_since(offset)[-3000:])
            return 1
        # the repaired start runs as a separate, detached process
        for _ in range(90):
            if "Self-test OK" in log_since(offset):
                break
            time.sleep(1)
        text = log_since(offset)
        ok = code == 0 and "Self-test OK" in text and "Traceback" not in text
        print(f"new exe exit code: {code}")
        print("\n".join(line[:200] for line in text.splitlines()
                        if "frozen_env" in line or "Self-test" in line or "ERROR" in line))
        print("OK: the new build starts when the old updater starts it" if ok
              else "FAILED: the new build did not start cleanly")
        return 0 if ok else 1
    finally:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(old.pid)], capture_output=True)
        stop_all_from(work)
        time.sleep(1)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
