"""Starting a fresh copy of the frozen app (see app/frozen_env.py)."""

import subprocess
import sys

import pytest

from app import frozen_env, updater
from app.frozen_env import BUNDLE_VERSION_FILE, clean_env, relaunch_if_foreign_bundle

PYI_ENV = {
    "_PYI_APPLICATION_HOME_DIR": r"C:\Temp\_MEI1234",
    "_PYI_ARCHIVE_FILE": r"C:\Users\u\Desktop\SecureShare.exe",
    "_PYI_PARENT_PROCESS_LEVEL": "1",
}


def test_clean_env_drops_the_unpack_location_and_asks_for_a_reset():
    env = clean_env({**PYI_ENV, "PATH": "/bin", "APPDATA": "x"})
    assert not any(k.startswith("_PYI_") for k in env)
    assert env["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
    assert env["PATH"] == "/bin" and env["APPDATA"] == "x"


class Spawned(BaseException):
    """Raised instead of os._exit, so the test can look at the relaunch."""


@pytest.fixture
def frozen(monkeypatch, tmp_path):
    """A frozen app whose unpacked folder is tmp_path; records relaunches."""
    calls = []
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    monkeypatch.setattr(sys, "argv", [r"C:\app\SecureShare.exe", "--flag"])
    for k, v in PYI_ENV.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("SECURESHARE_RELAUNCHED", raising=False)
    monkeypatch.setattr(frozen_env.subprocess, "Popen", lambda args, **kw: calls.append((args, kw)))

    def fake_exit(code):
        raise Spawned(code)
    monkeypatch.setattr(frozen_env.os, "_exit", fake_exit)
    return tmp_path, calls


def test_not_frozen_does_nothing(frozen, monkeypatch):
    _, calls = frozen
    monkeypatch.delattr(sys, "frozen")
    relaunch_if_foreign_bundle("4.0.2")
    assert calls == []


def test_own_unpacked_libraries_do_nothing(frozen):
    folder, calls = frozen
    (folder / BUNDLE_VERSION_FILE).write_text("4.0.2\n", encoding="utf-8")
    relaunch_if_foreign_bundle("4.0.2")
    assert calls == []


@pytest.mark.parametrize("marker", [None, "4.0.1"], ids=["no marker (4.0.0 and older)", "older marker"])
def test_another_versions_libraries_relaunch_with_a_clean_env(frozen, marker):
    folder, calls = frozen
    if marker:
        (folder / BUNDLE_VERSION_FILE).write_text(marker, encoding="utf-8")
    with pytest.raises(Spawned):
        relaunch_if_foreign_bundle("4.0.2")
    (args, kw), = calls
    assert args == [sys.executable, "--flag"]
    assert not any(k.startswith("_PYI_") for k in kw["env"])
    assert kw["env"]["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
    assert kw["env"]["SECURESHARE_RELAUNCHED"] == "1"


def test_a_relaunched_copy_does_not_relaunch_again(frozen, monkeypatch):
    _, calls = frozen
    monkeypatch.setenv("SECURESHARE_RELAUNCHED", "1")
    relaunch_if_foreign_bundle("4.0.2")
    assert calls == []


def test_windows_update_starts_the_new_exe_with_a_clean_env(tmp_path, monkeypatch):
    current = tmp_path / "SecureShare.exe"
    current.write_bytes(b"old")
    new = tmp_path / "dl" / "SecureShare.exe"
    new.parent.mkdir()
    new.write_bytes(b"new")
    for k, v in PYI_ENV.items():
        monkeypatch.setenv(k, v)
    calls = []
    monkeypatch.setattr(updater.subprocess, "Popen", lambda args, **kw: calls.append((args, kw)))
    if sys.platform != "win32":  # the flags only exist on Windows
        monkeypatch.setattr(subprocess, "DETACHED_PROCESS", 8, raising=False)
        monkeypatch.setattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 512, raising=False)
    monkeypatch.setattr(updater.time, "sleep", lambda s: None)

    def fake_exit(code):
        raise Spawned(code)
    monkeypatch.setattr(updater.os, "_exit", fake_exit)

    with pytest.raises(Spawned):
        updater._install_windows(new, current, lambda s: None)
    (args, kw), = calls
    assert args == [str(current)] and current.read_bytes() == b"new"
    assert not any(k.startswith("_PYI_") for k in kw["env"])
    assert kw["env"]["PYINSTALLER_RESET_ENVIRONMENT"] == "1"


def test_linux_update_execs_the_new_binary_with_a_clean_env(tmp_path, monkeypatch):
    current = tmp_path / "SecureShare"
    current.write_bytes(b"old")
    new = tmp_path / "dl" / "SecureShare"
    new.parent.mkdir()
    new.write_bytes(b"new")
    for k, v in PYI_ENV.items():
        monkeypatch.setenv(k, v)
    calls = []

    def fake_execve(path, argv, env):
        calls.append((path, env))
        raise Spawned(0)
    monkeypatch.setattr(updater.os, "execve", fake_execve)

    with pytest.raises(Spawned):
        updater._install_linux(new, current, lambda s: None)
    (path, env), = calls
    assert path == str(current) and current.read_bytes() == b"new"
    assert not any(k.startswith("_PYI_") for k in env)
    assert env["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
