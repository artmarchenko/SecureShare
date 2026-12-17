"""
SecureShare — auto-update system.

Queries the GitHub Releases API for the latest version, downloads,
verifies, and installs updates with automatic rollback on failure.

Security model:
  1. HTTPS transport to GitHub (TLS protects against MITM)
  2. SHA256SUMS.txt must carry a valid Ed25519 signature from a key built
     into the app (TRUSTED_RELEASE_KEYS) — a compromised GitHub account or
     CDN cannot publish an update the app will install
  3. The archive must be listed in the signed SHA256SUMS.txt and match it
     (fail-closed: missing checksums or signature → no auto-install)
  4. File size verified against GitHub API metadata (prevents truncation)
  4. Archive contents validated (path traversal, single expected file)
  5. Binary header verified (PE for Windows, ELF for Linux)
  6. Binary size sanity check (1 MB – 200 MB)
  7. Updater script uses only hardcoded paths (no injection)
  8. Secure temp directory (user-only permissions)
  9. Atomic replacement with .bak rollback
  10. Downgrade prevention: the release tag must match the one in the
      signed SHA256SUMS.txt header and be newer than the running version

Features:
  - Background startup check (silent, non-blocking)
  - Manual "Check for updates" trigger
  - 24-hour cooldown between automatic checks
  - "Skip this version" persistence
  - Download progress callback
  - Zero extra dependencies (uses urllib.request)
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .config import APP_VERSION
from .frozen_env import clean_env
from .i18n import t

log = logging.getLogger(__name__)

# ── Constants ─────────────────────────────────────────────────────

GITHUB_REPO = "artmarchenko/SecureShare"
GITHUB_API_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
GITHUB_RELEASE_PAGE = f"https://github.com/{GITHUB_REPO}/releases/latest"

CHECK_COOLDOWN = 24 * 3600   # 24 hours between automatic checks
REQUEST_TIMEOUT = 10          # seconds for API calls
DOWNLOAD_TIMEOUT = 300        # seconds for file download
DOWNLOAD_CHUNK = 64 * 1024   # 64 KB read chunks

# Ed25519 public keys allowed to sign SHA256SUMS.txt (base64, raw 32 bytes).
# The primary key's private half lives only in the RELEASE_SIGNING_KEY GitHub
# secret; the backup's private half is kept offline by the maintainer, so the
# primary can be replaced without breaking auto-update for installed clients.
TRUSTED_RELEASE_KEYS: tuple[str, ...] = (
    "F2Mak3BZAEs1C/2iMZx3Zs5bTQsOzPm0xN6M6zzORZw=",   # primary (CI)
    "xTCOMQzw5gL+D0noVQPCs2laK8kFB+TjJM9cp1GtWEA=",   # backup (offline)
)
_TEMP_PREFIX = "secureshare_update_"

# Binary size sanity bounds
MIN_BINARY_SIZE = 1_000_000       # 1 MB — smaller is suspicious
MAX_BINARY_SIZE = 200_000_000     # 200 MB — larger is suspicious

# Persistent settings file (next to log file in %APPDATA%/SecureShare/)
_SETTINGS_DIR = Path(os.environ.get("APPDATA", Path.home())) / "SecureShare"
_SETTINGS_FILE = _SETTINGS_DIR / "update_settings.json"

DownloadProgressCB = Callable[[int, int], None]   # (downloaded, total)


# ══════════════════════════════════════════════════════════════════
#  Version comparison
# ══════════════════════════════════════════════════════════════════

def _parse_version(ver: str) -> tuple[int, ...]:
    """Parse a version string like '3.2.1' or 'v3.2.1' into a tuple of ints."""
    ver = ver.strip().lstrip("vV")
    parts: list[int] = []
    for p in ver.split("."):
        try:
            parts.append(int(p))
        except ValueError:
            num = ""
            for ch in p:
                if ch.isdigit():
                    num += ch
                else:
                    break
            parts.append(int(num) if num else 0)
    return tuple(parts)


def is_newer(remote: str, local: str) -> bool:
    """Return True if `remote` version is strictly newer than `local`."""
    return _parse_version(remote) > _parse_version(local)


# ══════════════════════════════════════════════════════════════════
#  Persistent settings
# ══════════════════════════════════════════════════════════════════

def _load_settings() -> dict:
    try:
        if _SETTINGS_FILE.exists():
            with open(_SETTINGS_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception as exc:
        log.debug("Failed to load update settings: %s", exc)
    return {}


def _save_settings(data: dict) -> None:
    try:
        _SETTINGS_DIR.mkdir(parents=True, exist_ok=True)
        with open(_SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
    except Exception as exc:
        log.debug("Failed to save update settings: %s", exc)


def should_check_now() -> bool:
    settings = _load_settings()
    last_check = settings.get("last_check_ts", 0)
    return (time.time() - last_check) >= CHECK_COOLDOWN


def mark_checked() -> None:
    settings = _load_settings()
    settings["last_check_ts"] = time.time()
    _save_settings(settings)


def skip_version(version: str) -> None:
    settings = _load_settings()
    settings["skipped_version"] = version
    _save_settings(settings)


def is_version_skipped(version: str) -> bool:
    settings = _load_settings()
    return settings.get("skipped_version") == version


def clear_skipped() -> None:
    settings = _load_settings()
    settings.pop("skipped_version", None)
    _save_settings(settings)


# ══════════════════════════════════════════════════════════════════
#  GitHub API
# ══════════════════════════════════════════════════════════════════

@dataclass
class ReleaseInfo:
    """Information about the latest GitHub release."""
    tag: str              # e.g. "v3.3.0"
    version: str          # e.g. "3.3.0"
    name: str             # release title
    body: str             # release notes (markdown)
    html_url: str         # URL to release page
    published: str        # ISO date string
    win_download: str     # direct .zip URL (Windows)
    win_size: int = 0     # expected size from GitHub API
    linux_download: str = ""   # direct .tar.gz URL (Linux)
    linux_size: int = 0        # expected size from GitHub API
    checksums_url: str = ""    # SHA256SUMS.txt asset URL
    signature_url: str = ""    # SHA256SUMS.txt.sig asset URL
    _assets_raw: list = field(default_factory=list, repr=False)


def fetch_latest_release() -> Optional[ReleaseInfo]:
    """Fetch the latest release info from GitHub API.

    Returns ReleaseInfo on success, None on any error.
    Blocking call — run in a thread for non-blocking use.
    """
    try:
        req = urllib.request.Request(
            GITHUB_API_URL,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": f"SecureShare/{APP_VERSION}",
            },
        )
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        log.debug("GitHub API HTTP error: %s", exc.code)
        return None
    except Exception as exc:
        log.debug("GitHub API error: %s", exc)
        return None

    tag = data.get("tag_name", "")
    if not tag:
        return None

    version = tag.lstrip("vV")
    name = data.get("name", tag)
    body = data.get("body", "")
    html_url = data.get("html_url", GITHUB_RELEASE_PAGE)
    published = data.get("published_at", "")

    win_download = ""
    win_size = 0
    linux_download = ""
    linux_size = 0
    checksums_url = ""
    signature_url = ""

    for asset in data.get("assets", []):
        aname = asset.get("name", "")
        url = asset.get("browser_download_url", "")
        size = asset.get("size", 0)

        if aname == "SHA256SUMS.txt":
            checksums_url = url
        elif aname == "SHA256SUMS.txt.sig":
            signature_url = url
        elif aname.endswith(".zip") and "linux" not in aname.lower():
            if tag in aname or not win_download:
                win_download = url
                win_size = size
        elif aname.endswith(".tar.gz") and "linux" in aname.lower():
            if tag in aname or not linux_download:
                linux_download = url
                linux_size = size

    return ReleaseInfo(
        tag=tag,
        version=version,
        name=name,
        body=body,
        html_url=html_url,
        published=published,
        win_download=win_download,
        win_size=win_size,
        linux_download=linux_download,
        linux_size=linux_size,
        checksums_url=checksums_url,
        signature_url=signature_url,
    )


def check_for_update(force: bool = False) -> Optional[ReleaseInfo]:
    """Check for updates, respecting cooldown and skip settings.

    The GitHub Releases API is the single source of truth: it is what the
    download links and checksums come from, and one call per 24 h per
    client is far below its rate limit. (The relay's /api/version endpoint
    is only used by the landing page.)

    Args:
        force: If True, ignore cooldown and skip settings (manual check).

    Returns ReleaseInfo if an update is available, None otherwise.
    """
    if not force:
        if not should_check_now():
            log.debug("Update check skipped (cooldown)")
            return None

    mark_checked()

    release = fetch_latest_release()
    if release is None:
        log.debug("Could not fetch latest release")
        return None

    if not is_newer(release.version, APP_VERSION):
        log.debug("Up to date: local=%s, remote=%s",
                  APP_VERSION, release.version)
        return None

    if not force and is_version_skipped(release.version):
        log.debug("Version %s is skipped by user", release.version)
        return None

    log.info("Update available: %s -> %s", APP_VERSION, release.version)
    return release


# ══════════════════════════════════════════════════════════════════
#  Binary verification helpers
# ══════════════════════════════════════════════════════════════════

def _verify_pe_header(path: Path) -> bool:
    """Verify the file has a valid Windows PE header (MZ + PE signature)."""
    try:
        with open(path, "rb") as f:
            # DOS header: must start with 'MZ'
            if f.read(2) != b"MZ":
                return False
            # PE offset at 0x3C
            f.seek(0x3C)
            pe_offset = struct.unpack("<I", f.read(4))[0]
            if pe_offset > 1024:  # sanity check
                return False
            # PE signature: 'PE\0\0'
            f.seek(pe_offset)
            if f.read(4) != b"PE\x00\x00":
                return False
        return True
    except Exception:
        return False


def _verify_elf_header(path: Path) -> bool:
    """Verify the file has a valid Linux ELF header."""
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
            return magic == b"\x7fELF"
    except Exception:
        return False


def _verify_binary(path: Path) -> tuple[bool, str]:
    """Verify downloaded binary is valid for current platform.

    Returns (ok, error_message).
    """
    if not path.exists():
        return False, "File does not exist"

    size = path.stat().st_size
    if size < MIN_BINARY_SIZE:
        return False, f"Binary too small ({size:,} bytes) — possible corruption"
    if size > MAX_BINARY_SIZE:
        return False, f"Binary too large ({size:,} bytes) — suspicious"

    is_win = platform.system() == "Windows"
    if is_win:
        if not _verify_pe_header(path):
            return False, "Invalid PE header — not a valid Windows executable"
    else:
        if not _verify_elf_header(path):
            return False, "Invalid ELF header — not a valid Linux executable"

    return True, ""


# ══════════════════════════════════════════════════════════════════
#  SHA-256 checksum verification
# ══════════════════════════════════════════════════════════════════

def _fetch_bytes(url: str) -> Optional[bytes]:
    if not url:
        return None
    try:
        req = urllib.request.Request(url, headers={"User-Agent": f"SecureShare/{APP_VERSION}"})
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            return resp.read()
    except Exception as exc:
        log.warning("Failed to fetch %s: %s", url, exc)
        return None


def _parse_checksums(text: str) -> dict[str, str]:
    """Parse SHA256SUMS.txt into { filename: sha256_hex }."""
    result: dict[str, str] = {}
    for line in text.strip().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            sha, fname = parts
            # Strip leading * (BSD-style) or path separators
            fname = fname.lstrip("*").strip()
            fname = fname.replace("\\", "/").split("/")[-1]
            result[fname] = sha.lower()
    return result


_SIGNED_TAG_RE = re.compile(r"^#\s*SecureShare\s+(v?\d+(?:\.\d+)*)", re.MULTILINE)


def _signed_release_tag(sums_text: str) -> Optional[str]:
    """Release tag from the header the release workflow writes into
    SHA256SUMS.txt ("# SecureShare v4.1.0 — SHA-256 Checksums"); None if absent."""
    match = _SIGNED_TAG_RE.search(sums_text)
    return match.group(1) if match else None


def _fetch_checksums(url: str) -> dict[str, str]:
    """Download SHA256SUMS.txt and parse it (unauthenticated — see signature)."""
    data = _fetch_bytes(url)
    return _parse_checksums(data.decode("utf-8", errors="replace")) if data else {}


def verify_checksums_signature(sums: bytes, signature_b64: str) -> bool:
    """True if `signature_b64` is a valid Ed25519 signature of `sums` by one
    of TRUSTED_RELEASE_KEYS."""
    try:
        signature = base64.b64decode(signature_b64.strip(), validate=True)
    except Exception:
        return False
    for key_b64 in TRUSTED_RELEASE_KEYS:
        try:
            Ed25519PublicKey.from_public_bytes(base64.b64decode(key_b64)).verify(signature, sums)
            return True
        except (InvalidSignature, ValueError):
            continue
    return False


# ══════════════════════════════════════════════════════════════════
#  Archive extraction (with security checks)
# ══════════════════════════════════════════════════════════════════

def _extract_zip(archive: Path, dest: Path) -> tuple[Optional[Path], str]:
    """Extract SecureShare.exe from a zip archive.

    Security:
      - Rejects entries with path traversal (.. or absolute paths)
      - Expects exactly one .exe file
      - Verifies extracted path stays within dest

    Returns (path_to_exe, error_message).
    """
    import zipfile

    try:
        with zipfile.ZipFile(archive, "r") as zf:
            for info in zf.infolist():
                name = info.filename
                if name.startswith("/") or name.startswith("\\"):
                    return None, f"Absolute path in zip: {name}"
                if ".." in name.split("/") or ".." in name.split("\\"):
                    return None, f"Path traversal in zip: {name}"

            exe_names = [
                n for n in zf.namelist()
                if n.lower().endswith(".exe") and not n.startswith("__MACOSX")
            ]
            if len(exe_names) == 0:
                return None, "No .exe found in archive"
            if len(exe_names) > 1:
                return None, f"Multiple .exe files in archive: {exe_names}"

            exe_name = exe_names[0]
            zf.extract(exe_name, dest)

            extracted = (dest / exe_name).resolve()
            if not str(extracted).startswith(str(dest.resolve())):
                extracted.unlink(missing_ok=True)
                return None, "Path traversal detected after extraction"

            return extracted, ""

    except zipfile.BadZipFile:
        return None, "Corrupted zip archive"
    except Exception as exc:
        return None, f"Zip extraction failed: {exc}"


def _extract_tar(archive: Path, dest: Path) -> tuple[Optional[Path], str]:
    """Extract SecureShare from a tar.gz archive.

    Security:
      - Rejects entries with path traversal or absolute paths
      - Rejects symlinks and hardlinks
      - Expects exactly one regular file

    Returns (path_to_binary, error_message).
    """
    import tarfile

    try:
        with tarfile.open(archive, "r:gz") as tf:
            for member in tf.getmembers():
                name = member.name
                if name.startswith("/") or name.startswith("\\"):
                    return None, f"Absolute path in tar: {name}"
                if ".." in name.split("/") or ".." in name.split("\\"):
                    return None, f"Path traversal in tar: {name}"
                if member.issym() or member.islnk():
                    return None, f"Symlink/hardlink in tar: {name}"

            files = [m for m in tf.getmembers() if m.isfile()]
            if len(files) == 0:
                return None, "No files found in archive"
            if len(files) > 1:
                return None, f"Multiple files in archive: {[m.name for m in files]}"

            member = files[0]
            tf.extract(member, dest, set_attrs=False, filter="data")

            extracted = (dest / member.name).resolve()
            if not str(extracted).startswith(str(dest.resolve())):
                extracted.unlink(missing_ok=True)
                return None, "Path traversal detected after extraction"

            extracted.chmod(0o755)
            return extracted, ""

    except tarfile.TarError as exc:
        return None, f"Corrupted tar archive: {exc}"
    except Exception as exc:
        return None, f"Tar extraction failed: {exc}"


# ══════════════════════════════════════════════════════════════════
#  Download + verify
# ══════════════════════════════════════════════════════════════════

def _get_current_exe() -> Optional[Path]:
    """Get path to the currently running executable (frozen builds only)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve()
    return None


def _is_temp_or_archive_path(exe_path: Path) -> bool:
    """Check if the exe is running from a temp/archive location.

    When a user opens a .zip in Windows Explorer and runs the .exe
    directly, Windows extracts it to %TEMP%\\Temp1_*.zip\\ — updating
    there would lose the update after reboot.
    """
    path_str = str(exe_path).lower()
    temp_dirs = [
        os.environ.get("TEMP", "").lower(),
        os.environ.get("TMP", "").lower(),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Temp").lower(),
    ]
    for td in temp_dirs:
        if td and path_str.startswith(td):
            return True
    # Also check for .zip in the path (Windows virtual zip folder)
    if ".zip" in path_str:
        return True
    return False


def can_auto_update() -> bool:
    """Return True if auto-update is possible (running as frozen .exe)."""
    exe = _get_current_exe()
    if exe is None:
        return False
    if _is_temp_or_archive_path(exe):
        return False
    return True


def get_update_blocked_reason() -> Optional[str]:
    """Return a user-friendly reason why auto-update is blocked, or None."""
    exe = _get_current_exe()
    if exe is None:
        return None  # not frozen — button won't be shown anyway
    if _is_temp_or_archive_path(exe):
        return t("updater_blocked_archive")
    return None


def download_and_verify(
    release: ReleaseInfo,
    progress_cb: Optional[DownloadProgressCB] = None,
    status_cb: Optional[Callable[[str], None]] = None,
) -> tuple[Optional[Path], str]:
    """Download, verify, and extract the update binary.

    Security checks performed:
      1. HTTPS transport (GitHub CDN)
      2. SHA256SUMS.txt signed by a trusted release key (required)
      3. Archive listed in it and its SHA-256 matches (required)
      4. Downloaded file size matches GitHub API metadata
      5. Archive has no path traversal entries
      6. Archive contains exactly one expected file
      7. Extracted binary has valid PE/ELF header
      8. Extracted binary size is within sane bounds

    Returns (path_to_verified_binary, error_message).
    On failure the temporary download directory is removed; on success it
    is removed by install_and_restart() after the binary is installed.
    """
    is_win = platform.system() == "Windows"

    if is_win:
        download_url = release.win_download
        expected_size = release.win_size
    else:
        download_url = release.linux_download
        expected_size = release.linux_size

    if not download_url:
        return None, "No download URL for this platform"

    # Determine expected archive filename (for checksum lookup)
    archive_filename = download_url.rsplit("/", 1)[-1] if "/" in download_url else ""

    def _status(msg: str) -> None:
        if status_cb:
            status_cb(msg)
        log.info("[Updater] %s", msg)

    # ── 1. Create secure temp directory ───────────────────────────
    temp_dir = Path(tempfile.mkdtemp(prefix=_TEMP_PREFIX))
    binary, err = None, ""
    try:
        binary, err = _download_into(temp_dir, release, download_url, expected_size,
                                     archive_filename, is_win, progress_cb, _status)
        return binary, err
    finally:
        if binary is None:
            shutil.rmtree(temp_dir, ignore_errors=True)


def _download_into(
    temp_dir: Path,
    release: ReleaseInfo,
    download_url: str,
    expected_size: int,
    archive_filename: str,
    is_win: bool,
    progress_cb: Optional[DownloadProgressCB],
    _status: Callable[[str], None],
) -> tuple[Optional[Path], str]:
    suffix = ".zip" if is_win else ".tar.gz"
    archive_path = temp_dir / f"update{suffix}"

    try:
        # ── 2. Signed checksums (required) ────────────────────────
        _status(t("updater_downloading_checksums"))
        if not release.checksums_url or not release.signature_url:
            return None, t("updater_err_no_checksums")
        sums = _fetch_bytes(release.checksums_url)
        signature = _fetch_bytes(release.signature_url)
        if not sums or not signature:
            return None, t("updater_err_checksums_download")
        if not verify_checksums_signature(sums, signature.decode("ascii", errors="replace")):
            return None, ("The release signature is invalid — the update may have been "
                          "tampered with and was not installed.")
        sums_text = sums.decode("utf-8", errors="replace")
        # The tag GitHub reports is not signed; the one in the signed header is.
        # Without this check an old signed release re-published under a new
        # tag would install (a downgrade to a build with known bugs).
        signed_tag = _signed_release_tag(sums_text)
        if signed_tag is None or _parse_version(signed_tag) != _parse_version(release.tag):
            return None, (f"The signed checksums belong to release {signed_tag or 'unknown'}, "
                          f"not {release.tag} — the update was not installed.")
        if not is_newer(signed_tag, APP_VERSION):
            return None, (f"The signed release {signed_tag} is not newer than {APP_VERSION} "
                          "— the update was not installed.")
        checksums = _parse_checksums(sums_text)
        expected_sha256 = checksums.get(archive_filename) if archive_filename else None
        if not expected_sha256:
            return None, f"{archive_filename or 'The archive'} is not listed in the signed checksums."
        _status(t("updater_sha_expected", sha=expected_sha256[:16]))

        # ── 3. Download archive ───────────────────────────────────
        _status(t("updater_downloading"))

        req = urllib.request.Request(
            download_url,
            headers={"User-Agent": f"SecureShare/{APP_VERSION}"},
        )
        with urllib.request.urlopen(req, timeout=DOWNLOAD_TIMEOUT) as resp:
            total_size = int(resp.headers.get("Content-Length", 0))
            downloaded = 0
            hasher = hashlib.sha256()

            with open(archive_path, "wb") as f:
                while True:
                    chunk = resp.read(DOWNLOAD_CHUNK)
                    if not chunk:
                        break
                    f.write(chunk)
                    hasher.update(chunk)
                    downloaded += len(chunk)
                    if progress_cb and total_size:
                        progress_cb(downloaded, total_size)

            actual_sha256 = hasher.hexdigest()

        actual_size = archive_path.stat().st_size
        _status(t("updater_downloaded", size=f"{actual_size:,}"))

        # ── 4. Verify file size ───────────────────────────────────
        if expected_size and actual_size != expected_size:
            return None, (
                f"Size mismatch: expected {expected_size:,}, "
                f"got {actual_size:,} bytes"
            )

        # ── 5. Verify SHA-256 against the signed list ─────────────
        if actual_sha256 != expected_sha256:
            return None, (
                f"SHA-256 mismatch!\n"
                f"  Expected: {expected_sha256}\n"
                f"  Got:      {actual_sha256}\n"
                f"The download may have been tampered with."
            )
        _status("SHA-256 verified (signed checksums)")

        # ── 6. Extract archive ────────────────────────────────────
        _status(t("updater_extracting"))
        extract_dir = temp_dir / "extracted"
        extract_dir.mkdir()

        if is_win:
            binary_path, err = _extract_zip(archive_path, extract_dir)
        else:
            binary_path, err = _extract_tar(archive_path, extract_dir)

        if binary_path is None:
            return None, f"Extraction failed: {err}"

        # ── 7. Verify binary ─────────────────────────────────────
        _status(t("updater_verifying_binary"))
        ok, err = _verify_binary(binary_path)
        if not ok:
            return None, f"Binary verification failed: {err}"

        _status(t("updater_verified"))
        return binary_path, ""

    except Exception as exc:
        return None, f"Download failed: {exc}"


# ══════════════════════════════════════════════════════════════════
#  Install + restart
# ══════════════════════════════════════════════════════════════════

def _cleanup_download(new_binary: Path) -> None:
    """Remove the secureshare_update_* temp dir the binary was extracted into."""
    for parent in new_binary.parents:
        if parent.name.startswith(_TEMP_PREFIX):
            shutil.rmtree(parent, ignore_errors=True)
            return


def install_and_restart(
    new_binary: Path,
    status_cb: Optional[Callable[[str], None]] = None,
) -> tuple[bool, str]:
    """Install the update and restart the application.

    On Windows:
      - Renames the running .exe to .exe.bak (Windows allows this).
      - Copies the new binary into the original path.
      - Launches the new exe as a detached process.
      - Calls os._exit(0) to terminate the current process.

    On Linux:
      - Directly replaces the binary and restarts via os.execve (clean environment).

    Returns (success, error_message).
    On success, the process exits — this function does NOT return.
    """
    current_exe = _get_current_exe()
    if current_exe is None:
        return False, "Not running as a frozen executable — cannot auto-update"

    def _status(msg: str) -> None:
        if status_cb:
            status_cb(msg)
        log.info("[Updater] %s", msg)

    is_win = platform.system() == "Windows"

    if is_win:
        return _install_windows(new_binary, current_exe, _status)
    else:
        return _install_linux(new_binary, current_exe, _status)


def _install_windows(
    new_binary: Path,
    current_exe: Path,
    status_cb: Callable[[str], None],
) -> tuple[bool, str]:
    """Windows: rename running exe, copy new one in place, launch, exit.

    Windows allows renaming (but not deleting/overwriting) a running .exe.
    This is much more reliable than the bat-script approach because:
      - No hidden cmd.exe window needed
      - No PID polling race conditions
      - Immediate launch of the new version
    """
    backup_path = current_exe.with_suffix(".exe.bak")

    try:
        status_cb(t("updater_installing"))

        # 1. Remove old backup if exists
        if backup_path.exists():
            try:
                backup_path.unlink()
            except OSError:
                pass  # Will be overwritten by rename

        # 2. Rename the running exe → .exe.bak
        #    (Windows allows renaming a running executable)
        try:
            os.replace(str(current_exe), str(backup_path))
            status_cb(t("updater_backup_created"))
        except OSError as rename_err:
            return False, f"Cannot rename running exe: {rename_err}"

        # 3. Copy the new binary into the original path
        try:
            shutil.copy2(str(new_binary), str(current_exe))
            status_cb(t("updater_installed"))
        except OSError as copy_err:
            # Rollback: restore the backup
            try:
                os.replace(str(backup_path), str(current_exe))
            except OSError:
                pass
            return False, f"Cannot copy new binary: {copy_err}"

        # 4. Launch the new exe
        status_cb(t("updater_launching_new"))
        log.info("[Updater] Launching new version: %s", current_exe)

        # clean_env(): otherwise the new exe takes this process's unpacked
        # libraries (same exe path) and fails to start; see frozen_env.py
        subprocess.Popen(
            [str(current_exe)],
            env=clean_env(),
            creationflags=subprocess.DETACHED_PROCESS
            | subprocess.CREATE_NEW_PROCESS_GROUP,
            close_fds=True,
        )

        # 5. Clean up temp download
        _cleanup_download(new_binary)

        # 6. Exit the current (old) process
        status_cb(t("updater_exiting_old"))
        log.info("[Updater] Exiting old process (PID %d)...", os.getpid())

        # os._exit() terminates the entire process immediately,
        # including the main Tkinter thread. sys.exit() would only
        # raise SystemExit in this daemon thread.
        import time as _time
        _time.sleep(0.3)
        os._exit(0)

        # Never reached
        return True, ""

    except Exception as exc:
        return False, f"Installation failed: {exc}"


def _install_linux(
    new_binary: Path,
    current_exe: Path,
    status_cb: Callable[[str], None],
) -> tuple[bool, str]:
    """Linux: replace binary and restart via os.execve."""
    backup_path = current_exe.with_suffix(".bak")

    try:
        # Backup current binary
        if current_exe.exists():
            shutil.copy2(str(current_exe), str(backup_path))
            status_cb("Backup created")

        # Replace (Linux doesn't lock running binaries)
        shutil.move(str(new_binary), str(current_exe))
        current_exe.chmod(0o755)
        _cleanup_download(new_binary)

        status_cb(t("updater_restarting"))
        log.info("Restarting with new binary: %s", current_exe)

        # Replace current process with the new binary
        os.execve(str(current_exe), sys.argv, clean_env())

        # Never reached
        return True, ""

    except Exception as exc:
        # Rollback
        if backup_path.exists() and not current_exe.exists():
            shutil.move(str(backup_path), str(current_exe))
            log.info("Rollback: restored backup")
        return False, f"Installation failed: {exc}"
