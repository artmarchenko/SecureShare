# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_all

datas = [('assets/SecureShare.ico', 'assets'), ('assets/icon_32.png', 'assets'), ('app/lang', 'lang')]
binaries = []
hiddenimports = ['customtkinter', 'certifi', 'websocket']
tmp_ret = collect_all('customtkinter')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]
tmp_ret = collect_all('certifi')
datas += tmp_ret[0]; binaries += tmp_ret[1]; hiddenimports += tmp_ret[2]


# The version the bundled libraries belong to; app/frozen_env.py checks it at
# start-up, to catch an old updater starting this exe on its own _MEI folder.
import os as _os, re as _re
_ver = _re.search(r'APP_VERSION\s*=\s*"([^"]+)"', open('app/config.py', encoding='utf-8').read()).group(1)
_os.makedirs('build', exist_ok=True)
with open('build/bundle_version.txt', 'w', encoding='utf-8') as _f:
    _f.write(_ver)
datas.append(('build/bundle_version.txt', '.'))

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='SecureShare',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    version='version_info.txt',
    icon='assets/SecureShare.ico',
)
