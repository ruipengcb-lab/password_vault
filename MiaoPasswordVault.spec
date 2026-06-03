# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['password_vault_qt.py'],
    pathex=[],
    binaries=[],
    datas=[('assets\\miao_chan_icon.png', 'assets'), ('assets\\miao_chan_icon.ico', 'assets'), ('assets\\checkmark.png', 'assets'), ('assets\\combo_arrow.png', 'assets')],
    hiddenimports=[],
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
    name='MiaoPasswordVault',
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
    icon=['assets\\miao_chan_icon.ico'],
)
