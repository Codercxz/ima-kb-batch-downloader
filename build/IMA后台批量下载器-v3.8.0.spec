# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path
import sys


ROOT = Path(SPECPATH).resolve().parent
runtime_data = [(str(ROOT / 'src' / 'assets' / 'check.svg'), 'assets')]
ssl_policy = Path(sys.base_prefix) / 'Lib' / 'codex-rejected-cas.pem'
if ssl_policy.is_file():
    runtime_data.append((str(ssl_policy), '.'))

a = Analysis(
    [str(ROOT / 'src' / 'ima_qt_downloader.py')],
    pathex=[str(ROOT / 'src')], binaries=[], datas=runtime_data, hiddenimports=[], hookspath=[], hooksconfig={}, runtime_hooks=[],
    excludes=[
        'PySide6.Qt3DAnimation', 'PySide6.Qt3DCore', 'PySide6.Qt3DExtras',
        'PySide6.Qt3DInput', 'PySide6.Qt3DLogic', 'PySide6.Qt3DRender',
        'PySide6.QtBluetooth', 'PySide6.QtCharts', 'PySide6.QtDataVisualization',
        'PySide6.QtLocation', 'PySide6.QtMultimedia', 'PySide6.QtNetworkAuth',
        'PySide6.QtNfc', 'PySide6.QtPdf', 'PySide6.QtPositioning', 'PySide6.QtQml',
        'PySide6.QtQuick', 'PySide6.QtRemoteObjects', 'PySide6.QtScxml',
        'PySide6.QtSensors', 'PySide6.QtSerialBus', 'PySide6.QtSerialPort',
        'PySide6.QtSql', 'PySide6.QtStateMachine', 'PySide6.QtTest',
        'PySide6.QtWebChannel', 'PySide6.QtWebEngineCore',
        'PySide6.QtWebEngineWidgets', 'PySide6.QtWebSockets',
    ],
    noarchive=False, optimize=1,
)
pyz = PYZ(a.pure)
exe = EXE(
    pyz, a.scripts, a.binaries, a.datas, [], name='IMA后台批量下载器-v3.8.0',
    debug=False, bootloader_ignore_signals=False, strip=False, upx=True,
    upx_exclude=[], runtime_tmpdir=None, console=False,
    disable_windowed_traceback=False, argv_emulation=False, target_arch=None,
    codesign_identity=None, entitlements_file=None,
)
