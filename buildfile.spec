# SecurePM.spec — PyInstaller build configuration for Secure Password Manager
# ------------------------------------------------------------
# This spec file creates a single-file, windowed executable with icon and resources.
# Usage: pyinstaller SecurePM.spec

# Imports
import os
from PyInstaller.utils.hooks import collect_data_files

# Application paths
project_dir = os.path.abspath('.')
main_script = os.path.join(project_dir, 'passwordmaster.py')
icon_file = os.path.join(project_dir, 'app_icon.ico') if os.path.exists('app_icon.ico') else None

# Collect any additional data files (optional, e.g. icons, themes)
resources = []
if os.path.exists(os.path.join(project_dir, 'resources')):
    resources.append((os.path.join(project_dir, 'resources'), 'resources'))

# PyInstaller settings
a = Analysis(
    [main_script],
    pathex=[project_dir],
    binaries=[],
    datas=resources,
    hiddenimports=['cryptography', 'cryptography.fernet', 'pyperclip'],
    hookspath=[],
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=None,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=None)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SecurePM',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    icon=icon_file,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='SecurePM'
)

''' run this command to start the build: pyinstaller SecurePM.spec'''