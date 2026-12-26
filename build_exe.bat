@echo off
REM Build script for Call Packet Inspector (Velzon-style dashboard edition)
REM Put this file in the SAME FOLDER as app.py, capture_backend.py, and
REM the web\ folder, then double-click it.
REM Run as Administrator is NOT required to BUILD, only to RUN the
REM resulting exe later (raw packet capture needs admin).

cd /d "%~dp0"
echo Working folder: %cd%
echo.

if not exist "app.py" (
    echo ============================================================
    echo ERROR: app.py was NOT found in this folder.
    echo Files actually here:
    dir /b *.py
    echo Make sure app.py, capture_backend.py, and the web\ folder are
    echo all in this same folder, then run this script again.
    echo ============================================================
    pause
    exit /b 1
)
if not exist "web\index.html" (
    echo ============================================================
    echo ERROR: the web\ folder ^(with index.html inside^) was NOT found.
    echo It must sit next to app.py. Re-copy the whole web folder here.
    echo ============================================================
    pause
    exit /b 1
)

echo Installing/upgrading build dependencies...
python -m pip install --upgrade pip
python -m pip install --upgrade pyinstaller scapy psutil fpdf2 pywebview pythonnet

echo.
echo Building CallPacketInspector.exe ...
REM --add-data "web;web"   bundles the whole web/ folder into the exe
REM                        (Windows uses ; as the separator, not :)
REM --hidden-import=clr    pywebview's Windows backend uses pythonnet
REM                        (the "clr" module), which PyInstaller's
REM                        static analysis can't always detect on its own
REM --collect-all webview / pythonnet   pulls in backend resource files
REM                        that plain --hidden-import can miss
python -m PyInstaller --onefile --windowed ^
    --name CallPacketInspector ^
    --add-data "web;web" ^
    --hidden-import=clr ^
    --collect-all scapy ^
    --collect-all psutil ^
    --collect-all fpdf ^
    --collect-all webview ^
    --collect-all pythonnet ^
    app.py

echo.
if exist "dist\CallPacketInspector.exe" (
    echo SUCCESS. Your exe is at: dist\CallPacketInspector.exe
) else (
    echo ============================================================
    echo BUILD FAILED - no exe was produced. Scroll up to find the
    echo actual error message from PyInstaller above this line.
    echo ============================================================
)

echo.
echo Remember, on any machine that runs this exe:
echo   1. Npcap (https://npcap.com) must be installed.
echo   2. Windows 10/11 already ships the WebView2 runtime that this
echo      app's window relies on ^(pywebview uses it on Windows^); if
echo      the window fails to open on an older/locked-down PC, install
echo      the "Evergreen Bootstrapper" from Microsoft's WebView2 page.
echo   3. Right-click the exe -^> "Run as Administrator" every time
echo      (raw packet capture needs elevated privileges).
pause
