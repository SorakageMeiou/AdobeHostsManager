@echo off
setlocal

cd /d "%~dp0"

set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" set "CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe"

if not exist "%CSC%" (
    echo [ERROR] .NET Framework 4.x compiler csc.exe not found.
    pause
    exit /b 1
)

if not exist "AdobeHostsManager.cs" (
    echo [ERROR] AdobeHostsManager.cs not found in current directory.
    pause
    exit /b 1
)

set "ICON_OPT="
if exist "icon.ico" (
    set "ICON_OPT=/win32icon:icon.ico"
    echo [INFO] Found icon.ico, embedding application icon...
)

echo [INFO] Compiling GUI + CLI executable with %CSC% ...
"%CSC%" /nologo /target:winexe /optimize+ /platform:anycpu /utf8output /codepage:65001 %ICON_OPT% /r:System.Web.Extensions.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /out:AdobeHostsManager.exe AdobeHostsManager.cs

if errorlevel 1 (
    echo [FAILED] Compilation failed. Please check the error messages above.
    pause
    exit /b 1
)

echo [SUCCESS] Built executable: %~dp0AdobeHostsManager.exe
pause