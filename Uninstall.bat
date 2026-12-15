@echo off
chcp 950 >nul
title Honeypot 移除

rem 切到這個 .bat 所在的資料夾（提權後 CWD 會變成 System32）
cd /d "%~dp0"

rem 沒有系統管理員權限就用 UAC 重新啟動自己。
rem 用 fltmc 判斷，不用 net session：精靈停用檔案分享 Server 服務之後 net session 永遠失敗，結果是不斷重開自己
"%SystemRoot%\System32\fltmc.exe" >nul 2>&1
if %errorlevel% neq 0 (
    if "%~1"=="elevated" (
        echo 已經用系統管理員身分重新啟動，仍判斷為沒有權限。請對這個檔案按右鍵「以系統管理員身分執行」。
        pause
        exit /b 1
    )
    echo 需要系統管理員權限，正在要求提權...
    "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList 'elevated' -Verb RunAs"
    exit /b
)

if not exist "python\python.exe" (
    echo 找不到 python\python.exe，請確認這個資料夾是從部署包解開的。
    pause
    exit /b 1
)

"python\python.exe" setup.py --uninstall
echo.
pause
