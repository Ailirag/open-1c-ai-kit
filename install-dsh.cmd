@echo off
chcp 65001 >nul
echo === open-1c-ai-kit: установка для DeepSeek Harness ===
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install.ps1" -Command mcp-setup
if errorlevel 1 goto :err
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install.ps1" -Command init -Clients dsh -ApplyDshPatch -InstallDshPlugin -GlobalSkills -ProjectRoot "%CD%\."
if errorlevel 1 goto :err
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install.ps1" -Command doctor -Clients dsh -ProjectRoot "%CD%\."
echo.
echo Готово! Перезапустите DeepSeek Harness, чтобы подхватить новые MCP-серверы и скиллы.
pause
exit /b 0
:err
echo.
echo Ошибка установки (код %errorlevel%).
pause
exit /b %errorlevel%
