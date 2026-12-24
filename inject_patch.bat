@echo off
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

set "SCRIPT=%~dp0inject_wl_patch.py"
set "VERIFY_REPO=E:\Antigravity_Workspace\projects\wonder-lantern-z30"
set "VERIFY_ARGS="
if exist "%VERIFY_REPO%\src\z30_extensions\card.py" (
    set "VERIFY_ARGS=--verify-repo "%VERIFY_REPO%""
)

echo ==============================================================
echo   NikonFlow Z30 实况读取+扩展资源补丁无损注入工具 ^(NFLOWLVP1 / NFLOWASSET1^)
echo ==============================================================
echo.

if "%~1"=="" (
    echo 模式选择: [1] 自动检测 SD 卡/U 盘  /  [2] 打开文件管理器选择本地 WL.PATCH
    echo 提示: 也可直接将任意 WL.PATCH 文件拖拽到本脚本图标上原位备份注入。
    echo.
    python "%SCRIPT%" --interactive %VERIFY_ARGS%
) else (
    echo 模式: 处理指定文件（确认后先备份 .bak 再原子替换）
    echo 目标文件: "%~1"
    echo.
    python "%SCRIPT%" --in-place "%~1" %VERIFY_ARGS%
)
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
    echo 操作完成。
) else if "%RC%"=="2" (
    echo 提示：目标 WL.PATCH 已包含 NFLOWLVP1 实况读取补丁，未重复注入。
) else if "%RC%"=="3" (
    echo 提示：未发现含 Z30\WL.PATCH 的可移动 SD 卡/U 盘，请插卡后重试。
) else if "%RC%"=="4" (
    echo 提示：用户已取消，未改动任何文件。
) else (
    echo 操作失败，退出码: %RC%
)
echo.
pause
exit /b %RC%
