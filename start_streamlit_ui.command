#!/bin/bash

cd -- "$(dirname -- "$0")" || exit 1

pause_on_error() {
    if [ -t 0 ]; then
        read -r -p "按回车键关闭此窗口……" _reply
    fi
    exit 1
}

if [ "$(uname -s)" != "Darwin" ]; then
    echo "此双击启动器用于 macOS。其他系统请使用 README 中的启动命令。"
    pause_on_error
fi

candidates=(
    "$PWD/.venv/bin/python"
    "$(command -v python3 || true)"
    "/opt/homebrew/bin/python3"
    "/usr/local/bin/python3"
    "/Library/Frameworks/Python.framework/Versions/Current/bin/python3"
    "/usr/bin/python3"
)

for candidate in "${candidates[@]}"; do
    [ -x "$candidate" ] || continue
    # 避免在未安装开发工具的 Mac 上触发系统 Python 占位程序的安装弹窗。
    if [ "$candidate" = "/usr/bin/python3" ] && ! /usr/bin/xcode-select -p >/dev/null 2>&1; then
        continue
    fi
    if "$candidate" -c 'import sys, venv, ensurepip; sys.exit(not (sys.version_info >= (3, 9) and sys.version_info[:3] != (3, 9, 7)))' >/dev/null 2>&1; then
        exec "$candidate" -u "$PWD/ipriskprobe/launcher.py"
    fi
done

echo "未找到可用的 Python 3.9+（不支持 3.9.7），或 Python 缺少 venv / ensurepip。"
echo "请从 https://www.python.org/downloads/macos/ 安装 Python 后，再次双击此文件。"
echo "启动器不会自动安装 Python 或 Homebrew。"
pause_on_error
