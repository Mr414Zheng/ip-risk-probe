"""Mac 双击入口的环境准备与服务生命周期管理，仅使用标准库。"""

from __future__ import annotations

import errno
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import urllib.request


HOST = "127.0.0.1"
PORT = 8511
URL = f"http://{HOST}:{PORT}/"
STARTUP_TIMEOUT = 60


class LaunchError(Exception):
    pass


class StopRequested(BaseException):
    pass


def health_ready() -> bool:
    # 本机就绪检查不应经过用户的 HTTP 代理。
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(URL + "_stcore/health", timeout=1) as response:
            return response.status == 200 and response.read(16).strip() == b"ok"
    except (OSError, ValueError):
        return False


def open_browser() -> None:
    try:
        result = subprocess.run(["/usr/bin/open", URL], timeout=10, check=False)
        if result.returncode == 0:
            return
    except (OSError, subprocess.TimeoutExpired):
        pass
    print(f"浏览器未能自动打开，请手动访问：{URL}", flush=True)


def owns_listener(pid: int) -> bool:
    try:
        result = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-a", "-p", str(pid), f"-iTCP@{HOST}:{PORT}", "-sTCP:LISTEN", "-t"],
            capture_output=True, text=True, timeout=3, check=False,
        )
        return result.returncode == 0 and str(pid) in result.stdout.splitlines()
    except (OSError, subprocess.TimeoutExpired):
        return False


class Launcher:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.runtime = self.root / ".runtime"
        self.state_path = self.runtime / "launcher.json"
        self.log_path = self.runtime / "streamlit.log"
        self.child: subprocess.Popen | None = None
        self.lock = None
        self.owns_lock = False
        self.service_started = False

    def write_state(self, phase: str) -> None:
        state = {
            "phase": phase,
            "launcher_pid": os.getpid(),
            "server_pid": self.child.pid if self.child else None,
            "project": str(self.root),
        }
        temporary = self.state_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(state), encoding="utf-8")
        temporary.replace(self.state_path)

    def reuse_existing(self) -> None:
        try:
            state = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(state, dict):
                raise ValueError("运行状态格式错误")
            pid = state.get("server_pid")
            if state.get("project") == str(self.root) and state.get("phase") == "ready" and isinstance(pid, int) and pid > 0:
                # 锁与父子进程关系共同确认实例归属，不能只凭端口的健康响应打开其他服务。
                parent = subprocess.run(
                    ["/bin/ps", "-p", str(pid), "-o", "ppid="],
                    capture_output=True, text=True, timeout=3, check=False,
                )
                if parent.returncode == 0 and parent.stdout.strip() == str(state["launcher_pid"]) and owns_listener(pid) and health_ready():
                    print(f"本项目已在运行，打开浏览器：{URL}", flush=True)
                    open_browser()
                    return
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
            pass
        print("本项目正在安装依赖、启动或停止，请查看原来的终端窗口，稍后再次双击。", flush=True)

    def check_port(self) -> None:
        with socket.socket() as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind((HOST, PORT))
            except OSError as exc:
                if exc.errno == errno.EADDRINUSE:
                    raise LaunchError(f"本机端口 {PORT} 已被占用。请先关闭占用该端口的服务，再次双击启动。") from exc
                raise LaunchError(f"当前系统或运行环境不允许监听本机端口 {PORT}：{exc}") from exc

    def run_checked(self, command: list[str], error: str) -> None:
        self.child = subprocess.Popen(command, cwd=self.root, start_new_session=True)
        code = self.child.wait()
        self.child = None
        if code:
            raise LaunchError(error)

    def prepare_environment(self) -> Path:
        environment = self.root / ".venv"
        python = environment / "bin" / "python"
        if not environment.exists():
            print("首次启动：正在创建项目独立 Python 环境……", flush=True)
            self.run_checked(
                [sys.executable, "-m", "venv", str(environment)],
                "创建环境失败。请检查上方错误；若留下不完整的 .venv，请先将它移走，再次启动。",
            )
        repair = "项目 .venv 无法使用。请将 .venv 重命名备份或移走后再次启动；启动器不会自动删除已有环境。"
        try:
            check = subprocess.run(
                [str(python), "-c", "import sys, pip; sys.exit(not (sys.version_info >= (3, 9) and sys.version_info[:3] != (3, 9, 7) and sys.prefix != sys.base_prefix))"],
                capture_output=True, timeout=15, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LaunchError(repair) from exc
        if check.returncode:
            raise LaunchError(repair)

        requirements = self.root / "requirements-ui.txt"
        fingerprint = hashlib.sha256(requirements.read_bytes()).hexdigest()
        stamp = environment / ".ipriskprobe-ui.sha256"
        # 版本来自同一份依赖清单，清单变化和安装中断均会触发重试。
        dependencies = [line.strip() for line in requirements.read_text(encoding="utf-8").splitlines() if line.strip() and not line.startswith("#")]
        expected = dict(line.split("==", 1) for line in dependencies)
        validate = (
            "import importlib.metadata as m, json, streamlit, sys; "
            "sys.exit(not all(m.version(k) == v for k, v in json.loads(sys.argv[1]).items()))"
        )
        def dependencies_ready() -> bool:
            try:
                return subprocess.run(
                    [str(python), "-c", validate, json.dumps(expected)],
                    capture_output=True, timeout=30, check=False,
                ).returncode == 0
            except subprocess.TimeoutExpired:
                return False

        recorded = stamp.read_text(encoding="utf-8").strip() if stamp.exists() else ""
        if recorded == fingerprint and dependencies_ready():
            print("依赖已就绪，使用项目独立环境。", flush=True)
            return python

        print("正在安装或更新浏览器界面依赖（需要联网，首次可能需要几分钟）……", flush=True)
        self.run_checked(
            [str(python), "-m", "pip", "install", "--disable-pip-version-check", "--no-input", "-r", str(requirements)],
            "依赖安装失败。请根据上方错误检查网络、代理或磁盘空间，修复后再次双击即可重试。",
        )
        if not dependencies_ready():
            raise LaunchError("安装后的依赖仍无法导入。请在终端执行 .venv/bin/python -m pip check 检查环境，或将 .venv 移走后重试。")
        stamp.write_text(fingerprint + "\n", encoding="utf-8")
        return python

    def wait_until_ready(self, timeout: float = STARTUP_TIMEOUT) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.child.poll() is not None:
                raise LaunchError("浏览器服务提前退出，请查看下方日志。")
            # 端口预检查与实际绑定之间仍可能被其他程序抢占，须验证监听进程归属。
            if health_ready() and owns_listener(self.child.pid) and self.child.poll() is None:
                return
            time.sleep(0.25)
        raise LaunchError(f"浏览器服务在 {timeout:g} 秒内未就绪，请查看下方日志后重试。")

    def run(self) -> int:
        self.runtime.mkdir(mode=0o700, exist_ok=True)
        # 锁文件始终保留同一 inode；删除锁文件会让并发启动分别锁住不同文件。
        self.lock = (self.runtime / "launcher.lock").open("a+")
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.reuse_existing()
            return 0
        self.owns_lock = True
        self.write_state("preparing")
        self.check_port()
        python = self.prepare_environment()
        self.check_port()
        print(f"正在启动浏览器服务；运行日志：{self.log_path}", flush=True)
        with self.log_path.open("w", encoding="utf-8") as log:
            self.child = subprocess.Popen(
                [str(python), "-m", "streamlit", "run", str(self.root / "streamlit_app.py"),
                 f"--server.address={HOST}", f"--server.port={PORT}", "--server.headless=true",
                 f"--browser.serverAddress={HOST}", f"--browser.serverPort={PORT}",
                 "--server.baseUrlPath=", "--browser.gatherUsageStats=false"],
                cwd=self.root, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
            )
            self.service_started = True
        self.write_state("starting")
        self.wait_until_ready()
        self.write_state("ready")
        print(f"已启动：{URL}\n保留此终端窗口；按 Control+C 或关闭窗口可停止服务。关闭浏览器不会停止服务。", flush=True)
        open_browser()
        code = self.child.wait()
        if code:
            raise LaunchError(f"浏览器服务已退出（退出码 {code}），请查看下方日志。")
        return 0

    def close(self) -> None:
        if self.child is not None:
            # 子进程自成进程组；安装中断和终端关闭时只清理本次启动的进程树。
            try:
                os.killpg(self.child.pid, signal.SIGTERM)
                self.child.wait(timeout=5)
            except ProcessLookupError:
                self.child.wait()
            except subprocess.TimeoutExpired:
                os.killpg(self.child.pid, signal.SIGKILL)
                self.child.wait()
            self.child = None
        if self.owns_lock:
            self.state_path.unlink(missing_ok=True)
        if self.lock is not None:
            self.lock.close()
            self.lock = None

    def show_log(self) -> None:
        if self.service_started and self.log_path.exists():
            with self.log_path.open("rb") as log:
                log.seek(max(0, self.log_path.stat().st_size - 16_384))
                print(log.read().decode("utf-8", errors="replace"), flush=True)


def main() -> int:
    launcher = Launcher(Path(__file__).resolve().parent.parent)
    def stop(signum, frame):
        raise StopRequested()

    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    for signum in signals:
        signal.signal(signum, stop)
    failed = False
    try:
        return launcher.run()
    except (StopRequested, KeyboardInterrupt):
        print("\n正在停止 IP Risk Probe……", flush=True)
        return 0
    except (LaunchError, OSError, ValueError) as exc:
        failed = True
        print(f"\n启动失败：{exc}", flush=True)
        launcher.show_log()
        return 1
    finally:
        # 清理期间的重复信号不能打断资源释放。
        for signum in signals:
            signal.signal(signum, signal.SIG_IGN)
        launcher.close()
        if failed and sys.stdin.isatty():
            for signum in signals:
                signal.signal(signum, stop)
            try:
                input("按回车键关闭此窗口……")
            except (EOFError, OSError, StopRequested, KeyboardInterrupt):
                pass


if __name__ == "__main__":
    raise SystemExit(main())
