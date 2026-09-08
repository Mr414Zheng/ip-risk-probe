"""验证启动器的安装重试、实例隔离与进程清理，不访问第三方服务。"""

import contextlib
import fcntl
import hashlib
import io
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from ipriskprobe import launcher


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="IP 风险测试 ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.app = launcher.Launcher(self.root)
        self.addCleanup(self.app.close)
        self.output = io.StringIO()

    def environment(self, stamped=False):
        (self.root / ".venv" / "bin").mkdir(parents=True)
        requirements = self.root / "requirements-ui.txt"
        requirements.write_text("streamlit==1.50.0\n", encoding="utf-8")
        if stamped:
            (self.root / ".venv" / ".ipriskprobe-ui.sha256").write_text(
                hashlib.sha256(requirements.read_bytes()).hexdigest(), encoding="utf-8",
            )

    def sleep_process(self):
        process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"], start_new_session=True)
        self.app.child = process
        return process

    def take_lock(self, phase="preparing"):
        self.app.runtime.mkdir()
        self.app.lock = (self.app.runtime / "launcher.lock").open("a+")
        fcntl.flock(self.app.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.app.owns_lock = True
        self.app.write_state(phase)

    def test_prepared_environment_needs_no_install_or_network(self):
        self.environment(stamped=True)
        with patch.object(launcher.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)), patch.object(self.app, "run_checked") as install:
            self.assertEqual(self.app.prepare_environment(), self.root / ".venv/bin/python")
        install.assert_not_called()

    def test_changed_requirements_trigger_install(self):
        self.environment(stamped=True)
        (self.root / "requirements-ui.txt").write_text("streamlit==1.49.1\n", encoding="utf-8")
        with patch.object(launcher.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)), patch.object(self.app, "run_checked") as install:
            self.app.prepare_environment()
        install.assert_called_once()

    def test_missing_dependency_repaired_despite_existing_stamp(self):
        self.environment(stamped=True)
        checks = [subprocess.CompletedProcess([], code) for code in (0, 1, 0)]
        with patch.object(launcher.subprocess, "run", side_effect=checks), patch.object(self.app, "run_checked") as install:
            self.app.prepare_environment()
        install.assert_called_once()

    def test_failed_install_retries_without_success_stamp(self):
        self.environment()
        stamp = self.root / ".venv/.ipriskprobe-ui.sha256"
        with patch.object(launcher.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)), patch.object(self.app, "run_checked", side_effect=[launcher.LaunchError("安装失败"), None]) as install:
            with self.assertRaisesRegex(launcher.LaunchError, "安装失败"):
                self.app.prepare_environment()
            self.assertFalse(stamp.exists())
            self.app.prepare_environment()
            self.assertTrue(stamp.exists())
            self.assertEqual(install.call_count, 2)

    def test_corrupt_environment_is_preserved(self):
        self.environment()
        marker = self.root / ".venv/keep.txt"
        marker.write_text("existing data")
        with self.assertRaisesRegex(launcher.LaunchError, "不会自动删除"):
            self.app.prepare_environment()
        self.assertEqual(marker.read_text(), "existing data")

    def test_port_conflict_does_not_prepare_environment_or_kill_listener(self):
        with socket.socket() as listener:
            listener.bind((launcher.HOST, 0))
            listener.listen()
            with patch.object(launcher, "PORT", listener.getsockname()[1]), patch.object(self.app, "prepare_environment") as prepare:
                with self.assertRaisesRegex(launcher.LaunchError, "已被占用"):
                    self.app.run()
                prepare.assert_not_called()
                self.assertGreaterEqual(listener.fileno(), 0)

    def test_second_launch_during_install_keeps_owner_state(self):
        self.take_lock()
        duplicate = launcher.Launcher(self.root)
        try:
            with patch.object(duplicate, "prepare_environment") as prepare, patch.object(launcher, "open_browser") as browser:
                self.assertEqual(duplicate.run(), 0)
                prepare.assert_not_called()
                browser.assert_not_called()
        finally:
            duplicate.close()
        self.assertTrue(self.app.state_path.exists())

    def test_second_launch_opens_only_verified_existing_instance(self):
        self.take_lock()
        process = self.sleep_process()
        self.app.write_state("ready")
        duplicate = launcher.Launcher(self.root)
        try:
            with patch.object(launcher, "health_ready", return_value=True), patch.object(launcher, "owns_listener", return_value=True), patch.object(launcher, "open_browser") as browser, patch.object(duplicate, "prepare_environment") as prepare:
                self.assertEqual(duplicate.run(), 0)
                browser.assert_called_once()
                prepare.assert_not_called()
        finally:
            duplicate.close()
        self.assertIsNone(process.poll())

    def test_stale_state_does_not_open_unrelated_server(self):
        self.take_lock()
        process = self.sleep_process()
        self.app.write_state("ready")
        state = json.loads(self.app.state_path.read_text())
        state["launcher_pid"] = -1
        self.app.state_path.write_text(json.dumps(state))
        duplicate = launcher.Launcher(self.root)
        try:
            with patch.object(launcher, "health_ready", return_value=True), patch.object(launcher, "open_browser") as browser:
                duplicate.run()
                browser.assert_not_called()
        finally:
            duplicate.close()
        self.assertIsNone(process.poll())

    def test_timeout_and_cleanup_stop_only_owned_process(self):
        owned = self.sleep_process()
        unrelated = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        try:
            with patch.object(launcher, "health_ready", return_value=False):
                with self.assertRaisesRegex(launcher.LaunchError, "未就绪"):
                    self.app.wait_until_ready(timeout=0.05)
            self.app.close()
            self.assertIsNotNone(owned.poll())
            self.assertIsNone(unrelated.poll())
        finally:
            unrelated.terminate()
            unrelated.wait(timeout=5)

    def test_child_early_exit_is_reported(self):
        self.app.child = subprocess.Popen([sys.executable, "-c", "raise SystemExit(3)"], start_new_session=True)
        self.app.child.wait()
        with self.assertRaisesRegex(launcher.LaunchError, "提前退出"):
            self.app.wait_until_ready(timeout=1)

    def test_unrelated_health_response_is_not_accepted_as_ready(self):
        self.sleep_process()
        with patch.object(launcher, "health_ready", return_value=True), patch.object(launcher, "owns_listener", return_value=False):
            with self.assertRaisesRegex(launcher.LaunchError, "未就绪"):
                self.app.wait_until_ready(timeout=0.05)

    def test_cleanup_releases_lock_and_removes_state(self):
        self.take_lock()
        self.app.close()
        self.assertFalse(self.app.state_path.exists())
        with (self.app.runtime / "launcher.lock").open("a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_browser_failure_preserves_server(self):
        process = self.sleep_process()
        with patch.object(launcher.subprocess, "run", side_effect=OSError("open failed")), contextlib.redirect_stdout(self.output):
            launcher.open_browser()
        self.assertIn(launcher.URL, self.output.getvalue())
        self.assertIsNone(process.poll())

    def test_failed_child_command_is_reported(self):
        with self.assertRaisesRegex(launcher.LaunchError, "command failed"):
            self.app.run_checked([sys.executable, "-c", "raise SystemExit(7)"], "command failed")
        self.assertIsNone(self.app.child)

    def test_terminal_signals_stop_launcher_and_its_child(self):
        script = """
import subprocess, sys
from ipriskprobe.launcher import Launcher, main
def run(self):
    self.child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'], start_new_session=True)
    print(self.child.pid, flush=True)
    self.child.wait()
Launcher.run = run
raise SystemExit(main())
"""
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=signum):
                process = subprocess.Popen([sys.executable, "-u", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                try:
                    child_pid = int(process.stdout.readline().strip())
                    process.send_signal(signum)
                    _, errors = process.communicate(timeout=10)
                    self.assertEqual(process.returncode, 0, errors)
                    check = subprocess.run(["/bin/ps", "-p", str(child_pid), "-o", "pid="], capture_output=True)
                    self.assertNotEqual(check.returncode, 0)
                finally:
                    if process.poll() is None:
                        process.terminate()
                        process.communicate(timeout=10)


if __name__ == "__main__":
    unittest.main()
