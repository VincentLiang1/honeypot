"""main.py 的入口約束：chdir 到 main.py 所在資料夾、沒有主控台時不掛 console handler、
notifier.start() 之後出任何例外都要 close()（通知執行緒不是 daemon，漏掉程式就永遠不結束）。

每條測試都先 chdir 到暫存資料夾：setup_logging(DEFAULTS) 會用相對路徑寫 log，不能寫進 repo。
"""

from __future__ import annotations

import contextlib
import errno
import io
import json
import logging
import os
import signal
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

import main as entry
from honeypot.logfile import DailyFileHandler
from honeypot.services.base import bind_error_hint, open_socket
from tests.helpers import LOCAL, make_cfg, make_notifier, quiet_logging, svc_cfg


class _InTempDir(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.tmp = tmp.name
        old_cwd = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(tmp.cleanup)                  # 後登記先執行的反面：先 chdir 回去、關檔，最後才刪資料夾
        self.addCleanup(os.chdir, old_cwd)
        logger = logging.getLogger("honeypot")
        old_level, old_handlers = logger.level, logger.handlers[:]
        self.addCleanup(self._restore_logger, logger, old_level, old_handlers)

    @staticmethod
    def _restore_logger(logger, level, handlers):
        for h in logger.handlers[:]:
            if h not in handlers:
                logger.removeHandler(h)
                h.close()
        logger.setLevel(level)

    def _config_file(self) -> str:
        path = os.path.join(self.tmp, "config.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"log_file": os.path.join(self.tmp, "t.log")}, fh)
        return path


class MainEntryTests(_InTempDir):
    def test_main_changes_to_script_folder(self):
        """從 System32 之類的 CWD 啟動，main() 也要先切到 main.py 所在資料夾才讀相對路徑。"""
        missing = os.path.join(self.tmp, "none.json")
        with contextlib.redirect_stderr(io.StringIO()):
            rc = entry.main(["-c", missing, "--ports", "nosuch=1"])   # 讀完設定就因 --ports 錯誤結束，不啟動任何東西
        self.assertEqual(rc, 2)
        self.assertTrue(os.path.samefile(os.getcwd(), os.path.dirname(os.path.abspath(entry.__file__))))


class SetupLoggingTests(_InTempDir):
    def test_no_console_handler_without_stdout(self):
        """服務模式 sys.stdout 是 None：不能掛 StreamHandler（StreamHandler(None) 會改寫 stderr，服務模式也是 None）。"""
        cfg = make_cfg(log_file=os.path.join(self.tmp, "t.log"))
        with mock.patch.object(sys, "stdout", None):
            entry.setup_logging(cfg)
        handlers = logging.getLogger("honeypot").handlers
        self.assertFalse([h for h in handlers if type(h) is logging.StreamHandler])
        self.assertTrue([h for h in handlers if isinstance(h, DailyFileHandler)])

    def test_console_handler_with_stdout(self):
        cfg = make_cfg(log_file=os.path.join(self.tmp, "t.log"))
        entry.setup_logging(cfg)
        self.assertTrue([h for h in logging.getLogger("honeypot").handlers if type(h) is logging.StreamHandler])


class _FakeNotifier:
    instances: list["_FakeNotifier"] = []

    def __init__(self, cfg):
        self.started = self.closed = False
        _FakeNotifier.instances.append(self)

    def start(self):
        self.started = True

    def close(self, timeout=30.0):
        self.closed = True


class CloseOnErrorTests(_InTempDir):
    def setUp(self):
        super().setUp()
        _FakeNotifier.instances = []
        for target, value in (("Notifier", _FakeNotifier), ("_run", mock.Mock(side_effect=RuntimeError("boom")))):
            patcher = mock.patch.object(entry, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        if sys.platform == "win32":
            self.addCleanup(signal.signal, signal.SIGBREAK, signal.getsignal(signal.SIGBREAK))

    def _assert_closed(self):
        self.assertEqual(len(_FakeNotifier.instances), 1)
        self.assertTrue(_FakeNotifier.instances[0].started)
        self.assertTrue(_FakeNotifier.instances[0].closed, "notifier.start() 之後丟例外卻沒 close()")

    def test_console_closes_notifier_when_run_raises(self):
        args = entry.parse_args(["-c", self._config_file()])
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
            entry.run_console(args)
        self._assert_closed()

    @unittest.skipUnless(sys.platform == "win32", "Windows 服務只在 Windows")
    def test_service_closes_notifier_when_run_raises(self):
        class FakeRunner:
            def __init__(self, name, body):
                self.body = body
                self.stop = threading.Event()
                self.shutting_down = False

            def set_running(self):
                pass

            def run(self):
                return self.body(self)

        args = entry.parse_args(["--service", "-c", self._config_file()])
        with mock.patch("honeypot.winservice.ServiceRunner", FakeRunner), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(RuntimeError):
            entry.run_as_service(args)
        self._assert_closed()


class BindFailureTests(_InTempDir):
    """部署主機上 25 / 587 / 8080 這類 port 可能被郵件服務、代理占走：那個服務要寄一封看得懂的通知，其他照跑。"""

    def test_busy_port_mails_reason_and_others_keep_running(self):
        quiet_logging()
        holder = open_socket(socket.SOCK_STREAM, LOCAL, 0)       # 模擬被別的程式占走的 port
        self.addCleanup(holder.close)
        busy = holder.getsockname()[1]
        cfg = make_cfg(log_file=os.path.join(self.tmp, "t.log"))
        cfg["services"] = {"smtp": svc_cfg(busy), "http_8080": svc_cfg(0)}
        notifier, cap = make_notifier(cfg)
        self.addCleanup(notifier.close)
        stop = threading.Event()
        stop.set()                                                 # 啟動完立刻走關機流程
        args = entry.parse_args(["-c", os.path.join(self.tmp, "none.json"), "--no-heartbeat"])
        self.assertEqual(entry._run(args, cfg, notifier, stop), 0)
        notifier.flush(5)

        messages = {ev.message: ev for ev, _ in cap.events}
        failed = messages[f"服務 smtp 無法監聽 port {busy}"]
        self.assertIn("錯誤", failed.details)
        self.assertIn("占用", failed.details["原因"])
        self.assertIn(f":{busy}", failed.details["原因"])          # 查法帶得出是哪個 port
        started = messages["蜜罐已啟動"]
        self.assertIn("http_8080:", started.details["監聽"])
        self.assertIn(f"smtp:{busy}", started.details["失敗"])

    def test_hint_for_each_known_error(self):
        self.assertIn("占用", bind_error_hint(OSError(errno.EADDRINUSE, "x"), "tcp", 25))
        denied = bind_error_hint(OSError(getattr(errno, "WSAEACCES", errno.EACCES), "x"), "udp", 53)
        self.assertIn(":53", denied)               # 10013 也可能是被別的行程獨占：先叫人查 PID
        self.assertIn("excludedportrange protocol=udp", denied)
        self.assertIn("interface", bind_error_hint(OSError(errno.EADDRNOTAVAIL, "x"), "tcp", 25))
        self.assertEqual(bind_error_hint(OSError(errno.ENOENT, "x"), "tcp", 25), "")


class LogAlertTests(unittest.TestCase):
    def test_log_alerts_become_system_mail(self):
        handler = DailyFileHandler(os.path.join(tempfile.gettempdir(), "x.log"), 1, 1)
        handler._alerts.append("今天的 log 已達 50 MB 上限")
        entry.log.addHandler(handler)
        self.addCleanup(entry.log.removeHandler, handler)
        notifier = mock.Mock()
        entry.check_log(notifier)
        entry.check_log(notifier)
        notifier.system.assert_called_once()
        self.assertIn("50 MB", notifier.system.call_args.kwargs["說明"])


class ListenerWatchTests(unittest.TestCase):
    def test_dead_listener_reported_once(self):
        """服務仍是 RUNNING、heartbeat 照寄：監聽執行緒死了不主動查就沒人知道。"""
        alive = mock.Mock(is_running=mock.Mock(return_value=True), port=80)
        alive.name = "http"
        gone = mock.Mock(is_running=mock.Mock(return_value=False), port=445)
        gone.name = "smb"
        notifier = mock.Mock()
        dead: set = set()
        with mock.patch.object(entry.log, "error"):
            entry.check_listeners([alive, gone], dead, notifier)
            entry.check_listeners([alive, gone], dead, notifier)
        notifier.system.assert_called_once()
        self.assertIn("smb", notifier.system.call_args.args[0])
        self.assertEqual(dead, {"smb"})


if __name__ == "__main__":
    unittest.main()
