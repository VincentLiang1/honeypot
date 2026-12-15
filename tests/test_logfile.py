import datetime as dt
import json
import logging
import os
import tempfile
import unittest

from honeypot.config import ConfigError, load_config
from honeypot.logfile import DailyFileHandler, daily_path


def _record(when: dt.datetime, msg: str) -> logging.LogRecord:
    rec = logging.LogRecord("honeypot", logging.WARNING, __file__, 0, msg, None, None)
    rec.created = when.timestamp()
    return rec


class DailyFileHandlerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)   # 先登記的後執行：handler 關檔之後才刪資料夾（Windows 刪不掉開著的檔）
        self.tmp = tmp.name
        self.log_file = os.path.join(self.tmp, "honeypot.log")

    def _handler(self, keep_days=1827, daily_max_mb=50):
        h = DailyFileHandler(self.log_file, keep_days, daily_max_mb)
        h.setFormatter(logging.Formatter("%(message)s"))
        self.addCleanup(h.close)
        return h

    def _read(self, day):
        with open(daily_path(self.log_file, day), encoding="utf-8") as fh:
            return fh.read()

    def test_cap_reached_raises_one_alert(self):
        """寫滿上限後到午夜前的事件只寫 log 的都消失：只在 log 裡寫一行 WARNING 沒人會看到。"""
        h = self._handler(daily_max_mb=0.001)                       # 約 1 KB
        for i in range(50):
            h.emit(_record(dt.datetime(2026, 11, 3, 12), "x" * 100))
        alerts = h.take_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("上限", alerts[0])
        self.assertEqual(h.take_alerts(), [])                        # 取走就沒了，不會每秒寄一封
        self.assertIn("0.001 MB", self._read(dt.date(2026, 11, 3)))  # 不是「0 MB」

    def test_unopenable_file_alerts_once_a_day(self):
        """當天的檔被唯讀或被別的程式鎖住：服務照跑、信照寄，log 卻是空的，沒有任何提示。"""
        blocker = daily_path(self.log_file, dt.date.today())
        os.makedirs(blocker)                                         # 同名資料夾：open 一定失敗
        h = self._handler()
        h.handleError = lambda record: None
        h.prime()
        h.emit(_record(dt.datetime.now(), "x"))
        alerts = h.take_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn("寫不進 log", alerts[0])

    def test_bootstrap_handler_does_not_purge(self):
        """讀設定前的臨時 handler 只知道預設的 1827 天：清檔的話會刪掉設定要留更久的檔。"""
        old = os.path.join(self.tmp, "honeypot-2000-01-01.log")
        open(old, "w").close()
        h = DailyFileHandler(self.log_file, 1827, 50, purge=False)
        self.addCleanup(h.close)
        h.prime()
        self.assertTrue(os.path.exists(old))

    def test_huge_keep_days_does_not_lose_records(self):
        h = self._handler(keep_days=10**6)
        h.handleError = lambda record: self.fail("清檔溢位讓這筆 log 遺失")
        h.emit(_record(dt.datetime(2026, 11, 3, 12), "還在"))
        self.assertIn("還在", self._read(dt.date(2026, 11, 3)))

    def test_traceback_lines_use_crlf(self):
        h = self._handler()
        h.emit(_record(dt.datetime(2026, 11, 3, 12), "第一行\n第二行"))
        with open(daily_path(self.log_file, dt.date(2026, 11, 3)), "rb") as fh:
            self.assertIn(f"第一行{os.linesep}第二行".encode("utf-8"), fh.read())   # 舊版記事本只認 CRLF

    def test_daily_path_keeps_extension_last(self):
        self.assertEqual(daily_path("logs/honeypot.log", dt.date(2026, 11, 3)),
                         "logs/honeypot-2026-11-03.log")

    def test_one_file_per_day(self):
        h = self._handler()
        h.emit(_record(dt.datetime(2026, 11, 3, 23, 59), "前一天"))
        h.emit(_record(dt.datetime(2026, 11, 4, 0, 1), "隔天"))
        self.assertIn("前一天", self._read(dt.date(2026, 11, 3)))
        self.assertNotIn("隔天", self._read(dt.date(2026, 11, 3)))
        self.assertIn("隔天", self._read(dt.date(2026, 11, 4)))
        self.assertFalse(os.path.exists(self.log_file))   # 不再有不帶日期的檔

    def test_old_files_purged_by_name_date(self):
        def touch(name):
            open(os.path.join(self.tmp, name), "w").close()
        touch("honeypot-2026-10-31.log")   # 第 4 天前：刪
        touch("honeypot-2026-11-01.log")   # keep_days=3：11-01、11-02、11-03 留
        touch("honeypot.log")               # 舊版檔名：不動
        touch("honeypot.log.1")
        touch("other-2020-01-01.log")       # 別人的檔：不動
        self._handler(keep_days=3).emit(_record(dt.datetime(2026, 11, 3, 12), "x"))
        self.assertEqual(sorted(os.listdir(self.tmp)), [
            "honeypot-2026-11-01.log", "honeypot-2026-11-03.log",
            "honeypot.log", "honeypot.log.1", "other-2020-01-01.log",
        ])

    def test_daily_cap_stops_writing_until_midnight(self):
        h = self._handler(daily_max_mb=0.001)   # 約 1 KB
        day = dt.datetime(2026, 11, 3, 10)
        for i in range(100):
            h.emit(_record(day, f"line {i:03d} " + "x" * 40))
        text = self._read(day.date())
        self.assertLess(len(text.encode("utf-8")), 1100)
        self.assertEqual(text.count("上限"), 1)
        self.assertNotIn("line 099", text)
        h.emit(_record(dt.datetime(2026, 11, 4, 0, 0, 1), "隔天恢復"))
        self.assertIn("隔天恢復", self._read(dt.date(2026, 11, 4)))

    def test_cap_survives_restart(self):
        day = dt.datetime(2026, 11, 3, 10)
        with open(daily_path(self.log_file, day.date()), "wb") as fh:
            fh.write(b"x" * 2000)
        self._handler(daily_max_mb=0.001).emit(_record(day, "重開後"))
        # 一個 byte 都不能再寫：連「已達上限」那行也不能再補（否則每次重啟都多寫一點）
        with open(daily_path(self.log_file, day.date()), "rb") as fh:
            self.assertEqual(fh.read(), b"x" * 2000)


    def test_purge_ignores_suffixed_backups(self):
        """檔名開頭像 log、後面多了東西的（手動備份）不是我們的 log，再舊都不刪。"""
        for name in ("honeypot-2020-01-01.log.bak", "honeypot-2020-01-01.logx"):
            open(os.path.join(self.tmp, name), "w").close()
        self._handler(keep_days=3).emit(_record(dt.datetime(2026, 11, 3, 12), "x"))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "honeypot-2020-01-01.log.bak")))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "honeypot-2020-01-01.logx")))


class LogRotateConfigTests(unittest.TestCase):
    def _load(self, data):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "c.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(data, fh)
            return load_config(path)

    def test_defaults_five_years_50mb(self):
        rotate = self._load({})["log_rotate"]
        self.assertEqual(rotate["keep_days"], 1827)
        self.assertEqual(rotate["daily_max_mb"], 50)

    def test_old_keys_from_previous_version_are_tolerated(self):
        cfg = self._load({"log_rotate": {"max_mb": 10, "backups": 5}})
        self.assertEqual(cfg["log_rotate"]["keep_days"], 1827)

    def test_bad_values_rejected(self):
        for bad in ({"keep_days": 0}, {"keep_days": "30"}, {"daily_max_mb": 0}, {"daily_max_mb": True}):
            with self.subTest(bad=bad), self.assertRaises(ConfigError):
                self._load({"log_rotate": bad})


if __name__ == "__main__":
    unittest.main()
