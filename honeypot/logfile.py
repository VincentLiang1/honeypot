"""一天一個 log 檔，保留固定天數，單日有大小上限。

log_file 設 "honeypot.log" 時，實際寫的是 honeypot-2026-11-03.log 這種檔名：
副檔名留在最後，檔案總管雙擊就能用記事本開。

為什麼不用標準庫的 TimedRotatingFileHandler：
- 它沒有單日大小上限。離線的 DMZ 機器沒人顧磁碟，被大量掃描的那天不能把磁碟寫滿。
- 它換日時要 rename 正在用的檔案，Windows 上只要有別的程式開著那個檔案就會失敗。
  直接寫到帶日期的檔名就不必 rename。

清理依檔名裡的日期判斷，不看修改時間（複製、備份還原都會改到修改時間）。

寫滿上限、開不了檔這兩件事不能只寫在 log 裡（寫不進去，或寫了也沒人看）：handler 只記下來，
由主迴圈用 take_alerts() 取走、寄系統通知。handler 不直接呼叫 Notifier：emit 在 logging 的鎖裡、
任何執行緒上跑，而且建立 handler 時 Notifier 還不存在。
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import re
from typing import BinaryIO


def daily_path(log_file: str, day: dt.date) -> str:
    """honeypot.log + 2026-11-03 → honeypot-2026-11-03.log"""
    stem, ext = os.path.splitext(log_file)
    return f"{stem}-{day.isoformat()}{ext}"


class DailyFileHandler(logging.Handler):
    def __init__(self, log_file: str, keep_days: int, daily_max_mb: float, purge: bool = True) -> None:
        """purge=False：讀設定之前的臨時 handler 不清舊檔（它只知道預設的保留天數，會刪掉設定要留的檔）。"""
        super().__init__()
        self.log_file = log_file
        self.keep_days = keep_days
        self.purge = purge
        self.max_mb = daily_max_mb
        self.max_bytes = int(daily_max_mb * 1024 * 1024)
        self._day: dt.date | None = None
        self._fh: BinaryIO | None = None
        self._size = 0
        self._full = False
        self._alerts: list[str] = []
        self._error_day: dt.date | None = None
        folder = os.path.dirname(log_file)
        if folder:
            os.makedirs(folder, exist_ok=True)

    def prime(self) -> None:
        """啟動時先開當天的檔：開不了就記成警示（服務模式沒有 stderr，不然要等到第一筆 log 才無聲失敗）。"""
        self.acquire()
        try:
            self._open(dt.date.today())
        except Exception as exc:  # noqa: BLE001
            self._note_error(dt.date.today(), exc)
        finally:
            self.release()

    def take_alerts(self) -> list[str]:
        """取走還沒通知的警示（寫滿上限、開不了檔），每種一天最多一則。"""
        self.acquire()
        try:
            alerts, self._alerts = self._alerts, []
            return alerts
        finally:
            self.release()

    def _note_error(self, day: dt.date, exc: BaseException) -> None:
        if self._error_day != day:
            self._error_day = day
            self._alerts.append(f"寫不進 log 檔 {daily_path(self.log_file, day)}：{exc}")

    def emit(self, record: logging.LogRecord) -> None:
        day = dt.date.fromtimestamp(record.created)
        try:
            if day != self._day or self._fh is None:
                self._open(day)
            if self._full:
                return
            text = self.format(record).replace("\r\n", "\n").replace("\n", os.linesep)   # traceback 內部是 \n
            data = (text + os.linesep).encode("utf-8", errors="replace")
            if self._size + len(data) > self.max_bytes:
                # 之後到午夜前的紀錄都丟掉；寄信不受影響（走 Notifier，不經過這裡）
                self._full = True
                notice = f"今天的 log 已達 {self.max_mb:g} MB 上限，到午夜前不再寫入"
                self._alerts.append(f"{notice}（{daily_path(self.log_file, day)}）；被大量掃描或有人刻意灌爆，"
                                    "冷卻期內與白名單的事件這段時間不會留下紀錄")
                data = (
                    f"[{dt.datetime.fromtimestamp(record.created):%Y-%m-%d %H:%M:%S}] [WARNING] {notice}"
                    + os.linesep
                ).encode("utf-8")
            assert self._fh is not None
            self._fh.write(data)
            self._fh.flush()
            self._size += len(data)
        except Exception as exc:
            self._note_error(day, exc)
            self.handleError(record)

    def _open(self, day: dt.date) -> None:
        self._close_file()
        self._day = day                              # 開不了也記下日期；_fh 是 None，下一筆會再試
        path = daily_path(self.log_file, day)
        self._fh = open(path, "ab")
        self._size = self._fh.tell()
        self._full = self._size >= self.max_bytes   # 當天重開時已經滿了就維持不寫
        if self.purge:
            self._purge(day)

    def _purge(self, today: dt.date) -> None:
        """刪掉 keep_days 天以前的檔案（含今天共保留 keep_days 天）。"""
        try:
            oldest = today - dt.timedelta(days=self.keep_days - 1)
        except OverflowError:
            return                                   # keep_days 大到超過西元 1 年：等於全部留著
        folder = os.path.dirname(self.log_file) or "."
        stem, ext = os.path.splitext(os.path.basename(self.log_file))
        pattern = re.compile(re.escape(stem) + r"-(\d{4}-\d{2}-\d{2})" + re.escape(ext) + r"\Z")
        for name in os.listdir(folder):
            match = pattern.match(name)
            if not match:
                continue
            try:
                if dt.date.fromisoformat(match.group(1)) < oldest:
                    os.remove(os.path.join(folder, name))
            except (ValueError, OSError):
                continue   # 日期不合法或檔案被佔用：下次換日再試

    def _close_file(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def close(self) -> None:
        self.acquire()
        try:
            self._close_file()
        finally:
            self.release()
        super().close()
