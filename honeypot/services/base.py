"""服務基底：開 TCP / UDP 監聽、每條連線丟一條執行緒、把結果交給 Notifier。

TCP 子類實作 handle(client, addr) -> Event | None；UDP 子類（UdpService）實作 handle_datagram(data, addr)。
accept / recv 迴圈裡不做任何可能阻塞的事（解析、TLS 握手、寄信都不在這裡）。
"""

from __future__ import annotations

import errno
import logging
import re
import socket
import sys
import threading
import time
from typing import Any

from ..notify import Event, Notifier

log = logging.getLogger("honeypot")

HEX_BYTES = 32              # 事件的 head_hex 記前幾個 byte
END_LOOKBACK = 3            # recv_until 的結尾最長 4 byte（\r\n\r\n）：可能跨在上一塊的最後 3 個 byte
WARN_INTERVAL = 60.0        # 拒絕連線、accept 失敗這類警告，同一個服務幾秒最多寫一行（洪水時不能把 log 灌滿）

# 每條連線一條執行緒：記下這條連線的總截止時間，所有 recv 都先看它（逐次逾時擋不住每 9 秒送 1 byte 的滴水連線）
_conn = threading.local()
UDP_MAX_DATAGRAM = 65535    # recvfrom 的緩衝區。Windows 上緩衝區比 datagram 小會丟 WSAEMSGSIZE 並把整包丟掉


def open_socket(kind: int, interface: str, port: int) -> socket.socket:
    """建一個已綁好的 socket（SOCK_STREAM 會順便 listen）。綁不到就先關掉 socket 再把 OSError 丟出去。

    Windows 的 SO_REUSEADDR 會讓兩個程式同時綁同一個 port 都「成功」，
    真正的服務在用時我們收不到任何連線還以為沒事。改用獨占（SO_EXCLUSIVEADDRUSE）。
    這條規則只寫在這裡：服務啟動與安裝精靈的試綁都走這個函式。
    """
    sock = socket.socket(socket.AF_INET, kind)
    if sys.platform == "win32":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((interface, port))
        if kind == socket.SOCK_STREAM:
            sock.listen(16)
    except OSError:
        sock.close()
        raise
    return sock


def bind_error_hint(exc: OSError, proto: str, port: int) -> str:
    """綁不到 port 的白話原因與查法；認不得的錯誤回空字串（原始錯誤訊息照樣附上）。

    Windows 的錯誤字串是「一次只能用一個通訊端位址 (通訊協定/網路位址/連接埠)」這類，看不出該查什麼。
    """
    code = exc.errno
    if code == errno.EADDRINUSE:
        return f"port 已被其他程式占用，用 netstat -ano -p {proto} | findstr :{port} 查 PID"
    if code in (errno.EACCES, getattr(errno, "WSAEACCES", errno.EACCES)):
        # Windows 上被別的行程獨占（http.sys、其他帳號跑的服務）也會回 10013，不一定是保留區段
        return (f"port 被別的程式獨占或被系統保留（Hyper-V / WSL）：先用 netstat -ano -p {proto} | findstr :{port} 查 PID，"
                f"查不到再看 netsh int ipv4 show excludedportrange protocol={proto}")
    if code == errno.EADDRNOTAVAIL:
        return "interface 不是這台機器的 IPv4 位址，檢查 config.json 的 interface"
    return ""


def first_packet_details(data: bytes) -> dict[str, Any]:
    """「收第一包就記錄」的服務共用的 details：長度與前 HEX_BYTES 個 byte 的 hex。回新的 dict，呼叫端可再加減欄位。"""
    return {"bytes": len(data), "head_hex": data[:HEX_BYTES].hex(" ")}


def recv_some(client: socket.socket, size: int = 4096) -> bytes:
    """收一次；這條連線的總時限（Service.connection_deadline）到了就丟 socket.timeout。服務收資料一律走這裡。"""
    deadline = getattr(_conn, "deadline", None)
    if deadline is not None:
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("連線總時限已到")
        current = client.gettimeout()
        if current is None or current > left:
            client.settimeout(left)
    return client.recv(size)


def recv_first(client: socket.socket) -> bytes:
    """收第一包；等到逾時就當作沒送（回 b""）。"""
    try:
        return recv_some(client)
    except socket.timeout:
        return b""


def recv_more(client: socket.socket) -> bytes:
    """手上已經有資料之後的續收：逾時、被重設都當成對方送完了（回 b""），已收到的照樣拿去記。

    只有第一次收可以丟例外（由 _serve 記成連線錯誤）；之後的失敗一律走這裡，各服務不要自己再接一次。
    """
    try:
        return recv_some(client)
    except OSError:
        return b""


class ByteReader:
    """帶界線檢查的位元組讀取器：讀超過就丟 ValueError，解析器統一接住後回 None。

    切片 data[pos:pos + n] 遇到截斷不會丟例外、只會靜默回短資料，解析器就會把半截封包當成合法值記下來；
    所有攻擊者餵進來的協定（TLS、DNS、SNMP）都用這個讀。
    """

    def __init__(self, data: bytes, start: int = 0, end: int | None = None):
        self.data = data
        self.pos = start
        self.end = len(data) if end is None else end

    def remaining(self) -> int:
        return self.end - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or self.pos + n > self.end:
            raise ValueError("短封包")
        chunk = self.data[self.pos:self.pos + n]
        self.pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def sub(self, n: int) -> "ByteReader":
        """切出一段長度 n 的子讀取器，父讀取器跳過那段。"""
        start = self.pos
        self.take(n)
        return ByteReader(self.data, start, start + n)


class Service:
    name = "base"
    proto = "tcp"              # 安裝精靈顯示用；UDP / TCP 由類別決定
    sock_type = socket.SOCK_STREAM
    client_timeout = 10.0      # 單一連線最多等幾秒沒資料就放棄
    connection_deadline = 15.0 # 單一連線從頭到尾最多幾秒，不管對方送得多慢
    max_clients = 256          # 同時處理中的連線上限；超過的連上就斷，免得執行緒開到資源耗盡、整個監聽死掉
    accept_timeout = 1.0       # accept / recvfrom 每秒醒一次檢查 stop 旗標

    def __init__(self, cfg: dict[str, Any], notifier: Notifier, name: str | None = None):
        self.cfg = cfg
        self.notifier = notifier
        if name:
            self.name = name          # 同一個類別跑在不同 port（http / winrm）時用名稱區分
        self.interface: str = cfg.get("interface", "0.0.0.0")
        self.port: int = int(cfg.get("port", 0))
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._slots = threading.BoundedSemaphore(self.max_clients)
        self._warned_at = float("-inf")
        self._suppressed = 0       # 上次寫警告之後又壓下來幾次

    # ---- 生命週期 ----

    def start(self) -> None:
        """綁 port 並開始收。綁不到就丟 OSError，由呼叫端決定要不要通知。"""
        sock = open_socket(self.sock_type, self.interface, self.port)
        self.port = sock.getsockname()[1]   # port 設 0 時拿到實際分配的
        sock.settimeout(self.accept_timeout)
        self._sock = sock
        self._stop.clear()
        self._thread = threading.Thread(target=self._run_loop, name=f"{self.name}-listen", daemon=True)
        self._thread.start()
        log.info("[%s] 監聽 %s%s:%d", self.name, "UDP " if self.proto == "udp" else "", self.interface, self.port)

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=self.accept_timeout * 3)
            self._thread = None
        log.info("[%s] 已停止", self.name)

    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # ---- 連線處理 ----

    def _run_loop(self) -> None:
        """監聽執行緒的本體：TCP 是 accept 迴圈，UdpService 覆寫成 recvfrom 迴圈。"""
        sock = self._sock   # 綁成區域變數：stop() 會把 self._sock 設回 None，不要在迴圈裡讀它
        assert sock is not None
        while not self._stop.is_set():
            try:
                client, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set():
                    break
                # 資源暫時用盡（WSAENOBUFS 之類）：記一行、歇一拍再收。break 的話這個 port 就無聲地永久停聽
                self._warn(f"accept 失敗：{exc}")
                self._stop.wait(self.accept_timeout)
                continue
            if not self._slots.acquire(blocking=False):
                self._close(client)
                self._warn(f"同時連線已達上限 {self.max_clients}，新連線直接斷開")
                continue
            client.settimeout(self.client_timeout)
            try:
                threading.Thread(
                    target=self._serve_slot, args=(client, addr),
                    name=f"{self.name}-{addr[0]}", daemon=True,
                ).start()
            except RuntimeError as exc:        # 開不了執行緒：放掉這條，監聽照跑
                self._slots.release()
                self._close(client)
                self._warn(f"開不了處理連線的執行緒：{exc}")
                self._stop.wait(self.accept_timeout)

    def _warn(self, message: str) -> None:
        """同一個服務 WARN_INTERVAL 秒內只寫一行，其餘累計到下一行一起報。"""
        now = time.monotonic()
        if now - self._warned_at < WARN_INTERVAL:
            self._suppressed += 1
            return
        extra = f"（前 {WARN_INTERVAL:.0f} 秒內另有 {self._suppressed} 次沒寫出）" if self._suppressed else ""
        log.warning("[%s] %s%s", self.name, message, extra)
        self._warned_at, self._suppressed = now, 0

    @staticmethod
    def _close(client: socket.socket) -> None:
        try:
            client.close()
        except OSError:
            pass

    def _serve_slot(self, client: socket.socket, addr: tuple[str, int]) -> None:
        """處理連線的執行緒本體：設好這條連線的總截止時間，做完一定還回名額。"""
        _conn.deadline = time.monotonic() + self.connection_deadline
        try:
            self._serve(client, addr)
        finally:
            _conn.deadline = None
            self._slots.release()

    def _serve(self, client: socket.socket, addr: tuple[str, int]) -> None:
        event: Event | None = None
        try:
            event = self.handle(client, addr)
        except (socket.timeout, ConnectionError, OSError) as exc:
            event = self.event(addr, f"連線 {self.name} port {self.port}（{exc.__class__.__name__}）")
        except Exception as exc:  # noqa: BLE001  協定解析炸掉也要留下紀錄
            log.exception("[%s] 處理 %s:%d 時發生錯誤", self.name, addr[0], addr[1])
            event = self.event(addr, f"連線 {self.name} port {self.port}（處理錯誤：{exc}）")
        finally:
            self._close(client)
        if event is not None:
            self.notifier.emit(event)

    def handle(self, client: socket.socket, addr: tuple[str, int]) -> Event | None:
        """子類實作：與對方互動並回傳事件。回 None 表示不記錄。"""
        raise NotImplementedError

    def event(self, addr: tuple[str, int], message: str, **details: Any) -> Event:
        details.setdefault("port", self.port)
        return Event(
            service=self.name, message=message,
            source_ip=addr[0], source_port=addr[1], details=details,
        )

    def no_data_event(self, addr: tuple[str, int]) -> Event:
        """對方連上但一個 byte 都沒送（或等到逾時）：各服務共用同一句話。"""
        return self.event(addr, f"連線 {self.name} port {self.port} 但沒送資料")

    @staticmethod
    def recv_until(client: socket.socket, end: re.Pattern[bytes], limit: int) -> bytes:
        """收到符合 end 的結尾、或滿 limit bytes、或對方關閉為止。

        已經收到一些、之後逾時或被重設：回傳收到的部分（沒照規矩結尾的請求也要記下內容）；
        一個 byte 都沒收到就照樣丟出例外，由 _serve 記成逾時。
        """
        buf = b""
        while len(buf) < limit:
            chunk = recv_more(client) if buf else recv_some(client)
            if not chunk:
                break
            # 只從新收到的那段往前退 END_LOOKBACK 個 byte 找：每次都重掃整個 buf 的話，
            # 1 byte 1 byte 慢送 64 KiB 的標頭就讓一條連線吃掉快一顆核心
            start = max(0, len(buf) - END_LOOKBACK)
            buf += chunk
            if end.search(buf, start):
                break
        return buf


class UdpService(Service):
    """UDP 版：沒有連線，每個 datagram 就是一個事件。子類實作 handle_datagram(data, addr)。"""

    proto = "udp"
    sock_type = socket.SOCK_DGRAM

    def _run_loop(self) -> None:
        sock = self._sock
        assert sock is not None
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(UDP_MAX_DATAGRAM)
            except socket.timeout:
                continue
            except OSError as exc:
                if self._stop.is_set():
                    break
                # 這個 socket 從不 sendto，不會有 ICMP 造成的 ConnectionResetError；會走到這裡的是真的出事
                # （例如洪水下的 WSAENOBUFS）。記一行、歇一拍再收：不無聲空轉，也不讓監聽就此死掉。
                self._warn(f"recvfrom 失敗：{exc}，{self.accept_timeout:.0f} 秒後重試")
                self._stop.wait(self.accept_timeout)
                continue
            try:
                event = self.handle_datagram(data, addr)
            except Exception as exc:  # noqa: BLE001
                log.exception("[%s] 處理 %s:%d 的封包時發生錯誤", self.name, addr[0], addr[1])
                event = self.event(addr, f"UDP {self.name} port {self.port}（處理錯誤：{exc}）")
            if event is not None:
                self.notifier.emit(event)

    def handle_datagram(self, data: bytes, addr: tuple[str, int]) -> Event | None:
        raise NotImplementedError

    def event(self, addr: tuple[str, int], message: str, **details: Any) -> Event:
        # UDP 沒有握手、來源 IP 可以偽造：冷卻改以服務為鍵，整個 port 在冷卻期內只寄一封，
        # 偽造來源的洪水就灌不爆信箱（每個封包照樣寫 log）
        ev = super().event(addr, message, **details)
        ev.cooldown_key = f"udp:{self.name}"
        return ev

    def handle(self, client: socket.socket, addr: tuple[str, int]) -> Event | None:
        raise NotImplementedError("UDP 服務沒有連線")
