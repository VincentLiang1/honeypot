import logging
import socket
import ssl
import struct
import threading
import time
import unittest
from unittest import mock

from honeypot.services import GenericService, HttpService, MssqlService, TlsProbeService
from honeypot.services.http import parse_request
from honeypot.services.tls import parse_client_hello
from tests.helpers import LOCAL, drain, make_cfg, make_notifier, quiet_logging, svc_cfg


class ParseTests(unittest.TestCase):
    def test_parse_request(self):
        info = parse_request(b"GET /a?b=1 HTTP/1.1\r\nHost: h\r\nUser-Agent: ua\r\n\r\n")
        self.assertEqual(info["method"], "GET")
        self.assertEqual(info["path"], "/a?b=1")
        self.assertEqual(info["headers"]["user-agent"], "ua")

    def test_header_names_any_case(self):
        """urllib 送 User-agent、reqwest / undici 全小寫：大小寫不同就記成 user_agent='-'。"""
        for raw in (b"GET / HTTP/1.1\r\nuser-agent: reqwest/0.12\r\nhost: h\r\n\r\n",
                    b"GET / HTTP/1.1\r\nUser-agent: Python-urllib/3.13\r\nHOST: h\r\n\r\n"):
            headers = parse_request(raw)["headers"]
            self.assertNotEqual(headers.get("user-agent", "-"), "-", raw)
            self.assertEqual(headers.get("host"), "h", raw)

    def test_parse_garbage(self):
        info = parse_request(b"\x16\x03\x01junk")
        self.assertEqual(info["method"], "?")


class HttpServiceTests(unittest.TestCase):
    def setUp(self):
        quiet_logging()
        self.notifier, self.cap = make_notifier(make_cfg())
        self.svc = HttpService(svc_cfg(), self.notifier, {"status": 200, "body": "<h1>hi</h1>", "server_header": "X"})
        self.svc.start()

    def tearDown(self):
        self.svc.stop()
        self.notifier.close()

    def test_request_gets_page_and_one_event(self):
        with socket.create_connection((LOCAL, self.svc.port), timeout=5) as s:
            s.sendall(b"GET /probe HTTP/1.1\r\nHost: x\r\nUser-Agent: scanner/1\r\n\r\n")
            resp = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
        self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK"))
        self.assertIn(b"Server: X", resp)
        self.assertTrue(resp.endswith(b"<h1>hi</h1>"))
        self.cap.wait_events(1)
        self.assertEqual(len(self.cap.events), 1)
        ev, _ = self.cap.events[0]
        self.assertEqual(ev.service, "http")
        self.assertEqual(ev.details["path"], "/probe")
        self.assertEqual(ev.details["user_agent"], "scanner/1")

    def test_connect_without_data_still_logged(self):
        self.svc.client_timeout = 0.5
        with socket.create_connection((LOCAL, self.svc.port), timeout=5):
            pass
        self.cap.wait_events(1)
        self.assertEqual(len(self.cap.events), 1)
        self.assertIn("沒送資料", self.cap.events[0][0].message)

    def test_second_bind_same_port_fails(self):
        other = HttpService(svc_cfg(self.svc.port), self.notifier, {})
        with self.assertRaises(OSError):
            other.start()


class MssqlServiceTests(unittest.TestCase):
    def setUp(self):
        quiet_logging()
        self.notifier, self.cap = make_notifier(make_cfg())
        self.svc = MssqlService(svc_cfg(), self.notifier)
        self.svc.start()

    def tearDown(self):
        self.svc.stop()
        self.notifier.close()

    def test_prelogin_recognised(self):
        prelogin = bytes([0x12, 0x01, 0x00, 0x2F, 0x00, 0x00, 0x01, 0x00]) + b"\x00" * 39
        with socket.create_connection((LOCAL, self.svc.port), timeout=5) as s:
            s.sendall(prelogin)
            drain(s)
        self.cap.wait_events(1)
        self.assertEqual(len(self.cap.events), 1)
        ev, _ = self.cap.events[0]
        self.assertEqual(ev.details["tds_type"], "Pre-Login")
        self.assertEqual(ev.details["tds_length"], 0x2F)

    def test_non_tds_data(self):
        with socket.create_connection((LOCAL, self.svc.port), timeout=5) as s:
            s.sendall(b"hello")
            drain(s)
        self.cap.wait_events(1)
        self.assertIn("非 TDS", self.cap.events[0][0].message)


def _client_hello(sni: str | None = "evil.example", tls13: bool = True, more_names: tuple[str, ...] = ()) -> bytes:
    """手工組一個 ClientHello，確定性、不靠 ssl 模組。more_names 接在 sni 後面（同一個 server_name 擴充）。"""
    exts = b""
    if sni is not None:
        entry = b""
        for n in (sni, *more_names):
            name = n.encode("idna")
            entry += b"\x00" + len(name).to_bytes(2, "big") + name
        payload = len(entry).to_bytes(2, "big") + entry
        exts += b"\x00\x00" + len(payload).to_bytes(2, "big") + payload
    if tls13:
        payload = b"\x04\x03\x04\x03\x03"
        exts += b"\x00\x2b" + len(payload).to_bytes(2, "big") + payload
    hello = (
        b"\x03\x03" + bytes(32)          # version + random
        + b"\x00"                        # session id
        + b"\x00\x04\x13\x01\xc0\x2f"    # 兩個 cipher
        + b"\x01\x00"                    # compression
        + len(exts).to_bytes(2, "big") + exts
    )
    hs = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + len(hs).to_bytes(2, "big") + hs


class ClientHelloParseTests(unittest.TestCase):
    def test_sni_and_versions(self):
        info = parse_client_hello(_client_hello())
        self.assertEqual(info["sni"], "evil.example")
        self.assertEqual(info["versions"], ["TLS 1.3", "TLS 1.2"])
        self.assertEqual(info["cipher_count"], 2)
        self.assertEqual(info["hello_version"], "TLS 1.2")
        self.assertEqual(info["record_version"], "TLS 1.0")

    def test_first_sni_wins(self):
        """server_name 列了多個名稱時記第一個（client 實際要連的那個），不被後面塞的蓋掉。"""
        info = parse_client_hello(_client_hello(sni="real.example", more_names=("decoy.example",)))
        self.assertEqual(info["sni"], "real.example")

    def test_without_extensions(self):
        info = parse_client_hello(_client_hello(sni=None, tls13=False))
        self.assertNotIn("sni", info)
        self.assertNotIn("versions", info)

    def test_real_ssl_module_client_hello(self):
        """用標準庫 ssl 產生真正的 ClientHello（memory BIO，不需要對方），確認解析得到 SNI。"""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        obj = ctx.wrap_bio(incoming, outgoing, server_side=False, server_hostname="probe.example")
        with self.assertRaises(ssl.SSLWantReadError):
            obj.do_handshake()
        info = parse_client_hello(outgoing.read())
        self.assertEqual(info["sni"], "probe.example")
        self.assertIn("TLS 1.3", info["versions"])

    def test_truncated_and_garbage(self):
        data = _client_hello()
        for cut in (3, 5, 9, 20, 40, 48):      # 切在 header、random、session id、cipher 裡
            self.assertIsNone(parse_client_hello(data[:cut]), msg=f"cut={cut}")
        # 切在 extensions 裡：前面的欄位照樣回報，只是尾端的 supported_versions 不見了
        partial = parse_client_hello(data[:len(data) - 3])
        self.assertIsNotNone(partial)
        self.assertEqual(partial["sni"], "evil.example")
        self.assertNotIn("versions", partial)
        self.assertIsNone(parse_client_hello(b"GET / HTTP/1.1"))
        self.assertIsNone(parse_client_hello(b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00"))  # ServerHello 型別

    def test_wrong_length_fields_do_not_raise(self):
        data = bytearray(_client_hello())
        data[3:5] = b"\xff\xff"      # record 長度亂寫，後面照樣能解
        self.assertIsNotNone(parse_client_hello(bytes(data)))
        data[43] = 0xFF              # session id 長度亂寫
        self.assertIsNone(parse_client_hello(bytes(data)))


class TlsProbeServiceTests(unittest.TestCase):
    def setUp(self):
        quiet_logging()
        self.notifier, self.cap = make_notifier(make_cfg())
        self.svc = TlsProbeService(svc_cfg(), self.notifier)
        self.svc.start()

    def tearDown(self):
        self.svc.stop()
        self.notifier.close()

    def _send(self, data: bytes) -> None:
        with socket.create_connection((LOCAL, self.svc.port), timeout=5) as s:
            s.sendall(data)
            drain(s)
        self.cap.wait_events(1)
        self.assertEqual(len(self.cap.events), 1)

    def test_reset_mid_record_still_parses_what_arrived(self):
        """record 長度說還有下文、對方卻送 RST：已收到的 ClientHello 照樣解析，不是只記 ConnectionResetError。"""
        data = bytearray(_client_hello())
        data[3:5] = b"\x3f\xff"                                     # 宣稱 16 KiB，實際沒送那麼多
        s = socket.create_connection((LOCAL, self.svc.port), timeout=5)
        s.sendall(bytes(data))
        time.sleep(0.3)                                             # 讓 server 先收到這一段
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
        s.close()                                                   # linger 0：送 RST
        self.cap.wait_events(1)
        ev, _ = self.cap.events[0]
        self.assertEqual(ev.details.get("sni"), "evil.example", ev.message)

    def test_client_hello_records_sni_without_handshake(self):
        self._send(_client_hello())
        ev, _ = self.cap.events[0]
        self.assertEqual(ev.service, "https")
        self.assertIn("SNI=evil.example", ev.message)
        self.assertEqual(ev.details["sni"], "evil.example")
        self.assertNotIn("head_hex", ev.details)

    def test_real_tls_client_is_logged(self):
        """真的 TLS client 來連：握手會失敗（我們不回應），但事件已經記下。"""
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((LOCAL, self.svc.port), timeout=5) as raw:
            with self.assertRaises((ssl.SSLError, OSError)):
                with ctx.wrap_socket(raw, server_hostname="scanner.example"):
                    pass
        self.cap.wait_events(1)
        self.assertEqual(self.cap.events[0][0].details["sni"], "scanner.example")

    def test_plaintext_http_to_tls_port(self):
        self._send(b"GET /admin HTTP/1.0\r\n\r\n")
        ev, _ = self.cap.events[0]
        self.assertIn("明文 HTTP", ev.message)
        self.assertEqual(ev.details["request_line"], "GET /admin HTTP/1.0")

    def test_garbage(self):
        self._send(b"\x00\x01\x02hello")
        self.assertIn("非 TLS", self.cap.events[0][0].message)

    def test_sslv2_hello(self):
        self._send(b"\x80\x2e\x01\x00\x02" + bytes(44))
        self.assertIn("SSLv2", self.cap.events[0][0].message)

    def test_connect_without_data(self):
        self.svc.client_timeout = 0.5
        with socket.create_connection((LOCAL, self.svc.port), timeout=5):
            pass
        self.cap.wait_events(1)
        self.assertIn("沒送資料", self.cap.events[0][0].message)


class _ExplodingService(HttpService):
    """協定解析器丟例外的情境：handle 一律炸掉。"""

    def handle(self, client, addr):
        client.recv(10)
        raise ValueError("解析器 bug")


class ServeErrorTests(unittest.TestCase):
    def setUp(self):
        quiet_logging()
        self.notifier, self.cap = make_notifier(make_cfg())
        self.svc = _ExplodingService(svc_cfg(), self.notifier, {"status": 200, "body": "", "server_header": "X"})
        self.svc.start()
        self.addCleanup(self.notifier.close)
        self.addCleanup(self.svc.stop)

    def test_parser_exception_still_logged(self):
        """解析器炸掉的那條連線最可疑，一定要留下一個事件（而且只有一個）。"""
        logging.disable(logging.CRITICAL)            # base 會 log.exception，測試輸出不要被 traceback 洗版
        self.addCleanup(logging.disable, logging.NOTSET)
        with socket.create_connection((LOCAL, self.svc.port), timeout=5) as s:
            s.sendall(b"\x00weird")
            drain(s)
        self.cap.wait_events(1)
        self.notifier.flush(5)
        self.assertEqual(len(self.cap.events), 1)
        self.assertIn("處理錯誤", self.cap.events[0][0].message)


class _OneSlot(GenericService):
    max_clients = 1


class ListenerHardeningTests(unittest.TestCase):
    """每條連線一條執行緒：連線數要有上限、慢慢滴的連線要有總時限、出錯不能讓監聽永久結束。"""

    def setUp(self):
        quiet_logging()
        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        self.notifier, self.cap = make_notifier(make_cfg())
        self.addCleanup(self.notifier.close)

    def _start(self, svc):
        svc.start()
        self.addCleanup(svc.stop)
        return svc

    def _closed_quickly(self, port: int, seconds: float = 2.0) -> bool:
        with socket.create_connection((LOCAL, port), timeout=seconds) as s:
            try:
                return s.recv(10) == b""
            except ConnectionError:
                return True
            except socket.timeout:
                return False

    def test_over_limit_connection_dropped_without_thread(self):
        svc = self._start(_OneSlot(svc_cfg(), self.notifier, "redis"))
        with socket.create_connection((LOCAL, svc.port), timeout=5):      # 占住唯一的名額
            time.sleep(0.2)
            self.assertTrue(self._closed_quickly(svc.port), "超過上限的連線沒被立刻斷開")
        self.assertTrue(svc.is_running())

    def test_slow_drip_hits_total_deadline(self):
        """每次都在逐次逾時之前送 1 byte：沒有總時限的話可以把一條執行緒占住好幾天。"""
        svc = HttpService(svc_cfg(), self.notifier, {})
        svc.client_timeout, svc.connection_deadline = 0.4, 0.6
        self._start(svc)
        start = time.monotonic()
        with socket.create_connection((LOCAL, svc.port), timeout=0.2) as s:
            while time.monotonic() - start < 3:
                try:
                    s.sendall(b"x")
                    if s.recv(100) == b"":
                        break
                except socket.timeout:
                    continue
                except ConnectionError:
                    break
        self.assertLess(time.monotonic() - start, 2.0, "滴水連線沒有在總時限內被斷開")

    def test_thread_start_failure_keeps_listening(self):
        svc = self._start(HttpService(svc_cfg(), self.notifier, {}))
        real_start, calls = threading.Thread.start, []

        def flaky(thread):
            if not calls:
                calls.append(1)
                raise RuntimeError("can't start new thread")
            return real_start(thread)

        with mock.patch.object(threading.Thread, "start", flaky):
            self.assertTrue(self._closed_quickly(svc.port))
        with socket.create_connection((LOCAL, svc.port), timeout=5) as s:   # 下一條要照常處理
            s.sendall(b"GET /after HTTP/1.1\r\n\r\n")
            drain(s)
        self.cap.wait_events(1)
        self.assertEqual(self.cap.events[0][0].details["path"], "/after")
        self.assertTrue(svc.is_running())

    def test_accept_error_keeps_listening(self):
        svc = HttpService(svc_cfg(), self.notifier, {})
        svc.accept_timeout = 0.2
        self._start(svc)
        real_accept, calls = socket.socket.accept, []

        def flaky(sock):
            if not calls:
                calls.append(1)
                raise OSError(10055, "WSAENOBUFS")
            return real_accept(sock)

        with mock.patch.object(socket.socket, "accept", flaky):
            time.sleep(1.5)                                   # 讓監聽迴圈至少撞到一次錯誤
            self.assertTrue(calls, "監聽迴圈沒有呼叫到 accept")
        with socket.create_connection((LOCAL, svc.port), timeout=5) as s:
            s.sendall(b"GET /still HTTP/1.1\r\n\r\n")
            drain(s)
        self.cap.wait_events(1)
        self.assertEqual(self.cap.events[0][0].details["path"], "/still")


if __name__ == "__main__":
    unittest.main()
