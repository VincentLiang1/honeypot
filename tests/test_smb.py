"""SMB（445 / 139）：Negotiate 與 NetBIOS 工作階段的解析、服務流程，以及安裝精靈「停用本機檔案分享」那一步。

安裝精靈的測試把 setup.run_quiet（所有 sc / net / reg）整個換掉：開發機上的檔案分享絕不能被動到。
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import tempfile
import unittest
from unittest import mock

from honeypot.services.base import open_socket
from honeypot.services.smb import (
    NB_POSITIVE_RESPONSE, SmbService, parse_negotiate, parse_session_request, smb1_only,
)
from tests.helpers import LOCAL, drain, make_cfg, make_notifier, quiet_logging, svc_cfg


def nb_name(name: str, suffix: int = 0x20) -> bytes:
    raw = name.ljust(15)[:15].encode("ascii") + bytes([suffix])
    return b"\x20" + b"".join(bytes([0x41 + (c >> 4), 0x41 + (c & 0x0F)]) for c in raw) + b"\x00"


def session_request(called: str = "*SMBSERVER", calling: str = "ATTACKER-PC") -> bytes:
    body = nb_name(called) + nb_name(calling, 0x00)
    return b"\x81\x00" + len(body).to_bytes(2, "big") + body


def _nbss(msg: bytes) -> bytes:
    return b"\x00" + len(msg).to_bytes(3, "big") + msg


def smb1_negotiate(*dialects: str) -> bytes:
    blob = b"".join(b"\x02" + d.encode("ascii") + b"\x00" for d in dialects)
    header = b"\xffSMB" + b"\x72" + bytes(27)
    return _nbss(header + b"\x00" + len(blob).to_bytes(2, "little") + blob)


def smb2_negotiate(*codes: int) -> bytes:
    header = b"\xfeSMB" + (64).to_bytes(2, "little") + bytes(6) + (0).to_bytes(2, "little") + bytes(50)
    body = (36).to_bytes(2, "little") + len(codes).to_bytes(2, "little") + bytes(32)
    return _nbss(header + body + b"".join(c.to_bytes(2, "little") for c in codes))


# EternalBlue 類掃描（例如 MS17-010 檢查腳本）只送這一種方言
ETERNALBLUE_STYLE = smb1_negotiate("NT LM 0.12")
# 現代 Windows 的多協定 Negotiate：SMB1 封包裡同時列 SMB2 方言
MODERN_SMB1 = smb1_negotiate("NT LM 0.12", "SMB 2.002", "SMB 2.???")


class SmbParseTests(unittest.TestCase):
    def test_smb1_dialects(self):
        info = parse_negotiate(ETERNALBLUE_STYLE)
        self.assertEqual(info, {"smb_version": "SMB1", "dialects": ["NT LM 0.12"]})

    def test_smb1_only_flag(self):
        self.assertTrue(smb1_only(["NT LM 0.12"]))
        self.assertFalse(smb1_only(parse_negotiate(MODERN_SMB1)["dialects"]))
        self.assertFalse(smb1_only([]))

    def test_smb2_dialects(self):
        info = parse_negotiate(smb2_negotiate(0x0202, 0x0210, 0x0300, 0x0302, 0x0311, 0x1234))
        self.assertEqual(info["smb_version"], "SMB2")
        self.assertEqual(info["dialects"], ["2.0.2", "2.1", "3.0", "3.0.2", "3.1.1", "0x1234"])

    def test_not_negotiate_command(self):
        info = parse_negotiate(_nbss(b"\xffSMB" + b"\x73" + bytes(27)))
        self.assertEqual(info, {"smb_version": "SMB1", "command": "0x73"})

    def test_truncated_and_garbage(self):
        self.assertIsNone(parse_negotiate(b""))
        self.assertIsNone(parse_negotiate(b"GET / HTTP/1.1\r\n\r\n"))
        self.assertIsNone(parse_negotiate(b"\x00\x00\x00\x10junk"))
        # 方言區被截斷：只回報讀到的部分，不丟例外
        cut = smb2_negotiate(0x0202, 0x0311)[:-1]
        self.assertEqual(parse_negotiate(cut)["dialects"], ["2.0.2"])
        huge = smb2_negotiate(*([0x0202] * 100))
        self.assertEqual(len(parse_negotiate(huge)["dialects"]), 16)

    def test_session_request(self):
        self.assertEqual(parse_session_request(session_request()), {"called": "*SMBSERVER", "calling": "ATTACKER-PC"})
        self.assertIsNone(parse_session_request(ETERNALBLUE_STYLE))
        self.assertIsNone(parse_session_request(b"\x81\x00\x00\x44" + b"\x20" + b"z" * 32 + b"\x00"))   # 不是 A..P
        self.assertIsNone(parse_session_request(session_request()[:20]))


class SmbServiceTests(unittest.TestCase):
    def setUp(self):
        quiet_logging()
        self.notifier, self.cap = make_notifier(make_cfg())
        self.addCleanup(self.notifier.close)

    def _start(self, name="smb"):
        svc = SmbService(svc_cfg(), self.notifier, name=name)
        svc.start()
        self.addCleanup(svc.stop)
        return svc

    def _event(self):
        self.cap.wait_events(1)
        self.assertEqual(len(self.cap.events), 1)
        return self.cap.events[0][0]

    def test_445_eternalblue_style_flagged(self):
        svc = self._start()
        with socket.create_connection((LOCAL, svc.port), timeout=5) as s:
            s.sendall(ETERNALBLUE_STYLE)
            drain(s)
        ev = self._event()
        self.assertEqual(ev.service, "smb")
        self.assertEqual(ev.details["port"], svc.port)
        self.assertEqual(ev.details["dialects"], ["NT LM 0.12"])
        self.assertTrue(ev.details["smb1_only"])
        self.assertIn("只要 SMBv1", ev.message)

    def test_445_modern_client_not_flagged(self):
        svc = self._start()
        with socket.create_connection((LOCAL, svc.port), timeout=5) as s:
            s.sendall(MODERN_SMB1)
            drain(s)
        ev = self._event()
        self.assertNotIn("smb1_only", ev.details)
        self.assertIn("SMB1 Negotiate：NT LM 0.12, SMB 2.002", ev.message)

    def test_139_session_request_then_negotiate(self):
        """139 的 client 先送 Session Request，等到 0x82 才送 SMB：電腦名稱與方言都要進同一個事件。"""
        svc = self._start("netbios")
        with socket.create_connection((LOCAL, svc.port), timeout=5) as s:
            s.sendall(session_request(calling="WIN-SCANNER"))
            self.assertEqual(s.recv(4), NB_POSITIVE_RESPONSE)
            s.sendall(smb2_negotiate(0x0202, 0x0311))
            drain(s)
        ev = self._event()
        self.assertEqual(ev.service, "netbios")
        self.assertEqual(ev.details["netbios_calling"], "WIN-SCANNER")
        self.assertEqual(ev.details["dialects"], ["2.0.2", "3.1.1"])
        self.assertIn("SMB2 Negotiate", ev.message)

    def test_139_session_request_without_follow_up(self):
        svc = self._start("netbios")
        svc.client_timeout = 0.5
        with socket.create_connection((LOCAL, svc.port), timeout=5) as s:
            s.sendall(session_request(calling="NOSY"))
            drain(s)
        ev = self._event()
        self.assertIn("NetBIOS 工作階段請求（來自 NOSY）", ev.message)

    def test_non_smb_data_still_logged(self):
        svc = self._start()
        with socket.create_connection((LOCAL, svc.port), timeout=5) as s:
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            drain(s)
        ev = self._event()
        self.assertIn("不是 SMB", ev.message)
        self.assertIn("GET / HTTP/1.0", ev.details["text"])


FAKE_STATE = {"services": {"LanmanServer": 2, "srv2": 3},
              "netbios": {"Tcpip_{aaaa}": 0, "Tcpip_{bbbb}": 1}}


class SetupFreeSmbTests(unittest.TestCase):
    """安裝精靈「停用本機檔案分享、讓出 445 / 139」：預設不動、備份不覆蓋、重開機才放得出來的不能被關掉。"""

    def setUp(self):
        import setup

        self.setup = setup
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for attr, value in (("CONFIG_FILE", os.path.join(tmp.name, "config.json")),
                            ("SMB_BACKUP", os.path.join(tmp.name, "smb_backup.json"))):
            self.addCleanup(setattr, setup, attr, getattr(setup, attr))
            setattr(setup, attr, value)
        self.commands: list[list[str]] = []
        self.on_command = None
        patches = (mock.patch.object(setup, "run_quiet", side_effect=self._fake_run),
                   mock.patch.object(setup, "smb_host_state", return_value=json.loads(json.dumps(FAKE_STATE))))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.holder = open_socket(socket.SOCK_STREAM, LOCAL, 0)       # 模擬被 Windows 檔案分享占著的 445
        self.addCleanup(self.holder.close)
        with open(setup.CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump({"services": {}}, fh)

    def _fake_run(self, cmd):
        self.commands.append(cmd)
        if self.on_command:
            self.on_command(cmd)
        return mock.Mock(returncode=0, stdout="", stderr="")

    def _cfg(self) -> dict:
        cfg = make_cfg()
        for svc in cfg["services"].values():
            svc.update(enabled=False, interface=LOCAL)
        cfg["services"]["smb"].update(enabled=True, port=self.holder.getsockname()[1])
        return cfg

    def _free(self, cfg, answer: str) -> set:
        with mock.patch("builtins.input", return_value=answer), contextlib.redirect_stdout(io.StringIO()):
            return self.setup.free_smb_ports(cfg)

    def test_enter_keeps_file_sharing(self):
        """直接按 Enter（預設）不能動到這台的檔案分享：一個指令都不跑、不留備份。"""
        self.assertEqual(self._free(self._cfg(), ""), set())
        self.assertEqual(self.commands, [])
        self.assertFalse(os.path.exists(self.setup.SMB_BACKUP))

    def test_port_already_free_does_not_ask(self):
        cfg = self._cfg()
        cfg["services"]["smb"]["port"] = 0
        with mock.patch("builtins.input", side_effect=AssertionError("不該問")):
            self.assertEqual(self.setup.free_smb_ports(cfg), set())

    def test_yes_disables_and_keeps_pending_enabled(self):
        cfg = self._cfg()
        pending = self._free(cfg, "y")
        self.assertEqual(pending, {"smb"})                       # holder 還占著：要重開機才放得出來
        self.assertIn(["sc.exe", "config", "LanmanServer", "start=", "disabled"], self.commands)
        self.assertIn(["sc.exe", "config", "srv2", "start=", "disabled"], self.commands)
        netbios = [c for c in self.commands if c[0] == "reg"]
        self.assertEqual(len(netbios), 2)
        self.assertTrue(all(c[c.index("/d") + 1] == "2" for c in netbios))
        with open(self.setup.SMB_BACKUP, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), FAKE_STATE)

        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.setup.check_ports(cfg, pending))
        self.assertTrue(cfg["services"]["smb"]["enabled"], "重開機後才放得出來的 port 被關掉了")
        with open(self.setup.CONFIG_FILE, encoding="utf-8") as fh:
            self.assertNotIn("smb", json.load(fh)["services"])

    def test_yes_and_freed_right_away(self):
        self.on_command = lambda cmd: self.holder.close() if cmd[0] == "net" else None
        self.assertEqual(self._free(self._cfg(), "y"), set())

    def test_backup_not_overwritten_on_second_run(self):
        """第二次跑 Setup.bat 時檔案分享已經是停用的：備份要留最初的樣子，不然還原等於沒還原。"""
        original = {"services": {"LanmanServer": 2, "srv2": 3}, "netbios": {"Tcpip_{aaaa}": 1}}
        with open(self.setup.SMB_BACKUP, "w", encoding="utf-8") as fh:
            json.dump(original, fh)
        self._free(self._cfg(), "y")
        with open(self.setup.SMB_BACKUP, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), original)

    def test_restore_from_backup(self):
        with open(self.setup.SMB_BACKUP, "w", encoding="utf-8") as fh:
            json.dump(FAKE_STATE, fh)
        self.assertTrue(self.setup.restore_smb_host())
        self.assertIn(["sc.exe", "config", "srv2", "start=", "demand"], self.commands)
        self.assertIn(["sc.exe", "config", "LanmanServer", "start=", "auto"], self.commands)
        restored = {c[2].rsplit("\\", 1)[1]: c[c.index("/d") + 1] for c in self.commands if c[0] == "reg"}
        self.assertEqual(restored, {"Tcpip_{aaaa}": "0", "Tcpip_{bbbb}": "1"})
        self.assertEqual(self.commands[-1], ["sc.exe", "start", "LanmanServer"])
        self.assertFalse(os.path.exists(self.setup.SMB_BACKUP))
        self.assertFalse(self.setup.restore_smb_host())          # 沒有備份就不做事


if __name__ == "__main__":
    unittest.main()
