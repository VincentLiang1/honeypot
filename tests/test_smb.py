"""SMB（445 / 139）：Negotiate 與 NetBIOS 工作階段的解析、服務流程，以及安裝精靈「停用本機檔案分享」那一步。

安裝精靈的測試把 setup.run_quiet（所有 sc / net / reg）整個換掉：開發機上的檔案分享絕不能被動到。
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import time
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

    def test_truncated_header_not_called_negotiate(self):
        """標頭就斷了：看不出是什麼指令，不能標成 Negotiate。"""
        for raw in (b"\xffSMB", b"\xffSMB\x72" + bytes(5), b"\xfeSMB" + bytes(6)):
            info = parse_negotiate(_nbss(raw))
            self.assertTrue(info.get("truncated"), raw)
            self.assertEqual(info["dialects"], [])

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

    def test_truncated_header_event(self):
        svc = self._start()
        with socket.create_connection((LOCAL, svc.port), timeout=5) as s:
            s.sendall(_nbss(b"\xffSMB\x72" + bytes(5)))
            drain(s)
        ev = self._event()
        self.assertIn("不完整", ev.message)
        self.assertNotIn("Negotiate", ev.message)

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


# setup._exe 會 import winservice（模組層級就用到 Windows 才有的 ctypes.WINFUNCTYPE）
WINDOWS_ONLY = unittest.skipUnless(sys.platform == "win32", "安裝精靈只在 Windows 上跑")


@WINDOWS_ONLY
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
        self.returncodes: dict[tuple[str, ...], int] = {}      # (exe, 參數…) 開頭 → 回傳碼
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
        exe = cmd[0]
        # 只給檔名的話 CreateProcess 會先找程式資料夾與目前目錄，被放同名檔就以管理員身分執行
        self.assertTrue(os.path.isabs(exe) and os.path.dirname(exe).lower().endswith("system32"), exe)
        cmd = [os.path.basename(exe).lower(), *cmd[1:]]
        self.commands.append(cmd)
        if self.on_command:
            self.on_command(cmd)
        rc = next((v for k, v in self.returncodes.items() if tuple(cmd[:len(k)]) == k), 0)
        return mock.Mock(returncode=rc, stdout="", stderr="失敗訊息" if rc else "")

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
        netbios = [c for c in self.commands if c[0] == "reg.exe"]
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
        self.on_command = lambda cmd: self.holder.close() if cmd[0] == "net.exe" else None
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
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.setup.restore_smb_host())
        self.assertIn(["sc.exe", "config", "srv2", "start=", "demand"], self.commands)
        self.assertIn(["sc.exe", "config", "LanmanServer", "start=", "auto"], self.commands)
        restored = {c[2].rsplit("\\", 1)[1]: c[c.index("/d") + 1] for c in self.commands if c[0] == "reg.exe"}
        self.assertEqual(restored, {"Tcpip_{aaaa}": "0", "Tcpip_{bbbb}": "1"})
        self.assertEqual(self.commands[-1], ["sc.exe", "start", "LanmanServer"])
        self.assertFalse(os.path.exists(self.setup.SMB_BACKUP))
        self.assertIsNone(self.setup.restore_smb_host())         # 沒有備份就不做事

    def _restore(self):
        with open(self.setup.SMB_BACKUP, "w", encoding="utf-8") as fh:
            json.dump(FAKE_STATE, fh)
        with contextlib.redirect_stdout(io.StringIO()):
            return self.setup.restore_smb_host()

    def test_restore_failure_keeps_backup(self):
        """有一步失敗卻刪掉備份、印「已還原」：之後再也還原不回最初的樣子。"""
        self.returncodes[("reg.exe",)] = 1
        self.assertFalse(self._restore())
        self.assertTrue(os.path.exists(self.setup.SMB_BACKUP))
        self.assertNotIn(["sc.exe", "start", "LanmanServer"], self.commands)

    def test_restore_server_start_failure_keeps_backup(self):
        """蜜罐還占著 445 時 Server 服務起不來（1063 之類）：不能當成還原成功。"""
        self.returncodes[("sc.exe", "start", "LanmanServer")] = 1063
        self.assertFalse(self._restore())
        self.assertTrue(os.path.exists(self.setup.SMB_BACKUP))

    def test_restore_server_already_running_is_ok(self):
        self.returncodes[("sc.exe", "start", "LanmanServer")] = self.setup.SC_ALREADY_RUNNING
        self.assertTrue(self._restore())
        self.assertFalse(os.path.exists(self.setup.SMB_BACKUP))

    def test_restore_smb_command_stops_honeypot_first(self):
        """--restore-smb：蜜罐還占著 445 / 139 就啟動 Server 服務只會失敗；先關掉這兩個、停蜜罐，還原後再啟動。"""
        from honeypot import winservice

        with open(self.setup.SMB_BACKUP, "w", encoding="utf-8") as fh:
            json.dump(FAKE_STATE, fh)
        self.assertEqual(self._restore_command(), 0)
        name = winservice.SERVICE_NAME
        stop = self.commands.index(["sc.exe", "stop", name])
        self.assertLess(stop, self.commands.index(["sc.exe", "start", "LanmanServer"]))
        self.assertEqual(self.commands[-1], ["sc.exe", "start", name])
        with open(self.setup.CONFIG_FILE, encoding="utf-8") as fh:
            services = json.load(fh)["services"]
        self.assertEqual((services["smb"], services["netbios"]), ({"enabled": False}, {"enabled": False}))

    def _restore_command(self, state="RUNNING", started_state="RUNNING") -> int:
        """跑 --restore-smb；sc query 在 sc start 蜜罐之前回 state，之後回 started_state。"""
        from honeypot import winservice

        name = winservice.SERVICE_NAME

        def query(_name):
            started = ["sc.exe", "start", name] in self.commands
            return mock.Mock(returncode=0, stdout=f"STATE : 4  {started_state if started else state}")

        with mock.patch.object(winservice, "is_admin", return_value=True), \
                mock.patch.object(self.setup, "_sc_query", side_effect=query), \
                mock.patch.object(self.setup, "wait_stopped", return_value=True), \
                mock.patch.object(self.setup.time, "sleep"), \
                contextlib.redirect_stdout(io.StringIO()) as self.out:
            return self.setup.restore_smb()

    def _write_backup(self, state=FAKE_STATE):
        with open(self.setup.SMB_BACKUP, "w", encoding="utf-8") as fh:
            json.dump(state, fh)

    def test_restore_smb_leaves_stopped_honeypot_stopped(self):
        """管理員自己停掉的蜜罐（sc stop）：還原完不能被 --restore-smb 偷偷啟動。"""
        from honeypot import winservice

        self._write_backup()
        self.assertEqual(self._restore_command(state="STOPPED"), 0)
        self.assertNotIn(["sc.exe", "start", winservice.SERVICE_NAME], self.commands)
        self.assertNotIn(["sc.exe", "stop", winservice.SERVICE_NAME], self.commands)

    def test_restore_smb_reports_failed_restart(self):
        """sc start 失敗（1058 之類）卻印「已重新啟動」、回 0：蜜罐其實停著，沒人知道。"""
        self._write_backup()
        self.assertEqual(self._restore_command(started_state="STOPPED"), 1)

    def test_restore_smb_bad_backup_touches_nothing(self):
        """備份壞了：先改設定、停蜜罐才發現讀不了的話，28 個 port 全部停聽。要在動任何東西之前就停下。"""
        with open(self.setup.SMB_BACKUP, "w", encoding="utf-8") as fh:
            fh.write('{"services": {"LanmanServer": 2')
        self.assertEqual(self._restore_command(), 1)
        self.assertEqual(self.commands, [])
        with open(self.setup.CONFIG_FILE, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh), {"services": {}})

    def test_restore_smb_no_services_left_not_restarted(self):
        """設定只開 smb / netbios：關掉後一個都不剩，再啟動只會被 SCM 每 60 秒重啟、每輪寄一封「啟動失敗」。"""
        from honeypot import winservice
        from honeypot.config import SERVICE_PORTS

        with open(self.setup.CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump({"services": {n: {"enabled": n in ("smb", "netbios")} for n in SERVICE_PORTS}}, fh)
        self._write_backup()
        self.assertEqual(self._restore_command(), 0)
        self.assertIn(["sc.exe", "stop", winservice.SERVICE_NAME], self.commands)
        self.assertNotIn(["sc.exe", "start", winservice.SERVICE_NAME], self.commands)

    def test_restore_smb_stopped_and_no_services_left_still_warns(self):
        """蜜罐原本就停著也要提醒：它是開機自動啟動，設定裡沒剩服務的話下次開機就開始失敗、一直重啟。"""
        from honeypot.config import SERVICE_PORTS

        with open(self.setup.CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump({"services": {n: {"enabled": n in ("smb", "netbios")} for n in SERVICE_PORTS}}, fh)
        self._write_backup()
        self.assertEqual(self._restore_command(state="STOPPED"), 0)
        self.assertIn("沒有其他啟用的服務", self.out.getvalue())

    def test_restore_server_originally_disabled(self):
        """Server 服務原本就是停用的主機：照原樣還原後不能去啟動它（必回 1058），不然備份永遠刪不掉。"""
        self._write_backup({"services": {"LanmanServer": 4, "srv2": 3}, "netbios": {"Tcpip_{aaaa}": 0}})
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.setup.restore_smb_host())
        self.assertIn(["sc.exe", "config", "LanmanServer", "start=", "disabled"], self.commands)
        self.assertNotIn(["sc.exe", "start", "LanmanServer"], self.commands)
        self.assertFalse(os.path.exists(self.setup.SMB_BACKUP))

    def test_rebooted_and_still_busy_asks_again(self):
        """重開機後還被占（停用之後才裝的網卡 NetBIOS 預設開）：不能永遠「等重開機」，要照常問。"""
        self._write_backup()
        disabled = {"services": {"LanmanServer": 4, "srv2": 4}, "netbios": {}}
        asked = []
        with mock.patch.object(self.setup, "smb_host_state", return_value=disabled), \
                mock.patch.object(self.setup, "boot_time", return_value=time.time() + 60), \
                mock.patch("builtins.input", side_effect=lambda prompt: asked.append(prompt) or ""), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.setup.free_smb_ports(self._cfg()), set())
        self.assertTrue(asked)

    def test_interface_not_an_ip_is_not_file_sharing(self):
        """interface 打成 0.0.0.O 這類（主機名解析失敗）：不是被檔案分享占著，不能問要不要停用它。"""
        cfg = self._cfg()
        cfg["services"]["smb"]["interface"] = "0.0.0.O"
        with mock.patch("builtins.input", side_effect=AssertionError("不該問")):
            self.assertEqual(self.setup.free_smb_ports(cfg), set())

    def test_second_run_before_reboot_does_not_ask(self):
        """答應停用後還沒重開機又跑一次精靈：同一題預設 N，一路 Enter 就把 smb 關掉，重開機後蜜罐不收 445。"""
        with open(self.setup.SMB_BACKUP, "w", encoding="utf-8") as fh:
            json.dump(FAKE_STATE, fh)
        disabled = {"services": {"LanmanServer": 4, "srv2": 4}, "netbios": {}}
        with mock.patch.object(self.setup, "smb_host_state", return_value=disabled), \
                mock.patch("builtins.input", side_effect=AssertionError("不該再問")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.setup.free_smb_ports(self._cfg()), {"smb"})
        self.assertEqual(self.commands, [])

    def test_wrong_interface_is_not_file_sharing(self):
        """interface 寫死成別台的 IP（10049）：問「要停用檔案分享嗎」答 y 會白白停掉 Server 服務。"""
        cfg = self._cfg()
        cfg["services"]["smb"]["interface"] = "203.0.113.77"
        with mock.patch("builtins.input", side_effect=AssertionError("不該問")):
            self.assertEqual(self.setup.free_smb_ports(cfg), set())

    def test_only_pending_ports_registers_without_start(self):
        """只剩重開機後才放得出來的 port：check_ports 放行（不要誤判成「沒有 port」），但現在沒有可以啟動的服務。"""
        cfg = self._cfg()
        pending = self._free(cfg, "y")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.setup.check_ports(cfg, pending))
        self.assertEqual(self.setup.enabled_now(cfg, pending), [])


@WINDOWS_ONLY
class LockFolderTests(unittest.TestCase):
    """安裝資料夾只留 Administrators 與 SYSTEM：不然任何登入帳號都能改 .py、換掉 python.exe，以 LocalSystem 執行。"""

    def setUp(self):
        import setup

        self.setup = setup
        self.commands: list[list[str]] = []
        self.fail_at: int | None = None
        for name, fake in (("run_quiet", self._fake_run), ("set_dacl", self._fake_dacl)):
            p = mock.patch.object(setup, name, side_effect=fake)
            p.start()
            self.addCleanup(p.stop)

    def _failed_now(self) -> bool:
        return self.fail_at is not None and len(self.commands) - 1 == self.fail_at

    def _fake_run(self, cmd):
        self.assertTrue(os.path.isabs(cmd[0]), cmd[0])
        self.commands.append([os.path.basename(cmd[0]).lower(), *cmd[1:]])
        return mock.Mock(returncode=5 if self._failed_now() else 0, stdout="", stderr="拒絕存取")

    def _fake_dacl(self, path, sddl):
        self.commands.append(["set_dacl", path, sddl])
        return 5 if self._failed_now() else 0

    def _lock(self, prepare_logs=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = tmp.name
        for name in ("Setup.bat", "Uninstall.bat"):
            open(os.path.join(self.folder, name), "w").close()
        if prepare_logs:
            prepare_logs(os.path.join(self.folder, "logs"))
        with contextlib.redirect_stdout(io.StringIO()):
            return self.setup.lock_folder(self.folder)

    def test_logs_junction_refused(self):
        """解壓到上鎖之間有人放了 logs junction：SYSTEM 的 log 會寫進他的資料夾，set_dacl 也只改到連結本身。"""
        import _winapi

        target = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, target, True)

        def junction(path):
            _winapi.CreateJunction(target, path)
            self.addCleanup(os.rmdir, path)          # 先拿掉連結，暫存資料夾的清理才不會跟過去

        self.assertFalse(self._lock(junction))
        self.assertEqual([c[0] for c in self.commands], ["icacls.exe", "set_dacl"])   # 換完根目錄就停
        self.assertEqual(os.listdir(target), [])

    def test_logs_file_refused(self):
        """logs 是個檔案：makedirs 會直接丟例外，精靈噴 traceback。"""
        self.assertFalse(self._lock(lambda path: open(path, "w").close()))
        self.assertEqual(len(self.commands), 2)

    def test_only_admins_and_system(self):
        self.assertTrue(self._lock())
        self.assertIn(["/setowner", "*S-1-5-32-544"], [c[2:4] for c in self.commands])   # 擁有者能自己改權限：先收回
        dacl = [c for c in self.commands if c[0] == "set_dacl"]
        self.assertEqual([c[1] for c in dacl], [self.folder, os.path.join(self.folder, "logs")])
        # P：不繼承 C 槽根目錄的「Authenticated Users：修改」；一般使用者那筆不帶 OICI，之後才建的 config.json 不給它讀
        self.assertEqual(dacl[0][2], "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;0x1200a9;;;BU)")

    def test_users_can_read_logs(self):
        """log 在 logs 資料夾：一般使用者唯讀、往下繼承（每天新建的檔也讀得到），寫不了、改不了。"""
        self.assertTrue(self._lock())
        logs = os.path.join(self.folder, "logs")
        self.assertTrue(os.path.isdir(logs))
        dacl = [c for c in self.commands if c[0] == "set_dacl" and c[1] == logs]
        self.assertEqual(dacl, [["set_dacl", logs, "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FR;;;BU)"]])

    def test_logs_opened_after_children_reset(self):
        """先開 logs 再 /reset 底下的話，/reset 會把 logs 改回只繼承上層：一般使用者又讀不到。"""
        self._lock()
        reset = next(i for i, c in enumerate(self.commands) if "/reset" in c)
        logs = next(i for i, c in enumerate(self.commands) if c[0] == "set_dacl" and c[1].endswith("logs"))
        self.assertLess(reset, logs)

    def test_users_can_run_the_two_bat_files_only(self):
        """有開 UAC 的管理員在檔案總管打不開資料夾就按不到 Uninstall.bat；按「繼續」又會讓該帳號拿到完全控制。"""
        self._lock()
        users = [c for c in self.commands if c[0] == "icacls.exe" and any(a.startswith("*S-1-5-32-545") for a in c)]
        self.assertEqual(sorted(os.path.basename(c[1]) for c in users), ["Setup.bat", "Uninstall.bat"])
        self.assertTrue(all(c[c.index("/grant") + 1] == "*S-1-5-32-545:(RX)" for c in users))

    def test_folder_replaced_before_children_reset(self):
        """先 /reset 底下再換資料夾本身的話，中途失敗會讓底下停在繼承 C 槽根目錄權限的狀態。"""
        self._lock()
        dacl = next(i for i, c in enumerate(self.commands) if c[0] == "set_dacl")
        reset = next(i for i, c in enumerate(self.commands) if "/reset" in c)
        self.assertLess(dacl, reset)
        self.assertEqual(self.commands[reset][1], os.path.join(self.folder, "*"))       # 只重設底下，不動資料夾本身

    def test_install_stops_when_lock_fails(self):
        """鎖不起來（FAT32 / exFAT、icacls 失敗）還照裝：任何本機帳號都能改程式、讀 SMTP 密碼。"""
        from honeypot import winservice

        with mock.patch.object(winservice, "is_admin", return_value=True), \
                mock.patch.object(self.setup, "lock_folder", return_value=False), \
                mock.patch.object(self.setup, "build_config", side_effect=AssertionError("不該往下做")), \
                mock.patch.object(self.setup, "load_config", side_effect=AssertionError("不該往下做")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.setup.install(argparse.Namespace(config_only=False)), 1)

    def test_failure_reported(self):
        for at in range(6):      # 擁有者、資料夾、/reset、兩個 .bat、logs
            with self.subTest(fail_at=at):
                self.commands, self.fail_at = [], at
                self.assertFalse(self._lock())
                self.assertEqual(len(self.commands), at + 1)        # 失敗就停，不再往下做


class MoveLogTests(unittest.TestCase):
    """保留現有設定時，舊預設的 log_file（寫在根目錄、一般使用者讀不到）改到 logs 底下，只改這一欄。"""

    def setUp(self):
        import setup

        self.setup = setup
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(setattr, setup, "CONFIG_FILE", setup.CONFIG_FILE)
        setup.CONFIG_FILE = os.path.join(tmp.name, "config.json")

    def _move(self, raw: dict) -> tuple[bool, dict]:
        with open(self.setup.CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump(raw, fh)
        with contextlib.redirect_stdout(io.StringIO()):
            moved = self.setup.move_log_to_logs_dir()
        with open(self.setup.CONFIG_FILE, encoding="utf-8") as fh:
            return moved, json.load(fh)

    def test_old_default_moved_rest_untouched(self):
        raw = {"log_file": "honeypot.log", "notify": {"email": {"password": ""}}, "custom": 1}
        moved, after = self._move(raw)
        self.assertTrue(moved)
        self.assertEqual(after, {**raw, "log_file": "logs/honeypot.log"})   # 沒有 DEFAULTS 補出來的欄位落地

    def test_own_path_left_alone(self):
        for raw in ({"log_file": "D:/hp/honeypot.log"}, {"services": {}}):
            with self.subTest(raw=raw):
                self.assertEqual(self._move(raw), (False, raw))

    def test_install_moves_when_keeping_config(self):
        """選「保留現有設定」那條路要真的呼叫到：不然升級上來的永遠寫在根目錄。"""
        from honeypot import winservice

        with open(self.setup.CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump({"log_file": "honeypot.log"}, fh)
        with mock.patch.object(winservice, "is_admin", return_value=True), \
                mock.patch.object(self.setup, "lock_folder", return_value=True), \
                mock.patch.object(self.setup, "ask_yes", return_value=True), \
                mock.patch.object(self.setup, "test_mail", return_value=False) as test_mail, \
                contextlib.redirect_stdout(io.StringIO()):
            self.setup.install(argparse.Namespace(config_only=False))
        with open(self.setup.CONFIG_FILE, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["log_file"], "logs/honeypot.log")
        # 搬完要重新載入：不然後面印最近的 log 還在讀根目錄的舊檔
        self.assertEqual(test_mail.call_args.args[0]["log_file"], "logs/honeypot.log")

    def test_config_only_does_not_move(self):
        """--config-only 不鎖資料夾、不建 logs：設定先不動，等真的安裝時再搬。"""
        with open(self.setup.CONFIG_FILE, "w", encoding="utf-8") as fh:
            json.dump({"log_file": "honeypot.log"}, fh)
        with mock.patch.object(self.setup, "ask_yes", return_value=True), \
                mock.patch.object(self.setup, "test_mail", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            self.setup.install(argparse.Namespace(config_only=True))
        with open(self.setup.CONFIG_FILE, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["log_file"], "honeypot.log")


@WINDOWS_ONLY
class SetDaclTests(unittest.TestCase):
    def test_replaces_whole_list(self):
        """事先加在資料夾上的明確權限（預先建好資料夾、加了 Everyone）要整個不見，不能只換點名的那幾個 SID。

        真的呼叫 SetNamedSecurityInfoW，只動自己建的暫存資料夾，權限一直留 Everyone 完全控制，刪得掉。
        """
        import setup

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        self.assertEqual(setup.set_dacl(tmp, "D:P(A;OICI;FA;;;WD)(A;;FR;;;BU)"), 0)
        self.assertIn(";;;BU)", _dacl_sddl(tmp))
        self.assertEqual(setup.set_dacl(tmp, "D:P(A;OICI;FA;;;WD)"), 0)
        self.assertNotIn(";;;BU)", _dacl_sddl(tmp))

    def test_existing_files_inherit(self):
        """logs 裡已經有的 log 也要拿到唯讀：換掉資料夾的 DACL 時，可繼承的部分要套到底下現有的檔。"""
        import setup

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        old_log = os.path.join(tmp, "honeypot-2026-12-16.log")
        open(old_log, "w").close()
        self.assertEqual(setup.set_dacl(tmp, "D:P(A;OICI;FA;;;WD)(A;OICI;FR;;;BU)"), 0)
        self.assertIn("(A;ID;FR;;;BU)", _dacl_sddl(old_log))


def _dacl_sddl(path: str) -> str:
    """讀 path 的 DACL（SDDL 字串），只讀。"""
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32")
    kernel = ctypes.WinDLL("kernel32")
    advapi.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(wintypes.ULONG)]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    dacl, sd, text = ctypes.c_void_p(), ctypes.c_void_p(), wintypes.LPWSTR()
    assert advapi.GetNamedSecurityInfoW(path, 1, 0x4, None, None, ctypes.byref(dacl), None, ctypes.byref(sd)) == 0
    try:
        assert advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x4, ctypes.byref(text), None)
        value = text.value
        kernel.LocalFree(text)
        return value
    finally:
        kernel.LocalFree(sd)


if __name__ == "__main__":
    unittest.main()
