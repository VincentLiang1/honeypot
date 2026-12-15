"""SMB 蜜罐（445 / 139）：收 Negotiate、記對方要哪個 SMB 版本與方言、斷線。

445 是 Direct TCP：第一包就是 4 byte 的 NetBIOS 長度標頭 + SMB 訊息。
139 是 NetBIOS 工作階段：client 先送 Session Request（帶自己的電腦名稱與要找的名稱），
收到 Positive Session Response（0x82）才會送 SMB；所以這裡回一次 0x82、再收一包。兩個 port 共用同一個類別，
445 上收到 Session Request 也照同樣流程走。

看得到的東西：SMB1 / SMB2、Negotiate 列出的方言（只列 SMB1 方言、不含 "SMB 2.xxx" 的多半是 EternalBlue 這類
只打 SMBv1 的掃描）、139 上對方的 NetBIOS 電腦名稱。不回 Negotiate Response，所以拿不到帳號（NTLM 在下一步）。
"""

from __future__ import annotations

import socket
from typing import Any

from ..notify import Event
from .base import ByteReader, Service, first_packet_details, recv_first
from .generic import MESSAGE_PREVIEW, text_preview

NB_SESSION_MESSAGE = 0x00
NB_SESSION_REQUEST = 0x81
NB_POSITIVE_RESPONSE = b"\x82\x00\x00\x00"
SMB1_MAGIC = b"\xffSMB"
SMB2_MAGIC = b"\xfeSMB"
SMB1_NEGOTIATE = 0x72
SMB2_NEGOTIATE = 0x0000
SMB1_HEADER = 32
SMB2_HEADER = 64
MAX_DIALECTS = 16           # 對方亂填數量時最多列幾個
MAX_DIALECT_CHARS = 32      # SMB1 方言字串最長留幾個字

SMB2_DIALECTS = {0x0202: "2.0.2", 0x0210: "2.1", 0x02FF: "2.???", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1"}


def _le16(rd: ByteReader) -> int:
    return int.from_bytes(rd.take(2), "little")


def _netbios_name(rd: ByteReader) -> str:
    """NetBIOS 名稱：長度 32 的 first-level encoding（每個 byte 拆成兩個 'A'..'P'）+ scope 標籤，0 結尾。"""
    n = rd.u8()
    raw = rd.take(n)
    while (label := rd.u8()) != 0:     # scope（幾乎都沒有）
        rd.take(label)
    if n != 32 or any(not 0x41 <= c <= 0x50 for c in raw):
        raise ValueError("不是 NetBIOS 名稱")
    decoded = bytes(((raw[i] - 0x41) << 4) | (raw[i + 1] - 0x41) for i in range(0, 32, 2))
    return decoded[:15].decode("latin-1").rstrip(" ")   # 第 16 byte 是服務類型字尾


def parse_session_request(data: bytes) -> dict[str, str] | None:
    """NetBIOS Session Request → {"called": 對方要找的名稱, "calling": 對方自己的電腦名稱}；不是就回 None。"""
    try:
        rd = ByteReader(data)
        if rd.u8() != NB_SESSION_REQUEST:
            return None
        rd.u8()                                   # flags
        body = rd.sub(min(rd.u16(), rd.remaining()))
        return {"called": _netbios_name(body), "calling": _netbios_name(body)}
    except ValueError:
        return None


def parse_negotiate(data: bytes) -> dict[str, Any] | None:
    """NetBIOS session message 包著的 SMB1 / SMB2 標頭與 Negotiate 方言。不是 SMB 就回 None。

    回傳 smb_version（"SMB1" / "SMB2"）、command（不是 Negotiate 時）、dialects（list）、
    truncated（封包不完整時）。方言區被截斷就只回報已經讀到的部分。
    """
    try:
        rd = ByteReader(data)
        if rd.u8() != NB_SESSION_MESSAGE:
            return None
        msg = rd.sub(min(rd.u24(), rd.remaining()))
        magic = msg.take(4)
    except ValueError:
        return None

    if magic == SMB1_MAGIC:
        info: dict[str, Any] = {"smb_version": "SMB1"}
        dialects: list[str] = []
        try:
            command = msg.u8()
            if command != SMB1_NEGOTIATE:
                info["command"] = f"0x{command:02x}"
                return info
            msg.take(SMB1_HEADER - 5)                 # 標頭剩下的部分
            msg.take(msg.u8() * 2)                    # WordCount 個 word（Negotiate 是 0）
            blob = msg.take(min(_le16(msg), msg.remaining()))
            for item in blob.split(b"\x00"):         # 每個方言是 0x02 + ASCIIZ 字串
                if item.startswith(b"\x02") and len(dialects) < MAX_DIALECTS:
                    dialects.append(item[1:MAX_DIALECT_CHARS + 1].decode("latin-1"))
        except ValueError:
            info["truncated"] = True
        info["dialects"] = dialects
        return info

    if magic == SMB2_MAGIC:
        info = {"smb_version": "SMB2"}
        dialects = []
        try:
            msg.take(8)                               # StructureSize、CreditCharge、Status
            command = _le16(msg)
            if command != SMB2_NEGOTIATE:
                info["command"] = f"0x{command:04x}"
                return info
            msg.take(SMB2_HEADER - 14)                # 標頭剩下的部分
            msg.take(2)                               # Negotiate 的 StructureSize（36）
            count = _le16(msg)
            msg.take(32)                              # SecurityMode … ClientStartTime
            for _ in range(min(count, MAX_DIALECTS)):
                code = _le16(msg)
                dialects.append(SMB2_DIALECTS.get(code, f"0x{code:04x}"))
        except ValueError:
            info["truncated"] = True
        info["dialects"] = dialects
        return info
    return None


def smb1_only(dialects: list[str]) -> bool:
    """SMB1 Negotiate 沒列任何 SMB 2.x 方言：現代 Windows 都會一起列，只要 SMBv1 的多半是 EternalBlue 類掃描。"""
    return bool(dialects) and not any(d.startswith("SMB 2") for d in dialects)


class SmbService(Service):
    client_timeout = 5.0

    def handle(self, client: socket.socket, addr: tuple[str, int]) -> Event | None:
        data = recv_first(client)
        if not data:
            return self.no_data_event(addr)

        details: dict[str, Any] = {}
        session = parse_session_request(data)
        if session is not None:
            details["netbios_calling"] = session["calling"]
            details["netbios_called"] = session["called"]
            try:
                client.sendall(NB_POSITIVE_RESPONSE)   # 不回這個，139 的 client 不會送 SMB
                follow = recv_first(client)
            except OSError:
                follow = b""
            if not follow:
                details.update(first_packet_details(data))
                return self.event(addr, f"NetBIOS 工作階段請求（來自 {session['calling']}）", **details)
            data = follow

        details.update(first_packet_details(data))
        neg = parse_negotiate(data)
        if neg is None:
            preview = text_preview(data)
            if preview:
                details["text"] = preview
            return self.event(addr, f"連線 {self.name} port {self.port}（不是 SMB 封包）", **details)

        details.update(neg)
        if "command" in neg:
            return self.event(addr, f"{neg['smb_version']} 指令 {neg['command']}（不是 Negotiate）", **details)
        if neg.get("truncated") and not neg["dialects"]:
            # 標頭就斷了：看不出是不是 Negotiate，不要標成 Negotiate
            return self.event(addr, f"{neg['smb_version']} 封包不完整（讀不到指令或方言）", **details)
        message = f"{neg['smb_version']} Negotiate"
        if neg["dialects"]:
            message += f"：{', '.join(neg['dialects'])}"[:MESSAGE_PREVIEW]
        if neg["smb_version"] == "SMB1" and smb1_only(neg["dialects"]):
            details["smb1_only"] = True
            message += "（只要 SMBv1）"
        return self.event(addr, message, **details)
