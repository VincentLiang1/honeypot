"""通用的「收第一包就記錄」TCP 蜜罐，一張 profile 表涵蓋 SSH、RDP、MySQL 等常被掃的 port。

server 先說話的協定（SSH、VNC、MySQL、FTP、Telnet、SMTP）送一段 banner / greeting，對方就會把版本、帳號或下一步送過來；
client 先說話的協定（RDP、Redis、LDAP、Oracle）直接等第一包；PostgreSQL 的 libpq 會先送 SSLRequest、
等到一個 byte 的 N 才肯送帶帳號的 StartupMessage，所以 profile 可以指定「第一包是這個就回這個、再收一次」；
Telnet client 一連上先送 IAC 協商、帳號在下一包，所以 profile 也可以指定「第一包只是協商就不回話、再收一次」。
不做其他協定互動，第一包記完就斷線。能看到的東西：來源、可列印的文字片段（RDP 的 mstshash=帳號、
PostgreSQL 的 user=、MySQL 的帳號與資料庫名、Oracle 的 CONNECT_DATA、SSH client 版本、FTP 的 USER、
Telnet 帳號、SMTP 的 EHLO 主機名）、前 32 byte 的 hex。
"""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass, field
from typing import Any, Callable

from ..notify import Event, Notifier
from .base import Service, first_packet_details, recv_first

TEXT_PREVIEW = 300        # details.text 最多留幾個字：sqlplus 的 TNS connect descriptor 要兩百多字才走到 USER=
MESSAGE_PREVIEW = 60      # 事件訊息（會進信件主旨）最多帶幾個字
REPLY_ROUNDS = 3          # 最多照 profile.replies 回幾次再收：libpq 可能 GSSENCRequest → N → SSLRequest → N → Startup

# MySQL 是 server 先說話：先送 Protocol::HandshakeV10，client 才回 HandshakeResponse41（帳號、資料庫名明文）。
# 不宣告 CLIENT_SSL（0x0800），否則新版 client 預設 ssl-mode=PREFERRED 會先送不含帳號的 SSLRequest；
# sequence id 必須是 0，填 1 的話 client 會以 packets out of order 收場、什麼都不送。
MYSQL_GREETING = (
    b"\x4a\x00\x00" + b"\x00"               # payload 長度 74（little-endian）、sequence id 0
    + b"\x0a" + b"5.7.44\x00"               # protocol 10、server 版本
    + b"\x01\x00\x00\x00"                   # connection id
    + b"12345678" + b"\x00"                 # auth-plugin-data-part-1、filler
    + b"\xff\xf7"                           # capability 低 16 位：0xF7FF，全開但拿掉 CLIENT_SSL
    + b"\x21"                               # charset utf8_general_ci
    + b"\x02\x00"                           # status：autocommit
    + b"\xff\xc1"                           # capability 高 16 位：0xC1FF（含 PLUGIN_AUTH、CONNECT_ATTRS）
    + b"\x15"                               # auth-plugin-data 總長 21
    + b"\x00" * 10                          # reserved
    + b"abcdefghijkl\x00"                   # auth-plugin-data-part-2
    + b"mysql_native_password\x00"          # 新舊 client 與 bot 都懂的 plugin
)

# PostgreSQL：libpq 預設 sslmode=prefer、gssencmode=prefer，第一包是 8 byte 的 SSLRequest / GSSENCRequest，
# 要收到一個 byte 的 N（不支援）才會改送明文 StartupMessage（user=、database=）。
PG_SSL_REQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
PG_GSSENC_REQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x30"


_IAC, _SB, _SE = 0xFF, 0xFA, 0xF0
_WILL_WONT_DO_DONT = range(0xFB, 0xFF)


def telnet_negotiation_only(data: bytes) -> bool:
    """整包都是 telnet IAC 協商（沒有帳號可記）就回 True。

    PuTTY、Linux telnet 一連上就先送 IAC DO / WILL，帳號在下一包；每個 client 送的組合不同，
    所以不能用 replies 逐字比對。選項碼有些落在可列印範圍（0x20 = 終端機速度、0x27 = 環境變數），
    不能拿 text_preview 是否為空來判斷，要照格式一段一段跳過。協商後面直接接帳號的（bot 常見）回 False，整包照記。
    """
    i = 0
    while i < len(data):
        if data[i] != _IAC or i + 1 >= len(data):
            return False
        cmd = data[i + 1]
        if cmd in _WILL_WONT_DO_DONT:
            i += 3                                   # IAC 動作 選項
        elif cmd == _SB:
            end = data.find(bytes((_IAC, _SE)), i + 2)
            if end < 0:
                return True                          # 子協商被切在包尾：還是協商
            i = end + 2                              # IAC SB … IAC SE
        else:
            i += 2                                   # IAC NOP 之類的兩 byte 指令
    return bool(data)


@dataclass(frozen=True)
class Profile:
    label: str                                                  # 事件訊息裡的名稱
    banner: bytes = b""                                         # 連上就先送的字串；空的就是等對方先講
    replies: dict[bytes, bytes] = field(default_factory=dict)   # 收到的第一包剛好是 key 就回 value、再收一次
    skip: Callable[[bytes], bool] | None = None                 # 第一包符合（只是協商）就不回話、再收一次


PROFILES: dict[str, Profile] = {
    "ssh":      Profile("SSH", b"SSH-2.0-OpenSSH_8.9\r\n"),       # 暴力破解帳密；對方會回自己的版本字串
    "rdp":      Profile("RDP"),                                    # 暴力破解、BlueKeep；第一包常帶 mstshash=帳號
    "mysql":    Profile("MySQL", MYSQL_GREETING),                  # 弱密碼；回應帶帳號、資料庫名、client 名稱
    "postgres": Profile("PostgreSQL",                              # 弱密碼；StartupMessage 帶 user= 與 database=
                        replies={PG_SSL_REQUEST: b"N", PG_GSSENC_REQUEST: b"N"}),
    "redis":    Profile("Redis"),                                  # 無密碼直接寫檔，挖礦常客
    "mongodb":  Profile("MongoDB"),                                # 無認證資料庫勒索
    "vnc":      Profile("VNC", b"RFB 003.008\n"),                  # 無密碼遠端桌面；對方會回自己的 RFB 版本
    "ldap":     Profile("LDAP"),                                   # AD 列舉、Log4Shell 回連
    "ldaps":    Profile("LDAPS"),                                  # 同 LDAP，TLS 版
    "oracle":   Profile("Oracle"),                                 # TNS 弱密碼；第一包帶 CONNECT_DATA
    "ftp":      Profile("FTP", b"220 Microsoft FTP Service\r\n"),  # 匿名 / 弱密碼；對方會回 USER 帳號
    "telnet":   Profile("Telnet", b"\r\nlogin: ",                  # IoT 殭屍網路；略過 IAC 協商後收帳號
                        skip=telnet_negotiation_only),
    "smtp":     Profile("SMTP", b"220 mail.example.local ESMTP\r\n"),        # open relay 探測；對方會回 EHLO / HELO 主機名
    "submission": Profile("SMTP Submission", b"220 mail.example.local ESMTP\r\n"),   # 同 smtp，587
}

_NONPRINT = re.compile(rb"[^ -~]+")


def text_preview(data: bytes, limit: int = TEXT_PREVIEW) -> str:
    """把可列印的 ASCII 片段抓出來（帳號、版本字串都藏在裡面），每段不可列印的 byte 換成一個「.」。"""
    return _NONPRINT.sub(b".", data).decode("ascii").strip(".")[:limit]


class GenericService(Service):
    client_timeout = 5.0

    def __init__(self, cfg: dict[str, Any], notifier: Notifier, name: str):
        super().__init__(cfg, notifier, name=name)
        self.profile = PROFILES[name]

    def handle(self, client: socket.socket, addr: tuple[str, int]) -> Event | None:
        profile = self.profile
        if profile.banner:
            try:
                client.sendall(profile.banner)
            except OSError:
                pass   # 對方連上就關也要記

        data = b""
        for _ in range(REPLY_ROUNDS + 1):
            try:
                chunk = recv_first(client)
            except OSError:
                if not data:
                    raise              # 第一包就斷：由 _serve 記成連線錯誤
                break                  # 協商完就 RST：記已經收到的那包
            if not chunk:
                break                  # 協商完就沒下文：記協商那包，不要記成「沒送資料」
            data = chunk
            reply = profile.replies.get(data)
            if reply is None:
                if profile.skip is not None and profile.skip(data):
                    continue
                break
            try:
                client.sendall(reply)
            except OSError:
                break

        if not data:
            return self.no_data_event(addr)

        preview = text_preview(data)
        details = first_packet_details(data)
        message = f"{profile.label} 連線"
        if preview:
            details["text"] = preview
            message += f"：{preview[:MESSAGE_PREVIEW]}"
        return self.event(addr, message, **details)
