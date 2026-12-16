#!/usr/bin/env python3
"""互動式安裝精靈：問幾個問題 → 寫 config.json → 試寄信 → 停掉舊服務 → 檢查 port → 登錄服務 → 啟動。

由 Setup.bat 以系統管理員身分呼叫；也可以手動跑：

    python\\python.exe setup.py               # 完整安裝（需系統管理員）
    python\\python.exe setup.py --config-only # 只做問答寫 config.json，不裝服務（不需管理員）
    python\\python.exe setup.py --uninstall   # 停止並移除服務、刪防火牆規則；安裝時停用過檔案分享會問要不要還原
    python\\python.exe setup.py --restore-smb # 只還原安裝時停用的檔案分享（445 / 139）
"""

from __future__ import annotations

import argparse
import collections
import datetime
import errno
import getpass
import json
import os
import ssl
import stat
import subprocess
import sys
import time
from collections.abc import Set as AbstractSet

try:
    import winreg
except ImportError:          # 非 Windows：測試照樣 import 得到這個檔
    winreg = None  # type: ignore[assignment]

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from honeypot.config import DEFAULTS, SERVICE_PORTS, ConfigError, load_config, parse_hhmm  # noqa: E402
from honeypot.heartbeat import save_state  # noqa: E402
from honeypot.logfile import daily_path  # noqa: E402
from honeypot.notify import SmtpMailSender, hostname  # noqa: E402
from honeypot.services import CATALOG  # noqa: E402
from honeypot.services.base import open_socket  # noqa: E402

CONFIG_FILE = "config.json"
FIREWALL_RULE = "Honeypot"
BUSY_HINT = ("  常見原因：IIS / http.sys 佔 80、443；IIS FTP 佔 21；SMTP 服務 / Exchange 佔 25、587；SQL Server 佔 1433；\n"
             "  WinRM 佔 5985；代理或應用程式伺服器（Tomcat、Jenkins）佔 8080、8000、8443；Windows 檔案分享佔 445、139；\n"
             "  遠端桌面佔 3389；Hyper-V 保留區段。主機自己要用的服務占著的 port 偵測不到是正常的。")

# 讓出 445 / 139：停用本機的 SMB 伺服器與 NetBIOS over TCP/IP。135（RPC）是 Windows 自己要用的，讓不出來。
SMB_NAMES = ("smb", "netbios")
SMB_HOST_SERVICES = ("LanmanServer", "srv2")      # Server 服務與 SMB 2/3 驅動；srvnet 由它們帶起來，不改啟動類型
NETBT_INTERFACES = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
NETBIOS_DISABLED = 2                               # NetbiosOptions：0 = 依 DHCP、1 = 開、2 = 關
START_TYPES = {0: "boot", 1: "system", 2: "auto", 3: "demand", 4: "disabled"}
SC_ALREADY_RUNNING = 1056                          # sc start 對已在執行的服務回這個，不算失敗
SERVICE_DISABLED = 4
SMB_BACKUP = "smb_backup.json"                     # 停用前的原始設定；移除時照它還原

# 資料夾權限用 SID 不用名稱：群組名稱跟著系統語言變
ADMINISTRATORS = "*S-1-5-32-544"
USERS = "*S-1-5-32-545"                            # 一般使用者：只能列出資料夾、執行底下這兩個 .bat
USER_FILES = ("Setup.bat", "Uninstall.bat")
# 安裝資料夾本身的整份 DACL：P = 不繼承 C:\ 的權限；Administrators（BA）、SYSTEM（SY）完全控制並往下繼承；
# 一般使用者（BU）只有讀取與執行（0x1200a9），不帶 OICI，之後才建的 config.json、log 不給它
FOLDER_SDDL = "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;;0x1200a9;;;BU)"
# log 資料夾：一般使用者唯讀（FR），帶 OICI 讓每天新建的 log 都繼承；平常不必提權就看得到 log。
# log 裡沒有 SMTP 密碼（只在登入時用），有的是攻擊來源與它們送來的內容
LOG_DIR = "logs"
LOG_DIR_SDDL = "D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FR;;;BU)"
OLD_LOG_FILE = "honeypot.log"                      # 0.1.7 以前的預設：寫在資料夾根目錄，只有系統管理員讀得到
# 綁不到是因為 port 被占：10048，或被系統行程獨占的 10013。interface 錯（10049、主機名解析失敗）都不算
PORT_TAKEN = (errno.EADDRINUSE, errno.EACCES, getattr(errno, "WSAEACCES", errno.EACCES))

TLS_HINT = ("  relay 的憑證驗不過。內部 CA 簽的：把 CA 憑證（PEM）放進這個資料夾，config.json 的 notify.email.tls_ca_file 填檔名；\n"
            "  憑證上的主機名對不上（smtp_server 填 IP 時常見）：填 tls_server_name；\n"
            "  確定是隔離的內部網路、接受被冒充的風險，才把 tls_verify 設成 false。改完再按一次 Setup.bat。")


def _exe(name: str) -> str:
    """系統指令的完整路徑（見 winservice.system_exe）。延後 import：非 Windows 上測試也要能 import 這個檔。"""
    from honeypot import winservice

    return winservice.system_exe(name)


# ---- 問答小工具 ----

def ask(prompt: str, default: str = "") -> str:
    hint = f" [{default}]" if default else ""
    try:
        answer = input(f"{prompt}{hint}：").strip()
    except EOFError:
        answer = ""
    return answer or default


def ask_yes(prompt: str, default: bool = True) -> bool:
    hint = "Y/n" if default else "y/N"
    while True:
        answer = ask(f"{prompt} ({hint})").lower()
        if not answer:
            return default
        if answer in ("y", "yes", "是"):
            return True
        if answer in ("n", "no", "否"):
            return False
        print("  請回答 y 或 n")


def ask_int(prompt: str, default: int, lo: int = 1, hi: int = 65535) -> int:
    while True:
        answer = ask(prompt, str(default))
        try:
            value = int(answer)
            if lo <= value <= hi:
                return value
        except ValueError:
            pass
        print(f"  請輸入 {lo} 到 {hi} 的整數")


def ask_list(prompt: str, default: list[str]) -> list[str]:
    answer = ask(prompt, ", ".join(default))
    return [item.strip() for item in answer.split(",") if item.strip()]


def section(title: str) -> None:
    print()
    print(f"=== {title} ===")


# ---- 步驟 ----

def print_port_table(cfg: dict) -> None:
    for name, svc in cfg["services"].items():
        entry = CATALOG[name]
        print(f"  {svc['port']:>6} {entry.cls.proto:<4} {entry.label}")


def build_config() -> dict:
    """問答後回傳完整設定（以 DEFAULTS 為底）。"""
    cfg = json.loads(json.dumps(DEFAULTS))   # deep copy

    section("監聽 port")
    print("蜜罐預設會開下列所有 port（有人連就記錄、寄信）：")
    print_port_table(cfg)
    print("被佔用的 port（例如 IIS 的 80、本機 SQL Server 的 1433）安裝服務時會自動偵測並關掉。")
    while True:
        answer = ask("不想開的 port（逗號分隔，留空 = 全開）")
        if not answer:
            break
        try:
            skip = {int(x) for x in answer.replace(" ", "").split(",") if x}
        except ValueError:
            print("  請輸入數字，用逗號分隔，例如 22, 3389")
            continue
        known = {svc["port"] for svc in cfg["services"].values()}
        unknown = sorted(skip - known)
        if unknown:
            print(f"  清單裡沒有這些 port：{', '.join(map(str, unknown))}，請重新輸入")
            continue
        for svc in cfg["services"].values():
            if svc["port"] in skip:
                svc["enabled"] = False
        print(f"  已關掉：{', '.join(str(p) for p in sorted(skip))}")
        break

    section("白名單")
    print("名單內的來源（IP 或 CIDR，逗號分隔）照樣寫 log，但不寄信。建議放內部掃描器、監控主機。")
    cfg["whitelist"] = ask_list("白名單", ["127.0.0.1", "::1"])

    section("Email 通知")
    email = cfg["notify"]["email"]
    want_mail = True                   # 第一次預設 Y；填不出 SMTP 回來再問時預設改成 N
    while True:
        email["enabled"] = ask_yes("要寄 Email 通知嗎", want_mail)
        if not email["enabled"]:
            break
        print("DMZ 通常連不到外網，請填內部 mail relay 的 IP（DMZ 不一定有 DNS）。")
        email["smtp_server"] = ask("SMTP 伺服器 IP 或主機名（留空 = 回上一題）")
        if not email["smtp_server"]:
            print("  沒有 SMTP 伺服器就寄不了信，回到上一題。")
            want_mail = False
            continue
        email["smtp_port"] = ask_int("SMTP port（內部 relay 多半是 25，需帳密的多半是 587）", 25)
        email["use_tls"] = ask_yes("要用 STARTTLS 加密嗎", email["smtp_port"] == 587)
        if email["use_tls"]:
            print("STARTTLS 會驗 relay 的憑證。SMTP 伺服器填的是 IP 時，憑證上寫的是主機名，要另外填。")
            email["tls_server_name"] = ask("relay 憑證上的主機名（留空 = 直接比對上面填的 SMTP 伺服器）")
        email["username"] = ask("SMTP 帳號（內部 relay 不需要就留空）")
        if email["username"]:
            print("密碼也可以不寫進檔案：之後把它設成「系統」環境變數 HONEYPOT_SMTP_PASSWORD。")
            try:
                email["password"] = getpass.getpass("SMTP 密碼（留空表示用環境變數）：")
            except EOFError:
                email["password"] = ""
        email["from_email"] = ask("寄件者", email["username"] or f"honeypot@{hostname()}")
        email["to_emails"] = ask_list("收件者（逗號分隔；留空 = 回到「要寄 Email 通知嗎」）", [])
        if not email["to_emails"]:
            print("  沒有收件者就寄不了信，回到「要寄 Email 通知嗎」。")
            want_mail = False
            continue
        cfg["notify"]["cooldown_minutes"] = ask_int("同一來源 IP 幾分鐘內只寄一封（0 = 每次都寄）", 10, 0, 1440)
        break

    hb = cfg["heartbeat"]
    if not email["enabled"]:
        hb["enabled"] = False          # 不寄信就沒有 heartbeat 可寄，不必問
        return cfg

    section("每日 heartbeat")
    hb["enabled"] = ask_yes("每天寄一封「蜜罐正常運行」嗎", True)
    if hb["enabled"]:
        while True:
            answer = ask("寄送時間 HH:MM", hb["time"])
            try:
                parse_hhmm(answer)
                hb["time"] = answer
                break
            except ConfigError as exc:
                print(f"  {exc}")
    return cfg


def _dump_config(data: dict) -> None:
    with open(CONFIG_FILE, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def write_config(cfg: dict) -> dict:
    _dump_config(cfg)
    print(f"已寫入 {os.path.abspath(CONFIG_FILE)}")
    return load_config(CONFIG_FILE)   # 走正式的驗證


def disable_in_config(names: list[str]) -> None:
    """只把這幾個服務的 enabled 改成 false 寫回 config.json，檔案其他內容原樣保留。

    不能把 load_config() 合併後的 cfg 整份倒回去：那裡面有 DEFAULTS 補出來的欄位，
    還有從環境變數 HONEYPOT_SMTP_PASSWORD 注入的密碼，使用者刻意不寫進檔案的東西就會落地。
    """
    with open(CONFIG_FILE, "r", encoding="utf-8") as fh:
        raw: dict = json.load(fh)
    services = raw.setdefault("services", {})
    for name in names:
        services.setdefault(name, {})["enabled"] = False
    _dump_config(raw)


def test_mail(cfg: dict) -> bool:
    email = cfg["notify"]["email"]
    if not email.get("enabled"):
        return True
    if not ask_yes("要先寄一封測試信確認 SMTP 通嗎", True):
        return True
    print(f"寄到 {', '.join(email['to_emails'])} 經由 {email['smtp_server']}:{email['smtp_port']} ...")
    try:
        SmtpMailSender(email)(f"[蜜罐] [{hostname()}] 安裝測試信", "Honeypot 安裝精靈寄出的測試信，收到表示 SMTP 設定正確。\n")
    except Exception as exc:  # noqa: BLE001
        print(f"寄信失敗：{exc}")
        if isinstance(exc, ssl.SSLCertVerificationError):
            print(TLS_HINT)
        return ask_yes("寄信失敗，仍要繼續安裝嗎", False)
    print("測試信已送出，請確認信箱。")
    return True


def _bind_error(name: str, svc: dict) -> OSError | None:
    """試綁一次；綁得到回 None，綁不到回那個錯誤。"""
    try:
        open_socket(CATALOG[name].cls.sock_type, svc["interface"], svc["port"]).close()
    except OSError as exc:
        return exc
    return None


def _taken(exc: OSError | None) -> bool:
    """綁不到是因為 port 被占（PORT_TAKEN）；interface 不是本機位址、根本不是 IP 都不算，交給 check_ports 報。"""
    if exc is None:
        return False
    return exc.errno in PORT_TAKEN


def run_quiet(cmd: list[str]) -> subprocess.CompletedProcess:
    """跑系統指令（sc / net / reg / netsh / icacls）一律走這裡：測試整個換掉，開發機上的服務與檔案分享不能被動到。"""
    return subprocess.run(cmd, capture_output=True, text=True, errors="replace")


def proc_output(proc: subprocess.CompletedProcess) -> str:
    return (proc.stdout + proc.stderr).strip()


def boot_time() -> float | None:
    """這次開機的時間（epoch 秒）；不是 Windows 回 None。"""
    if sys.platform != "win32":
        return None
    import ctypes

    ticks = ctypes.windll.kernel32.GetTickCount64
    ticks.restype = ctypes.c_uint64
    return time.time() - ticks() / 1000


def rebooted_since(path: str) -> bool:
    """path 寫好之後重開機過了沒有。"""
    boot = boot_time()
    return boot is not None and os.path.getmtime(path) < boot


def smb_host_state() -> dict:
    """目前的 SMB 伺服器啟動類型與每張網卡的 NetbiosOptions（只讀登錄檔，不需管理員）。"""
    state: dict = {"services": {}, "netbios": {}}
    if winreg is None:
        return state
    for name in SMB_HOST_SERVICES:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{name}") as key:
                state["services"][name] = winreg.QueryValueEx(key, "Start")[0]
        except OSError:
            pass
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, NETBT_INTERFACES) as root:
            for i in range(winreg.QueryInfoKey(root)[0]):
                iface = winreg.EnumKey(root, i)
                with winreg.OpenKey(root, iface) as key:
                    try:
                        state["netbios"][iface] = winreg.QueryValueEx(key, "NetbiosOptions")[0]
                    except OSError:
                        state["netbios"][iface] = 0
    except OSError:
        pass
    return state


def _set_netbios(iface: str, value: int) -> subprocess.CompletedProcess:
    return run_quiet([_exe("reg.exe"), "add", rf"HKLM\{NETBT_INTERFACES}\{iface}", "/v", "NetbiosOptions",
                      "/t", "REG_DWORD", "/d", str(value), "/f"])


def disable_smb_host() -> None:
    """停用 SMB 伺服器、所有網卡的 NetBIOS。停用前先把原始設定存到 SMB_BACKUP（已經有就不蓋，那才是最初的樣子）。"""
    state = smb_host_state()
    if not os.path.exists(SMB_BACKUP):
        save_state(SMB_BACKUP, state)                       # 先寫暫存檔再換名：寫到一半斷電不會留下半個備份
    for name in SMB_HOST_SERVICES:
        run_quiet([_exe("sc.exe"), "config", name, "start=", "disabled"])
    run_quiet([_exe("net.exe"), "stop", "LanmanServer", "/y"])       # /y：連依賴它的服務一起停
    for driver in ("srv2", "srvnet"):
        run_quiet([_exe("sc.exe"), "stop", driver])               # 停不掉就等重開機
    for iface in state["netbios"]:
        _set_netbios(iface, NETBIOS_DISABLED)


def read_smb_backup() -> dict | None:
    """讀 SMB_BACKUP；讀不了或格式不對回 None（已印出原因）。"""
    try:
        with open(SMB_BACKUP, encoding="utf-8") as fh:
            state = json.load(fh)
        if not isinstance(state.get("services"), dict) or not isinstance(state.get("netbios"), dict):
            raise ValueError("缺 services 或 netbios")
        return state
    except (OSError, ValueError, AttributeError) as exc:
        print(f"  {SMB_BACKUP} 讀不了（{exc}），沒有動任何設定。請照它記的原始值手動還原，或修好這個檔再執行一次。")
        return None


def restore_smb_host() -> bool | None:
    """照 SMB_BACKUP 還原啟動類型與 NetBIOS、啟動 Server 服務。

    回 None：沒有備份檔；True：全部成功、備份刪掉；False：有步驟失敗（已印出），備份留著可以再試。
    445 / 139 還被蜜罐占著時 Server 服務起不來，所以呼叫前要先讓蜜罐放掉這兩個 port。
    """
    if not os.path.exists(SMB_BACKUP):
        return None
    state = read_smb_backup()
    if state is None:
        return False
    failures: list[str] = []

    def check(proc: subprocess.CompletedProcess, what: str, ok: tuple[int, ...] = (0,)) -> None:
        if proc.returncode not in ok:
            failures.append(f"{what}（{proc.returncode}）：{proc_output(proc)}")

    for name in reversed(SMB_HOST_SERVICES):                # 先還原驅動，Server 服務才起得來
        start = state["services"].get(name)
        if start in START_TYPES:
            check(run_quiet([_exe("sc.exe"), "config", name, "start=", START_TYPES[start]]), f"{name} 啟動類型")
    for iface, value in state["netbios"].items():
        check(_set_netbios(iface, int(value)), f"{iface} 的 NetBIOS")
    # 原本就停用的就不啟動：照原樣還原後 sc start 必回 1058，會被當成失敗、備份永遠刪不掉
    if not failures and state["services"].get("LanmanServer") != SERVICE_DISABLED:
        check(run_quiet([_exe("sc.exe"), "start", "LanmanServer"]), "啟動 Server 服務", (0, SC_ALREADY_RUNNING))
    if failures:
        print("  還原檔案分享沒有完成：")
        for line in failures:
            print("    " + line)
        print(f"  {SMB_BACKUP} 留著，處理後再執行一次 python\\python.exe setup.py --restore-smb（系統管理員）。")
        return False
    os.remove(SMB_BACKUP)
    print("檔案分享已還原；NetBIOS 要重開機才會完全恢復。")
    return True


def set_dacl(path: str, sddl: str) -> int:
    """把 path 的 DACL 整份換成 sddl；回 Win32 錯誤碼，0 是成功。

    icacls 的 /inheritance:r /grant:r 只拿掉繼承來的、只取代點名的 SID：別人事先加在資料夾上的明確權限
    （例如預先建好資料夾、加了 Everyone 完全控制）會留下來，底下 /reset 之後還會繼承它。整份換掉就沒有這個問題，
    一個呼叫換完也沒有開放的空窗。換完 Windows 會把可繼承的部分往下套。
    """
    import ctypes
    from ctypes import wintypes

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32")
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.ULONG)]
    advapi.GetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    advapi.SetNamedSecurityInfoW.argtypes = [
        wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    advapi.SetNamedSecurityInfoW.restype = wintypes.DWORD
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    se_file_object, dacl_info, protected = 1, 0x4, 0x80000000

    sd = ctypes.c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
        return ctypes.get_last_error()
    try:
        present, defaulted, dacl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()
        if not advapi.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
            return ctypes.get_last_error()
        return advapi.SetNamedSecurityInfoW(path, se_file_object, dacl_info | protected, None, None, dacl, None)
    finally:
        kernel.LocalFree(sd)


def lock_folder(folder: str) -> bool:
    """安裝資料夾：Administrators 與 SYSTEM 完全控制；一般使用者只能列出資料夾、執行 Setup.bat / Uninstall.bat。

    解壓到 C:\\ 底下的資料夾預設繼承「Authenticated Users：修改」：任何登入帳號都能改 .py、換掉 python.exe，
    下次服務啟動就以 LocalSystem 執行；config.json 裡的 SMTP 密碼也誰都讀得到。

    有開 UAC 的管理員平常用的是篩選過的 token（Administrators 只拒不准）：什麼都不給的話檔案總管打不開這個資料夾，
    按「繼續」又會讓那個帳號拿到整個資料夾的完全控制。所以一般使用者留「列出資料夾」與兩個 .bat 的讀取執行；
    Users 那筆不帶 (OI)(CI)，之後才建的 config.json、smb_backup.json 只繼承前兩筆，一般使用者讀不到。
    log 放在 logs\\，那個資料夾另外換成一般使用者唯讀、往下繼承（LOG_DIR_SDDL）。
    """
    def failed(what: str, detail: str) -> bool:
        print(f"  鎖定資料夾權限失敗（{what}）：{detail}")
        print("  一般使用者可能改得到這個資料夾的程式、讀得到 config.json，所以不繼續安裝。")
        print("  資料夾要在 NTFS 上；處理好再按一次 Setup.bat。")
        return False

    icacls = _exe("icacls.exe")
    owner = run_quiet([icacls, folder, "/setowner", ADMINISTRATORS, "/T", "/C", "/Q"])   # 擁有者自己能改權限：先收回
    if owner.returncode != 0:
        return failed("改擁有者", proc_output(owner))
    # 先把資料夾本身換好再處理底下：反過來的話中途失敗，底下會停在繼承 C:\ 權限的狀態
    rc = set_dacl(folder, FOLDER_SDDL)
    if rc != 0:
        return failed("換資料夾權限", f"Windows 錯誤 {rc}")
    # 根目錄換好之後一般使用者已經建不了東西；在那之前放好的 logs 連結（junction / symlink）會把 SYSTEM 寫的 log
    # 導到別人的資料夾，set_dacl 也只改到連結本身。是連結或不是資料夾就不裝
    logs = os.path.join(folder, LOG_DIR)
    if os.path.lexists(logs) and (_is_reparse_point(logs) or not os.path.isdir(logs)):
        return failed(f"{LOG_DIR} 不是一般資料夾", f"{logs} 是連結或檔案，可能是別人事先放的；刪掉後再按一次 Setup.bat")
    os.makedirs(logs, exist_ok=True)
    steps = [[icacls, os.path.join(folder, "*"), "/reset", "/T", "/C", "/Q"]]   # 底下清掉明確指定的權限、全部改成繼承
    steps += [[icacls, path, "/grant", f"{USERS}:(RX)", "/Q"]
              for path in (os.path.join(folder, f) for f in USER_FILES) if os.path.exists(path)]
    for cmd in steps:
        proc = run_quiet(cmd)
        if proc.returncode != 0:
            return failed(" ".join(cmd[2:4]), proc_output(proc))
    # 一定要在 /reset 之後：反過來會被 /reset 改回只繼承上層、一般使用者讀不到
    rc = set_dacl(logs, LOG_DIR_SDDL)
    if rc != 0:
        return failed("換 logs 資料夾權限", f"Windows 錯誤 {rc}")
    print("  這個資料夾只有 Administrators 與 SYSTEM 能改；一般使用者只能執行 Setup.bat / Uninstall.bat、"
          f"讀 {LOG_DIR} 資料夾裡的 log（config.json 要用系統管理員身分看）。")
    return True


def _is_reparse_point(path: str) -> bool:
    """junction、symlink 都是 reparse point；lstat 不跟過去。"""
    return bool(getattr(os.lstat(path), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def move_log_to_logs_dir() -> bool:
    """保留現有設定時：log_file 還是舊預設（寫在根目錄、一般使用者讀不到）就改成 logs\\ 底下，只改這一欄。

    跟 disable_in_config 一樣只動原始檔：load_config() 合併過的 cfg 有 DEFAULTS 補的欄位與環境變數注入的密碼。
    舊的 log 不搬（服務可能正開著當天那個檔），留在根目錄、不會被自動清理。
    """
    with open(CONFIG_FILE, "r", encoding="utf-8") as fh:
        raw: dict = json.load(fh)
    if raw.get("log_file") != OLD_LOG_FILE:
        return False
    raw["log_file"] = DEFAULTS["log_file"]
    _dump_config(raw)
    print(f"  log 改寫到 {LOG_DIR} 資料夾（一般使用者可讀）：{CONFIG_FILE} 的 log_file 改成 {raw['log_file']}。")
    print("  之前的 log 留在這個資料夾根目錄，要用系統管理員身分看，也不會被自動清理。")
    return True


def free_smb_ports(cfg: dict) -> set[str]:
    """445 / 139 被 Windows 檔案分享占著時，問要不要停用來讓給蜜罐（預設不要）。

    回傳「設定已改、要重開機才放得出來」的服務名：check_ports 不能把它們關掉，不然重開機後 port 空了蜜罐也不收。
    """
    errors = {n: _bind_error(n, cfg["services"][n]) for n in SMB_NAMES if cfg["services"].get(n, {}).get("enabled")}
    busy = [n for n, exc in errors.items() if _taken(exc)]
    if not busy:
        return set()                                         # 綁得到，或錯在 interface（check_ports 會報）
    section("Windows 檔案分享（445 / 139）")
    if (os.path.exists(SMB_BACKUP) and smb_host_state()["services"].get("LanmanServer") == SERVICE_DISABLED
            and not rebooted_since(SMB_BACKUP)):
        # 上次已經答應停用、還沒重開機：不再問（預設 N 一路按 Enter 會把它們關掉，重開機後 port 空了蜜罐卻不收）。
        # 重開機後還被占（新網卡的 NetBIOS 之類）就照常問，不然它們永遠「等重開機」
        print(f"  之前已停用這台的檔案分享（{SMB_BACKUP}），{', '.join(busy)} 要重開機才放得出來，保持開啟。")
        return set(busy)
    for n in busy:
        print(f"  {cfg['services'][n]['port']} {n}：{errors[n]}")
    print("445 / 139 被這台 Windows 自己的檔案分享占著。要讓蜜罐接手，得停用：")
    print("  - Server 服務（LanmanServer）與 SMB 驅動（srv2），以及所有網卡的 NetBIOS over TCP/IP")
    print("  - 代價：這台不能再分享資料夾給別人，C$ 這類管理分享也會消失；遠端桌面、這台連出去存取別台不受影響")
    print(f"  - 原本的設定會存到 {SMB_BACKUP}；按 Uninstall.bat 時會問要不要還原")
    if not ask_yes("要停用這台的檔案分享，讓蜜罐接手 445 / 139 嗎", False):
        return set()                                         # 下一步 check_ports 會把它們關掉
    disable_smb_host()
    pending = {n for n in busy if _bind_error(n, cfg["services"][n])}
    if pending:
        print(f"  設定已改，但 {', '.join(sorted(pending))} 要重開機才放得出來；config.json 裡保持開啟，重開機後蜜罐自動接手。")
        print("  （重開機前服務會為它們各寄一封「無法監聽」通知，可以忽略。）")
    else:
        print("  445 / 139 已經空出來了。")
    return pending


def check_ports(cfg: dict, pending: AbstractSet[str] = frozenset()) -> bool:
    """逐個試綁；綁不到的在 config.json 關掉並告知，不再一個一個問。pending 是重開機後才放得出來的，不關。

    要在舊服務停掉之後才跑：還在跑的蜜罐自己就占著所有 port，會把每一個都判成「被佔用」。
    """
    section("檢查 port")
    busy: list[str] = []
    claimed: dict[tuple[int, str], str] = {}
    # 使用者自己改過 port 的服務先占：升級時新增的 http_8080 不能把「http 改到 8080」擠掉
    order = sorted(cfg["services"], key=lambda n: cfg["services"][n].get("port") == SERVICE_PORTS.get(n))
    for name in order:
        svc = cfg["services"][name]
        if not svc.get("enabled"):
            continue
        cls = CATALOG[name].cls
        key = (svc["port"], cls.proto)
        if key in claimed and svc["port"] != 0:
            print(f"  {svc['port']:>6} {cls.proto:<4} {name}：和 {claimed[key]} 用同一個 port，已關閉")
            svc["enabled"] = False
            busy.append(name)
            continue
        claimed[key] = name
        if name in pending:
            print(f"  {svc['port']:>6} {cls.proto:<4} {name}：重開機後才放得出來，保持開啟")
            continue
        exc = _bind_error(name, svc)
        if exc is not None:
            print(f"  {svc['port']:>6} {cls.proto:<4} {name}：綁不到（{exc.strerror or exc}），已關閉")
            svc["enabled"] = False
            busy.append(name)
    enabled = [str(svc["port"]) for svc in cfg["services"].values() if svc.get("enabled")]
    print(f"  會開的 port：{', '.join(enabled) if enabled else '（沒有）'}")
    if not enabled_now(cfg, pending):
        if not pending:
            # 全部關掉寫回去只會讓服務下次開機以「沒有任何服務」失敗、被 SCM 一直重啟；設定檔不動
            print(f"沒有任何 port 可用，不安裝服務；{CONFIG_FILE} 不動。")
            print(BUSY_HINT)
            return False
        print(f"  現在綁得到的 port 一個都沒有，只剩重開機後才放得出來的 {', '.join(sorted(pending))}：")
        print("  服務會登錄但這次不啟動，重開機後自動啟動。")
    if busy:
        disable_in_config(busy)
        print(f"  綁不到的 {', '.join(busy)} 已在 {CONFIG_FILE} 設成 enabled=false。")
        print(BUSY_HINT)
        print("  處理掉佔用程式後把 enabled 改回 true，再按一次 Setup.bat 即可。")
    return True


def enabled_now(cfg: dict, pending: AbstractSet[str]) -> list[str]:
    """現在就綁得到、會開的服務（不含要重開機才放得出來的）。"""
    return [n for n, svc in cfg["services"].items() if svc.get("enabled") and n not in pending]


def _sc_query(name: str) -> subprocess.CompletedProcess:
    """sc query 的結果；returncode 非 0 就是服務不存在。安靜地查，不像 winservice._sc 會印出來。"""
    return run_quiet([_exe("sc.exe"), "query", name])


def service_exists(name: str) -> bool:
    return _sc_query(name).returncode == 0


def delete_firewall_rule() -> None:
    run_quiet([_exe("netsh.exe"), "advfirewall", "firewall", "delete", "rule", f"name={FIREWALL_RULE}"])


def firewall_rule(python_exe: str) -> None:
    if not ask_yes("要加 Windows 防火牆放行規則嗎（服務不會自己跳出詢問視窗）", True):
        return
    delete_firewall_rule()
    proc = run_quiet([_exe("netsh.exe"), "advfirewall", "firewall", "add", "rule", f"name={FIREWALL_RULE}",
                      "dir=in", "action=allow", f"program={python_exe}", "enable=yes"])
    print("防火牆規則已加入" if proc.returncode == 0 else f"加防火牆規則失敗：{proc.stdout}{proc.stderr}")


def wait_running(name: str, seconds: int = 15) -> bool:
    for _ in range(seconds):
        out = _sc_query(name).stdout
        if "RUNNING" in out:
            return True
        if "STOPPED" in out:
            return False
        time.sleep(1)
    return False


def wait_stopped(name: str, seconds: int = 90) -> bool:
    """sc stop 之後輪詢到 STOPPED。服務要寄完關機信（notifier.close 最多 60 秒）才會回報 STOPPED，所以給 90 秒。"""
    for _ in range(seconds):
        proc = _sc_query(name)
        if proc.returncode != 0 or "STOPPED" in proc.stdout:
            return True
        time.sleep(1)
    return False


def stop_service(name: str) -> bool:
    """sc stop 後等到 STOPPED；逾時就印出手動處理的方法、回 False。"""
    run_quiet([_exe("sc.exe"), "stop", name])
    print(f"等待服務 {name} 停止（要先寄完關機信，最多 90 秒）...")
    if wait_stopped(name):
        return True
    print(f"服務 {name} 沒有在時間內停止，請手動 sc stop {name} 後再執行一次。")
    return False


def tail_log(cfg: dict, lines: int = 8) -> None:
    path = daily_path(cfg["log_file"], datetime.date.today())
    if not os.path.exists(path):
        return
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in collections.deque(fh, maxlen=lines):     # 當天的 log 可能有 50 MB，不整個讀進來
            print("  " + line.rstrip())


def install(args: argparse.Namespace) -> int:
    from honeypot import winservice

    main_py = os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.py")
    print(f"Honeypot 安裝精靈　主機 {hostname()}　資料夾 {os.getcwd()}")
    print(f"Python：{sys.executable}")

    if not args.config_only and not winservice.is_admin():
        print("需要系統管理員權限。請對 Setup.bat 按右鍵「以系統管理員身分執行」。")
        return 3

    if not args.config_only:
        section("資料夾權限")
        if not lock_folder(os.path.dirname(os.path.abspath(__file__))):
            return 1

    cfg = None
    if os.path.exists(CONFIG_FILE):
        section("設定檔")
        if ask_yes(f"已經有 {CONFIG_FILE}，要保留現有設定嗎", True):
            try:
                cfg = load_config(CONFIG_FILE)
                if not args.config_only and move_log_to_logs_dir():
                    cfg = load_config(CONFIG_FILE)
            except ConfigError as exc:
                print(f"現有設定檔有錯：{exc}，改用問答重新建立")
    if cfg is None:
        try:
            cfg = write_config(build_config())
        except ConfigError as exc:
            print(f"設定錯誤：{exc}")
            return 2

    if not test_mail(cfg):
        print(f"已停止。修正 {CONFIG_FILE} 的 SMTP 設定後再執行一次 Setup.bat（會問你要不要保留現有設定）。")
        return 1
    if args.config_only:
        print("只寫設定檔，不安裝服務（port 要到安裝服務時才檢查）。")
        return 0

    name = winservice.SERVICE_NAME
    existed = service_exists(name)
    if existed:
        section("既有服務")
        if not ask_yes(f"服務 {name} 已存在，要停掉並重新登錄嗎", True):
            return 1
        # 一定要先停：它自己占著的 port 會被下一步當成「被佔用」關掉。停掉要等它寄完關機信。
        if not stop_service(name):
            return 1

    pending = free_smb_ports(cfg)
    if not check_ports(cfg, pending):
        if existed:
            print(f"服務 {name} 已停止但仍登錄著，處理好 port 後再按一次 Setup.bat。")
        return 1

    section("登錄 Windows 服務")
    if existed:
        winservice.uninstall(name)      # 已經停了，這裡重點是 delete
    rc = winservice.install(main_py, None, name)
    if rc != 0:
        print("登錄服務失敗，請看上面 sc.exe 的訊息。")
        return rc

    firewall_rule(sys.executable)

    if not enabled_now(cfg, pending):
        # 現在一個 port 都綁不到：啟動只會失敗、被 SCM 一直重啟、每輪寄「無法監聽」與「啟動失敗」
        print(f"服務 {name} 已登錄（開機自動啟動），這次不啟動。請重開機：{', '.join(sorted(pending))} 重開機後由蜜罐接手。")
        return 0

    section("啟動服務")
    run_quiet([_exe("sc.exe"), "start", name])
    if wait_running(name):
        print(f"服務 {name} 已啟動（開機會自動啟動）。最近的 log：")
        tail_log(cfg)
        print()
        print(f"停止：sc stop {name}　　狀態：sc query {name}　　移除：按兩下 Uninstall.bat")
        if pending:
            print(f"請重開機：{', '.join(sorted(pending))} 要重開機後才會由蜜罐接手。")
        return 0
    print("服務沒有進入 RUNNING 狀態，請看 log：")
    tail_log(cfg, 20)
    return 1


def uninstall() -> int:
    from honeypot import winservice

    if not winservice.is_admin():
        print("需要系統管理員權限。請對 Uninstall.bat 按右鍵「以系統管理員身分執行」。")
        return 3
    name = winservice.SERVICE_NAME
    if service_exists(name):
        if not ask_yes(f"確定要停止並移除服務 {name} 嗎", False):
            return 1
        winservice.uninstall(name)
    else:
        print(f"服務 {name} 不存在，不必移除。")
    delete_firewall_rule()
    if os.path.exists(SMB_BACKUP):
        if ask_yes("安裝時停用了這台的檔案分享（445 / 139），要還原嗎", True):
            restore_smb_host()
        else:
            print(f"檔案分享保持停用。之後要還原：python\\python.exe setup.py --restore-smb（系統管理員）")
    print("完成。config.json 與 log 都留著沒動。")
    return 0


def restore_smb() -> int:
    from honeypot import winservice

    if not winservice.is_admin():
        print("需要系統管理員權限。")
        return 3
    if not os.path.exists(SMB_BACKUP):
        print(f"沒有 {SMB_BACKUP}：安裝精靈沒有停用過這台的檔案分享，不必還原。")
        return 1
    if read_smb_backup() is None:                            # 先確定還原得了，再去動設定與服務
        return 1
    name = winservice.SERVICE_NAME
    was_running = "RUNNING" in _sc_query(name).stdout       # 管理員自己停掉的，還原完也不要幫他啟動
    registered = service_exists(name)
    if registered and os.path.exists(CONFIG_FILE):
        # 蜜罐占著 445 / 139 時 Server 服務起不來；先在設定裡關掉這兩個、停掉蜜罐，還原後再啟動
        disable_in_config(list(SMB_NAMES))
        print(f"  {CONFIG_FILE} 的 smb、netbios 已設成 enabled=false。")
    if was_running and not stop_service(name):
        return 1
    ok = restore_smb_host()
    if registered and not services_left():
        # 只開 smb / netbios 的設定：啟動只會「沒有任何服務成功監聽」、被 SCM 每 60 秒重啟一次、每輪寄一封信。
        # 原本停著的也要說：它是開機自動啟動，下次開機就開始這樣
        print(f"{CONFIG_FILE} 裡已經沒有其他啟用的服務，蜜罐不啟動。")
        print("  它仍是開機自動啟動、開機後會啟動失敗：要繼續用就在 config.json 開別的服務，不用了就按 Uninstall.bat 移除。")
    elif was_running:
        ok = restart_honeypot(name) and ok
    return 0 if ok else 1


def services_left() -> list[str]:
    """config.json 裡還開著的服務（讀不了就當作沒有）。"""
    try:
        return enabled_now(load_config(CONFIG_FILE), set())
    except ConfigError:
        return []


def restart_honeypot(name: str) -> bool:
    """--restore-smb 之後把原本在跑的蜜罐啟動回來；沒起來就說，不要印「已重新啟動」。"""
    run_quiet([_exe("sc.exe"), "start", name])
    if wait_running(name):
        print("蜜罐服務已重新啟動（不再監聽 445 / 139）。")
        return True
    print(f"蜜罐服務沒有重新啟動，請看 log，或手動 sc start {name}。")
    return False


def main() -> int:
    if sys.stdout is not None and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    parser = argparse.ArgumentParser(description="Honeypot 安裝精靈")
    parser.add_argument("--config-only", action="store_true", help="只問答寫 config.json，不裝服務")
    parser.add_argument("--uninstall", action="store_true", help="停止並移除服務")
    parser.add_argument("--restore-smb", action="store_true", help="還原安裝時停用的檔案分享（445 / 139）")
    args = parser.parse_args()
    if args.uninstall:
        return uninstall()
    if args.restore_smb:
        return restore_smb()
    return install(args)


if __name__ == "__main__":
    sys.exit(main())
