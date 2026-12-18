# Honeypot

只用 Python 標準庫的低互動蜜罐。監聽 28 個駭客常掃的 port（HTTP、HTTPS、MSSQL、SSH、RDP、SMB、MySQL、
Redis、Telnet、FTP、SMTP、DNS、SNMP……完整清單見下表），有人連進來就寫 log、寄 Email。
沒有資料庫、沒有管理網頁、沒有第三方套件、不需要憑證。

設計目標：**當 Windows 服務跑在離線的 DMZ 機器上**。部署包自帶 Python，複製資料夾就能跑。

> ⚠️ 蜜罐本身就是給人攻擊的。請只部署在你有權管理的網路，並與正式系統隔離。

## 部署到 DMZ（正式環境）

開發機（要能上網）做部署包：

```bat
python package.py              :: 版本號自動 +1（0.1.1 → 0.1.2），同步改 honeypot/__init__.py 與 pyproject.toml
python package.py --no-bump    :: 重做同一版，不改版本號
```

產出 `dist\honeypot-<版本>.zip`，裡面是 embeddable Python 加程式碼。啟動 log 的第一行會印版本，可對照 zip 檔名。帶到 DMZ 機器上：

1. 解壓到固定位置，例如 `C:\honeypot`。這台還有其他帳號能登入的話，先在系統管理員命令提示字元建好資料夾、
   鎖好權限再解壓：直接解壓到 `C:\` 底下的資料夾，在按 `Setup.bat` 之前任何帳號都能換掉裡面的檔案，
   精靈的權限鎖只改權限、不檢查內容。

   ```bat
   mkdir C:\honeypot
   icacls C:\honeypot /inheritance:r /grant:r *S-1-5-32-544:(OI)(CI)F *S-1-5-18:(OI)(CI)F
   tar -xf honeypot-<版本>.zip -C C:\
   C:\honeypot\Setup.bat
   ```

   這樣做的話第 2 步就是最後那行，在同一個命令提示字元裡跑（資料夾這時只有系統管理員打得開，
   在檔案總管按兩下會跳「沒有權限」，別按「繼續」：按了那個帳號會拿到整個資料夾的完全控制）。
2. **按兩下 `Setup.bat`**。它會要求 UAC 提權，列出預設要開的全部 port 並只問「不想開哪些」，再問白名單、SMTP 伺服器與收件者、
   heartbeat 時間，寫出 `config.json`、寄一封測試信、停掉舊服務（如果有）、自動把綁不到的 port 關掉、登錄成服務、加防火牆規則、
   啟動服務、印出最近的 log。綁不到的 port 只會在 `config.json` 裡被改成 `enabled: false`，檔案其他內容（包括留空的密碼）不動。
   445 / 139 被 Windows 檔案分享占著時會多問一題「要停用這台的檔案分享嗎」（預設不要），見下方「SMB（445 / 139）」。
   精靈一開始會把**這個資料夾鎖成只有 Administrators 與 SYSTEM 能改**：解壓到 `C:\` 底下的資料夾預設繼承
   「Authenticated Users：修改」，任何登入帳號都能改程式、以 LocalSystem 執行，也讀得到 `config.json` 裡的 SMTP 密碼。
   一般使用者只留「列出資料夾」與執行 `Setup.bat`、`Uninstall.bat`（有開 UAC 的管理員平常也是這個身分，
   不留的話檔案總管打不開資料夾）；`config.json`、`smb_backup.json` 讀不到，改設定要用系統管理員身分
   （記事本「以系統管理員身分執行」再開檔）。log 寫在 `logs` 資料夾，那裡一般使用者**唯讀**，平常不必提權就能看；
   log 裡沒有 SMTP 密碼，但有攻擊來源與它們送來的內容，這台任何能登入的帳號都看得到。
   取捨：讀得到 log 的帳號也能開著當天的檔不放、對它加鎖，讓服務寫不進去（服務會寄「寫不進 log」的系統通知，
   沒被冷卻、白名單擋下的事件照樣寄信）。有開 UAC 的管理員平常就是一般使用者身分，要不提權就能看 log 只能這樣開；
   蜜罐主機應該是專用機、只有管理員能登入。`logs` 若事先被放成連結（junction）或檔案，精靈會拒絕安裝。
   鎖不起來（例如資料夾在 FAT32 / exFAT 上）就不繼續安裝。
3. 之後開機自動啟動。再按一次 `Setup.bat` 可以保留或重做設定並重新登錄（會先停掉正在跑的服務再檢查 port）；
   `Uninstall.bat` 停止並移除服務（設定與 log 留著）；安裝時停用過檔案分享的話會問要不要還原。
4. **從 0.1.x 升級**：先 `sc stop Honeypot`、等 `sc query Honeypot` 顯示 `STOPPED`（服務在跑時 `python\` 底下的檔案被占用），
   再解壓覆蓋舊資料夾、按一次 `Setup.bat`、選「保留現有設定」（資料夾鎖過之後，
   覆蓋要在系統管理員命令提示字元用上面那行 `tar` 做，接著在同一個視窗跑 `Setup.bat`：
   覆蓋時兩個 .bat 可能被換成新檔、少了一般使用者的執行權限，精靈重新鎖一次就補回來）。設定檔沒寫到的服務會用預設值補、預設是開的，
   所以新版多出來的 port 會自動上線，被占用的（例如 RDP 的 3389、WinRM 的 5985、本機 SMTP 的 25）會被關掉並印出來。
   0.1.6 新增 21 / 23 / 25 / 587 / 8000 / 8080 / 8443 / 9200 / 7547 / 445 / 139，主機上有跑代理、應用程式伺服器或郵件服務的要特別看一下這段輸出。
   0.1.6 起 **STARTTLS 會驗 relay 的憑證**（以前完全不驗）：relay 用內部 CA 或自簽憑證、或 `smtp_server` 填 IP 的，
   升級後測試信會寄不出去並印出該填什麼（`tls_ca_file`、`tls_server_name`，見「設定檔」）。
   0.1.8 起 **log 改寫到 `logs` 資料夾**（一般使用者可讀）：保留現有設定時，`log_file` 還是舊預設 `honeypot.log` 的，
   精靈只改這一欄成 `logs/honeypot.log`；自己指定過路徑的不動。之前的 log 留在資料夾根目錄，要用系統管理員身分看，也不會被自動清理。

不想用精靈也可以手動做，效果相同：

```bat
copy config.example.json config.json
notepad config.json
python\python.exe main.py                    :: 前景試跑，Ctrl+C 結束
python\python.exe main.py --install-service  :: 系統管理員命令提示字元
sc start Honeypot
```

手動安裝時 `config.example.json` 的 smb / netbios 是開的：這台的檔案分享沒停用的話 445 / 139 綁不到，
每次啟動會各寄一封「無法監聽」。不打算讓蜜罐接手就把這兩個的 `enabled` 改成 `false`（精靈會自己處理）。

服務名稱 `Honeypot`，開機自動啟動、以 LocalSystem 執行、當掉自動重啟（5 秒、5 秒、60 秒）。
`sc stop Honeypot` 會走正常關機流程：停服務、寄「已關閉」通知、等信寄完。

離線機器注意：

- **SMTP 要走 DMZ 到得了的內部 relay**，`smtp_server` 填 IP，DMZ 不一定有 DNS。
- SMTP 密碼建議直接寫在 `config.json`：精靈鎖過權限後只有 Administrators 與 SYSTEM 讀得到。
  也可以用環境變數 `HONEYPOT_SMTP_PASSWORD`（服務以 LocalSystem 跑，要設成**系統**環境變數），但系統環境變數本機任何帳號都讀得到。
- 不需要 openssl、不需要憑證：443 只收 TLS ClientHello 就記錄，不握手（見下方「已知邊界」）。
- 設定檔寫錯時服務會啟動失敗，原因在當天的 `logs\honeypot-YYYY-MM-DD.log`。

Windows 沒有「低 port 要管理員」這回事，綁不上 80 / 443 / 1433 / 25 / 8080 通常是這四個原因：

- **port 已被佔用**：80 / 443 常是 http.sys 或 IIS，1433 是本機 SQL Server，21 是 IIS FTP，25 / 587 是本機 SMTP 服務或 Exchange，
  8080 / 8000 / 8443 常是代理或應用程式伺服器（Tomcat、Jenkins），445 / 139 是 Windows 檔案分享（見下方 SMB 一節）。
  `netstat -ano | findstr :80` 查 PID。Windows 上被別的程式獨占時錯誤碼也可能是 10013，不一定是下一條的保留區段
- **Hyper-V / WSL 保留了 port 區段**：症狀是 WinError 10013。`netsh int ipv4 show excludedportrange protocol=tcp` 查
- **防火牆沒放行**：服務不會跳出詢問視窗。`netsh advfirewall firewall add rule name="Honeypot" dir=in action=allow program="C:\honeypot\python\python.exe"`
- **設定檔的 interface 寫錯**

綁失敗的服務會寄一封通知並寫 ERROR（認得的錯誤會附「原因」：被占用、被系統保留、interface 寫錯，和上面的查法），其他服務照跑；全部失敗才會以 exit code 1 結束（服務模式下 SCM 會依重啟規則再試）。

## 開發機執行

需要 Python 3.12 以上。

```bat
python main.py --ports http=18080,https=18443,mssql=11433 --no-email --no-heartbeat
python -m unittest discover -s tests -t .
```

所有相對路徑（config.json、log、state）都以 `main.py` 所在資料夾為準，從服務或排程器啟動也不必填「開始位置」。
前景模式 Ctrl+C 結束，和 `sc stop` 一樣先停服務、寄「已關閉」通知、等信寄完才退出。

## 監聽哪些 port

預設全開。`config.json` 的 `services.<名稱>.enabled` 設 false 就不開，`port` 可改。

| 名稱 | Port | 做什麼 | 記到什麼 |
|---|---|---|---|
| `http` | 80 | 回一張靜態頁 | method、path、Host、User-Agent |
| `https` | 443 | 只收 ClientHello，不握手 | SNI、TLS 版本、cipher 數 |
| `winrm` / `winrm_https` | 5985 / 5986 | 同 HTTP / HTTPS | 同上 |
| `mssql` | 1433 | 收第一包 | TDS 封包型別、hex |
| `ssh` | 22 | 送 OpenSSH banner、收第一包 | client 版本字串 |
| `vnc` | 5900 | 送 RFB banner、收第一包 | client 版本 |
| `rdp` | 3389 | 收第一包 | `mstshash=` 後面的帳號 |
| `mysql` | 3306 | 送 MySQL greeting、收第一包 | 帳號、資料庫名、client 名稱 |
| `postgres` | 5432 | 對 SSLRequest 回一個 N、收第一包 | `user=`、`database=` |
| `oracle` | 1521 | 收第一包 | CONNECT_DATA 文字 |
| `redis` / `mongodb` / `ldap` / `ldaps` | 6379 / 27017 / 389 / 636 | 收第一包 | 可列印文字片段、hex |
| `dns` | 53 UDP | 收每個封包 | 查詢名稱與型別 |
| `snmp` | 161 UDP | 收每個封包 | 版本、community string |
| `ftp` | 21 | 送 FTP banner、收第一包 | `USER` 後面的帳號 |
| `telnet` | 23 | 送 `login:` 提示、略過 IAC 協商、收帳號那包 | 帳號 |
| `smtp` / `submission` | 25 / 587 | 送 SMTP banner、收第一包 | `EHLO` / `HELO` 帶的主機名 |
| `http_8080` / `http_8000` | 8080 / 8000 | 同 HTTP | 同 HTTP |
| `https_8443` | 8443 | 同 HTTPS | 同 HTTPS |
| `elasticsearch` | 9200 | 同 HTTP（ES 是 HTTP API） | method、path（例如 `GET /_cat/indices`） |
| `tr069` | 7547 | 同 HTTP（TR-069 / CWMP 走 HTTP） | method、path、User-Agent |
| `smb` | 445 | 收 SMB Negotiate | SMB1 / SMB2、要求的方言；只要 SMBv1 的標「只要 SMBv1」（EternalBlue 類掃描） |
| `netbios` | 139 | 回 NetBIOS 工作階段、收 SMB Negotiate | 對方的 NetBIOS 電腦名稱，其餘同 `smb` |

沒加的：135（RPC 端點對應程式，Windows 自己要用，放不出來）。

主機自己要用的服務占著的 port 偵測不到是正常的，例如管理用的遠端桌面 3389：安裝精靈會自動把它關掉並印出來。
要偵測就得把那個服務改到別的 port，這不在本程式的範圍。

### SMB（445 / 139）

445 / 139 平常被 Windows 自己的檔案分享占著。安裝精靈偵測到綁不上時會問「要停用這台的檔案分享嗎」（預設不要）：

- 選「要」：把 Server 服務（`LanmanServer`）與 SMB 驅動（`srv2`）設成停用並停止，所有網卡的 NetBIOS over TCP/IP 關掉。
  代價是這台不能再分享資料夾給別人、`C$` 這類管理分享消失；遠端桌面、這台連出去存取別台不受影響。
- 改之前的原始設定存在 `smb_backup.json`（已經有就不覆蓋）。`Uninstall.bat` 會問要不要照它還原；
  只想還原不移除服務：系統管理員執行 `python\python.exe setup.py --restore-smb`，它會先確認 `smb_backup.json` 讀得了，
  再把 smb / netbios 設成 `enabled=false`、停掉正在跑的蜜罐讓出 445 / 139，還原後再啟動蜜罐
  （原本就停著的不啟動；設定裡已經沒有其他服務的也不啟動，並提醒你開別的服務或移除）。
  任何一步失敗就印出原因、`smb_backup.json` 留著，處理後再執行一次。Server 服務原本就是停用的，還原後也保持停用。
- 改完當下 port 還放不出來（驅動要重開機才卸載）時，`config.json` 裡保持開啟、精靈最後提醒重開機；重開機前服務會為它們各寄一封「無法監聽」。
  只剩這兩個 port 可用時，服務登錄好但這次不啟動，重開機後自動啟動。重開機前再跑精靈不會再問一次，這兩個保持開啟；
  重開機後還被占著（例如之後才裝的網卡，NetBIOS 預設是開的）就照常再問一次。
- 選「不要」：和其他被占用的 port 一樣自動關掉。

## 設定檔

| 區塊 | 欄位 | 說明 |
|---|---|---|
| 頂層 | `log_file`, `state_file` | log 路徑、heartbeat 狀態檔路徑 |
| `log_rotate` | `keep_days`, `daily_max_mb` | 保留天數（預設 1827 = 5 年，更舊的自動刪）與單日上限（預設 50 MB，超過當天不再寫入並寄一封系統通知；寄信不受影響）。當天的 log 檔開不了（唯讀、被別的程式鎖住）也會寄通知 |
| `services.<name>` | `enabled`, `port`, `interface` | 每個服務各自開關、port、綁定介面（只支援 IPv4）；名稱見上表 |
| `http_response` | `status`, `server_header`, `body` | HTTP 回的靜態頁 |
| `whitelist` | 陣列 | IP 或 CIDR。名單內的來源照樣寫 log，但不寄信 |
| `notify.cooldown_minutes` | 數字 | 同一個來源 IP 在這段時間內只寄一封，後續只寫 log。0 表示不合併 |
| `notify.email` | SMTP 設定 | `enabled` 為 false 時完全不寄信。密碼可改用環境變數 `HONEYPOT_SMTP_PASSWORD` |
| `notify.email` | `tls_verify`, `tls_ca_file`, `tls_server_name` | STARTTLS 預設驗憑證。內部 CA 簽的填 CA 憑證檔（Base-64 / PEM；Windows 匯出預設的 DER 會在啟動時被擋下）；`smtp_server` 填 IP 時填憑證上的主機名；確定接受被冒充的風險才把 `tls_verify` 設 false |
| `heartbeat` | `enabled`, `time` | 每天 `HH:MM` 後寄一封「正常運行」；已寄日期存在 `state_file`，不回寫 config |

設定檔缺的欄位會用預設值補。port、白名單、時間格式、log 輪替寫錯會在啟動時直接報錯。

## 會寄哪些信

| 時機 | 主旨 |
|---|---|
| 蜜罐被連（非白名單、非冷卻中） | `[蜜罐] [主機名] http 來自 1.2.3.4：HTTP GET /probe` |
| 程式啟動 | `[蜜罐] [主機名] 蜜罐已啟動` |
| 某服務綁 port 失敗 | `[蜜罐] [主機名] 服務 http 無法監聽 port 80` |
| 所有服務都失敗 | 寄完通知後以 exit code 1 結束，不會空跑 |
| 每日 heartbeat | `[蜜罐] [主機名] Heartbeat：蜜罐正常運行` |
| 正常結束（Ctrl+C 或 sc stop） | `[蜜罐] [主機名] 蜜罐已關閉` |

一條連線只寄一封。TCP 的冷卻以來源 IP 為鍵；UDP（DNS / SNMP）的來源 IP 可以偽造，所以冷卻改以服務為鍵：
`dns` 整個 port 在 `cooldown_minutes` 內只寄一封、`snmp` 另算，每個封包照樣寫 log。
各服務帶的欄位見「監聽哪些 port」。對方送來的文字（DNS 名稱、SNMP community、SNI、path）裡的控制字元會被換成「.」再進 log 與信件。

## log 格式

一天一個檔：`log_file` 預設 `logs/honeypot.log`，實際檔名是 `logs\honeypot-2026-11-01.log`。清理依檔名的日期判斷，舊版留下的 `honeypot.log`、`honeypot.log.1` 等不會被動到，要自己刪。

```
[2026-11-01 14:03:12] [WARNING] [http] [1.2.3.4:51234] HTTP GET /probe | method='GET' path='/probe' user_agent='curl/8.0' host='x' port=80 (已寄信)
[2026-11-01 14:03:25] [WARNING] [https] [1.2.3.4:51240] TLS ClientHello SNI=www.example.com | bytes=517 record_version='TLS 1.0' hello_version='TLS 1.2' cipher_count=17 sni='www.example.com' versions=['TLS 1.3', 'TLS 1.2'] port=443 (冷卻中，不寄信)
[2026-11-01 14:03:40] [WARNING] [http] [10.0.0.5:4000] HTTP GET / | ... (白名單，不寄信)
[2026-11-01 14:04:01] [WARNING] [mssql] [1.2.3.4:51300] MSSQL TDS Pre-Login | bytes=47 head_hex='12 01 00 2f ...' tds_type='Pre-Login' tds_length=47 port=1433 (冷卻中，不寄信)
```

括號裡是寄信決定：已寄信、未啟用寄信、白名單不寄信、冷卻中不寄信。寄信失敗會另外一行 ERROR。

## 測試

```bat
python -m unittest discover -s tests -t .
```

SMTP 寄信只有 mock 測試，真的能不能寄到要在目標機器上確認：
把 `notify.email.enabled` 改 true 後用高 port 前景啟動（同上面開發機那行），`curl http://127.0.0.1:18080/` 一次，log 那行結尾應該是「已寄信」而不是「寄信失敗」。

Windows 服務的測試只能跑到「沒有管理員也能驗」的部分（狀態機、結構大小、非 SCM 啟動會回 1063）。
真正的 `sc create / start / stop` 要在系統管理員的命令提示字元手動做一次。

## 架構

```
main.py                 CLI、前景與服務兩種模式共用的啟動與收尾流程
setup.py / Setup.bat    安裝精靈：問答產生 config.json、試寄信、檢查 port、登錄並啟動服務
Uninstall.bat           停止並移除服務
package.py              做離線部署包（embeddable Python + 程式碼）
honeypot/
  config.py             預設值、合併、驗證、白名單比對
  notify.py             Event、Notifier（佇列 + worker）、SMTP
  heartbeat.py          每日 heartbeat、state 檔
  logfile.py            一天一檔 log、保留天數、單日上限
  winservice.py         ctypes 接 Windows SCM、sc.exe 安裝與移除
  services/base.py      TCP / UDP 監聽、socket 綁定規則（open_socket）、ByteReader、例外兜底
  services/__init__.py  名稱登錄表 CATALOG（名稱 → 說明、類別）、create_service()
  services/http.py      HTTP：解析 request、回靜態頁
  services/tls.py       HTTPS：只解析 ClientHello（SNI、版本），不握手、不需憑證
  services/mssql.py     收第一包、辨識 TDS 型別、斷線
  services/generic.py   SSH / RDP / MySQL / Redis / FTP / Telnet / SMTP……：profile 表，送 banner、收第一包
  services/udp.py       DNS / SNMP（UDP）
  services/smb.py       SMB（445 / 139）：解析 NetBIOS 工作階段與 SMB1 / SMB2 Negotiate
```

服務執行緒只負責 `notifier.emit(event)`，寄信在另一條執行緒排隊送，SMTP 慢不會卡住新連線。

## 自行修改

程式與測試都在這個 repo、MIT 授權，可以改成自己要的樣子，例如告警不寄 Email、改送 Teams。
根目錄的 `CLAUDE.md` 寫了架構與各模組職責、告警從哪裡送出、只用標準庫、怎麼跑測試、改動時不能破壞的安全設計；
在這個資料夾開 Claude Code 會自動讀它，自己改程式也可以拿它當導覽。

需要一台 **Windows** 開發機：Python 3.12 以上、git。做部署包時要能連 python.org 下載 embeddable Python
（不能上網就先在別台下載 `python-3.13.13-embed-amd64.zip`，帶過來用 `--zip` 指定）。

1. **取得原始碼**，先確認還沒改的時候測試全綠：

   ```bat
   git clone https://github.com/VincentLiang1/honeypot.git
   cd honeypot
   python -m unittest discover -s tests -t .
   ```

2. **用 Claude Code 說明想要的功能**：在這個資料夾開 Claude Code，用一般的話講清楚，例如
   「告警不要寄 Email，改送到 Teams 頻道的 webhook；webhook 網址寫在 config.json；安裝精靈要能設定並送一則測試訊息」。
   一併講清楚：取代 Email 還是並存、哪些通知要送（被連、啟動與關閉、heartbeat）、部署機連不連得到那個服務。
3. **讓它修改並跑一遍測試**：要它替新功能補測試、跑完整測試全綠才算完成（上面那行 `unittest`）。
   接著前景試跑一次：用測試用的設定、高 port 啟動（見「開發機執行」），另開視窗 `curl http://127.0.0.1:18080/`，
   確認 log 有那一行、新的通道真的收到。改完建議 `git commit`，之後才併得了上游的新版。
4. **做部署包**（自帶 Python 的那份）：

   ```bat
   python package.py
   python package.py --zip D:\python-3.13.13-embed-amd64.zip   :: 不能上網時，用事先下載的 zip
   ```

   產出 `dist\honeypot-<版本>.zip`：embeddable Python 加上你改過的程式碼，不含測試、`config.json`、log。
   打包會用包裡的 Python 從別的資料夾跑一次 `main.py --help`，跑不起來就不出 zip。
   每次打包版本號自動 +1（改 `honeypot/__init__.py` 與 `pyproject.toml`，啟動 log 第一行會印），一起 commit。
   自己的版本號和上游各自往上加，同號不代表同內容，部署紀錄以自己的 commit 為準。
5. **裝到已經在跑的蜜罐上**：在蜜罐主機的系統管理員命令提示字元，先停服務、等它停好，再解壓覆蓋、重跑精靈：

   ```bat
   sc stop Honeypot
   sc query Honeypot
   tar -xf honeypot-<版本>.zip -C C:\
   C:\honeypot\Setup.bat
   ```

   `sc query` 顯示 `STOPPED` 才解壓（服務要先寄完「已關閉」通知，最多約一分鐘）：服務還在跑時 `python\` 底下的檔案被占用，
   會覆蓋失敗或只覆蓋一半。精靈裡選「保留現有設定」，它會停掉舊服務、重新檢查 port、登錄並啟動新版。
   - **設定檔與 log 會保留**：部署包裡沒有 `config.json`、`state.json`、`smb_backup.json`、log，解壓只新增與覆蓋程式檔，
     不會動到它們；`logs` 裡的舊 log 照保留天數（`log_rotate.keep_days`）清理。
   - 新功能需要新的設定欄位（例如 webhook 網址）：舊的 `config.json` 沒寫的欄位會用程式裡的預設值補，不會寫回檔案。
     要改就以系統管理員身分編輯 `config.json` 加上那幾欄再跑 `Setup.bat`；或在精靈裡選「不保留」重新問答（會覆蓋整份 `config.json`）。
   - 改名或刪掉的程式檔，舊的那份會留在資料夾裡（解壓只新增與覆蓋、不刪檔），不會被載入、不影響執行。
   - 要退回上一版：用同樣步驟解壓上一版的 zip。

最後兩件事：

- **上游出新版時**，要自己把改動併進新版（例如 `git pull` 上游、解衝突），再跑一次完整測試、重新打包。
  新版改到你也改過的地方時，可以請 Claude Code 對照兩邊的差異合併。
- **改動大的**（新的通知通道、新服務、碰到網路連線、權限、安裝精靈），部署前建議再做一次程式審查與資安審查，
  例如在 Claude Code 裡用 `/code-review` 與 `/security-review`，對照 `CLAUDE.md` 的「不能破壞的安全設計」逐條確認。

## 已知邊界

- 只綁 IPv4。
- 每個服務同時最多處理 256 條連線（超過的連上就斷，log 每分鐘最多記一行），每條連線最多 15 秒。
  監聽執行緒若意外結束會寄一封「服務 X 停止監聽」，重啟服務即可恢復。
- 事件訊息最多 200 字、每個文字欄位（path、User-Agent、SNI……）最多 300 字，超過的截斷並註明原長，
  免得幾百個超長請求就寫滿當天的 log 上限。啟動、關閉這類系統通知是程式自己產生的，不截。
- HTTPS 不做 TLS 握手，所以拿得到 SNI 與 TLS 版本，拿不到握手之後才加密送來的 path 與 User-Agent。
- MSSQL 只記第一包，不回 prelogin，所以拿不到帳號。
- UDP（DNS / SNMP）沒有握手，來源 IP 可以偽造，所以冷卻以服務為鍵而不是 IP：冷卻期內同一個 port 不管多少來源都只寄一封，
  代價是第二個真正的來源要等冷卻過了才會收到信（log 裡都有）。`cooldown_minutes` 設 0 會回到每個封包一封，不建議。
- heartbeat 規則是「今天沒寄過且已過設定時間就寄」，所以程式在設定時間之後啟動會補寄當天那封。

## 設計取捨

- 刻意不做：管理網頁、資料庫、第三方套件（Flask / SQLAlchemy / gevent 之類）、自簽憑證
- 每條連線只發一筆告警；寄信走背景佇列，不卡住服務；程式不回寫 config，執行期狀態另存 state 檔
- 功能重點：HTTPS 免憑證記 SNI、同 IP 冷卻合併、啟動失敗即退出、Windows 服務模式、log 輪替、離線部署包

## 授權

MIT，見 [LICENSE](LICENSE)。
