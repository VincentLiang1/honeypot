# CLAUDE.md

Honeypot：只用 Python 標準庫的低互動蜜罐。監聽 28 個常被掃的 port（TCP / UDP），有人連就寫 log、寄 Email。
設計目標是當 Windows 服務跑在離線的 DMZ 機器上；部署包自帶 embeddable Python，複製資料夾就能跑。
安裝、設定檔欄位、升級步驟都在 `README.md`；本檔寫給要修改程式的人（與 Claude Code 這類 AI 程式助理）。

## 跑起來與測試

```bat
python main.py --ports http=18080,https=18443,mssql=11433 --no-email --no-heartbeat   :: 前景、高 port、不寄信
python -m unittest discover -s tests -t .      :: 全套測試：改完一律跑，全綠才算完成
python package.py                              :: 做部署包（README「自行修改」第 4 步）
```

- 需要 Python 3.12 以上。測試不連網、不需要系統管理員，也不會動到這台的服務、防火牆與檔案分享
  （`setup.py` 的 sc / net / reg / netsh / icacls 走 `run_quiet()`，測試整個換掉；登錄與移除服務另走 `winservice.install()` /
  `uninstall()`，會直接跑 `sc.exe`，測試跑到那段要一起換掉）。新測試也要守這條：寄信、HTTP、系統指令一律 mock。
- 新功能要補測試。通知在 `tests/test_notify.py`、SMTP 在 `tests/test_smtp.py`、安裝精靈（`setup.py`）在 `tests/test_smb.py` 與
  `tests/test_more_services.py`。只能在 Windows 上驗的加 `unittest.skipUnless(sys.platform == "win32", …)`。
- 打包只能在 Windows 上做（會用包裡的 `python.exe` 跑一次驗證），每次 patch 版號 +1。

## 結構

| 檔案 | 職責 |
|---|---|
| `main.py` | CLI；前景與服務兩種模式共用 `_run`：讀設定 → 開 log → 啟動 Notifier → 綁 port → 等停止 → 收尾 |
| `setup.py`、`Setup.bat`、`Uninstall.bat` | 安裝精靈：問答寫 `config.json`、試寄信、鎖資料夾權限、檢查 port、登錄服務、防火牆規則 |
| `package.py` | 做離線部署包：embeddable Python + 程式碼 |
| `honeypot/config.py` | DEFAULTS、合併、啟動時驗證（寫錯就啟動失敗）、白名單比對、SERVICE_PORTS |
| `honeypot/notify.py` | `Event`（消毒與截短）、`Notifier`（佇列 + 一條 worker：寫 log、白名單、冷卻、寄信）、SMTP |
| `honeypot/logfile.py` | 一天一檔 log、保留天數、單日上限 |
| `honeypot/heartbeat.py` | 每日 heartbeat 與 state 檔 |
| `honeypot/winservice.py` | ctypes 接 Windows SCM、`sc.exe` 安裝與移除（不用 pywin32） |
| `honeypot/services/base.py` | TCP / UDP 監聽、`open_socket()`、連線上限與逾時、`recv_*` 收資料函式 |
| `honeypot/services/__init__.py` | 名稱登錄表 CATALOG（名稱 → 說明、類別） |
| `honeypot/services/{http,tls,mssql,generic,smb,udp}.py` | 各協定；`honeypot/services/generic.py` 的 PROFILES 是「送 banner、收第一包」類服務的表 |

加 port：`honeypot/config.py` 的 SERVICE_PORTS 與 `honeypot/services/__init__.py` 的 CATALOG 各加一行
（兩張表名稱不一致會在 import 時報錯），用 GenericService 的再到 PROFILES 加一筆；README 的 port 表一起改。
新的 `.py` 放在 `honeypot/` 底下會自動進部署包；放在根目錄要加進 `package.py` 的 COPY_FILES。

## 告警從哪裡送出（例如改送 Teams）

所有通知（被連、啟動與關閉、綁不到 port、監聽停止、heartbeat、寫不進 log）都走同一個出口：
服務只呼叫 `Notifier.emit(event)` 進佇列；worker 執行緒的 `Notifier._handle()` 寫 log、用 `_decide_mail()` 判斷要不要送
（`notify.email.enabled`、白名單、冷卻），要送就呼叫 `mail_sender(subject, body)`，主旨與內文由 `_subject()`、`_body()` 組。
主旨前綴 `[蜜罐]` 寫在 `_subject()` 與 `setup.py` 的 `test_mail()` 兩處。

新增或取代通道要動的地方：

1. `honeypot/notify.py`：寫一個和 `SmtpMailSender` 同介面的 callable（`(subject, body) -> None`，失敗就丟例外），
   在 `Notifier.__init__` 依設定選用；要和 Email 並存就包一個依序呼叫兩者的 sender。
   `mail_enabled` 目前只看 `notify.email.enabled`，關掉 Email 時 `_decide_mail()` 一律回 `disabled`，新通道要一起改這個判斷，
   log 結尾的「已寄信」等字樣（`_MAIL_LABEL`）與「寄信失敗」也跟著改。
2. `honeypot/config.py`：DEFAULTS 加新區塊（例如 `notify.teams` 的 `enabled`、`webhook_url`），`validate_config()` 檢查必填欄位與 `https://`。
3. `setup.py`：`build_config()` 的問答、`test_mail()` 的測試訊息（失敗會問要不要繼續安裝）、提到 SMTP 的提示文字；
   目前沒開 Email 時精靈會順便關掉 heartbeat，換通道後這段也要改。
4. `main.py` 的 `_load()`：`--no-email`（本機試跑用的「不送通知」）只關 `notify.email.enabled`，要一起關掉新通道，
   不然照上面那行試跑會送到正式頻道。兩處 `Notifier(cfg)`（前景、服務模式）會吃到 `__init__` 裡的選擇，不必改。
5. `config.example.json`、README 的「設定檔」與「會寄哪些信」兩張表。
6. 測試：決策邏輯照 `tests/test_notify.py` 注入假的 sender；網路那層照 `tests/test_smtp.py` mock 掉，不真的連外。

新通道必須：

- 只用標準庫：HTTP 用 `urllib.request`，payload 用 `json.dumps` 組，不用字串拼接（攻擊者的文字會進內容）。
- 網路 I/O 只在 Notifier 的 worker 執行緒做。只有一條 worker、佇列沒有上限、送失敗不記冷卻（下一個事件會再送）：
  逾時要短，而且要明顯小於 `winservice.SHUTDOWN_CLOSE_TIMEOUT`（15 秒，Windows 關機時給的時間），「已關閉」才送得出去；
  失敗就丟例外，讓 `_handle()` 記一行 ERROR，不要在 sender 裡重試。
- HTTPS 一律驗憑證：用 `ssl.create_default_context()`（內部 CA 可比照 `tls_context()` 讀 `tls_ca_file`）。
  不要直接沿用 `tls_context()`，它帶著 Email 專用、可以關掉驗證的 `tls_verify` 開關。
- webhook URL、token 是秘密：放 `config.json`，不寫進事件與 log。`_handle()` 會把例外訊息原文寫進 log，而 `logs` 一般使用者讀得到，
  所以丟出的例外也不能帶 URL。
- 對方送來的文字（path、SNI、DNS 名稱）只換掉了控制字元，其他原樣進內容。送到會解析 Markdown / HTML 的通道（例如聊天軟體的卡片）
  要用純文字欄位或自己跳脫，不然對方能塞進可點的連結。
- 部署機要連得到那個服務：DMZ 常常出不了外網，雲端通道要先確認路徑（或經內部 proxy）。

## 不能破壞的安全設計

- **收到的內容只解析、不執行**：不 `eval` / `exec`、不交給 shell 或 `subprocess`、不當檔名或路徑、
  不照它去連線（例如照 Host 標頭或 URL 連出去），回應一律是固定內容。
- **消毒集中在一處**：對方送來的 byte 進 `Event.message` / `details` 後，`Event.__post_init__` 把控制字元換成「.」
  （擋偽造 log 行與信件標頭換行），並截短：訊息最多 200 字、每個文字欄位最多 300 字
  （`system=True` 的系統事件是程式自己產生的，只消毒、不截）。
  新服務照樣建 `Event` 交給 Notifier，不要繞過它直接寫 log、組信件或寫別的檔。
- **每個門的連線上限與逾時**：`Service.max_clients = 256`（超過的連上就斷）、`connection_deadline = 15.0` 秒（整條連線的總時限）。
  收資料一律走 `recv_some()` / `recv_first()` / `recv_more()`（模組函式）或 `Service.recv_until()`，
  不要直接 `client.recv()`，不要寫沒有長度上限的讀取迴圈。
- **一條連線一個事件**；監聽與連線執行緒不做會阻塞的事（寄信、任何網路 I/O 都走 `emit()`）。
- **綁 port 一律走 `open_socket()`**：Windows 用 `SO_EXCLUSIVEADDRUSE`，不設 `SO_REUSEADDR`（Windows 上會讓綁 port 假成功）。只綁 IPv4。
- **HTTPS 不握手、不需要憑證**：443 只解析明文的 ClientHello（SNI、版本）。不要為了拿 path 把憑證加回來，離線機產不出憑證。
- **寄信驗郵件主機憑證**：STARTTLS 用 `tls_context()`（驗鏈與主機名）。不要改回不帶 context 的 `starttls()`。
- **程式資料夾權限鎖**：服務以 LocalSystem 執行，能改程式的人就等於拿到 SYSTEM。精靈的 `lock_folder()` 把資料夾鎖成
  只有 Administrators 與 SYSTEM 能改，一般使用者只能列出資料夾、執行兩個 `.bat`、唯讀 `logs`，`config.json` 讀不到。不要放寬。
- **秘密不落地到別處**：SMTP 密碼可來自環境變數 `HONEYPOT_SMTP_PASSWORD`；程式不回寫 `config.json`（執行期狀態寫 `state_file`），
  精靈的 `disable_in_config()` 只改 `enabled`，不把合併後的設定整份寫回。
- **Windows 服務的限制**：服務本體跑在 SCM 開的執行緒，`signal.signal` 只能在前景模式用；服務模式 `sys.stdout` 是 None，印東西要防；
  `notifier.start()` 之後的程式碼都要在 try/finally 內（通知執行緒不是 daemon，漏掉 `close()` 程式不會結束）。
- **相對路徑以 `main.py` 所在資料夾為準**（`main()` 開頭就 chdir）：從服務或排程器啟動時 CWD 是 System32。

## 其他約束

- 執行期只用 Python 標準庫，不加第三方套件：部署機離線，部署包只帶 embeddable Python。
- `.bat` 存成 cp950（Big5）無 BOM、CRLF；打包時會強制轉 CRLF。
- 註解、log、信件內容目前是繁體中文，識別字英文。
