"""SmtpMailSender 的 mock 測試：確認 starttls / login / send_message 的呼叫順序與信件欄位。"""

import os
import ssl
import tempfile
import unittest
from unittest import mock

from honeypot.config import ConfigError, validate_config
from honeypot.notify import Event, Notifier, SmtpMailSender, tls_context
from tests.helpers import make_cfg


EMAIL_CFG = {
    "smtp_server": "smtp.example.com",
    "smtp_port": 587,
    "use_tls": True,
    "username": "bot@example.com",
    "password": "secret",
    "from_email": "honeypot@example.com",
    "to_emails": ["a@example.com", "b@example.com"],
    "timeout_seconds": 7,
}


class SmtpMailSenderTests(unittest.TestCase):
    @mock.patch("honeypot.notify.smtplib.SMTP")
    def test_sends_with_tls_and_login(self, smtp_cls):
        smtp = smtp_cls.return_value.__enter__.return_value
        SmtpMailSender(EMAIL_CFG)("主旨", "內文\n")

        smtp_cls.assert_called_once_with("smtp.example.com", 587, timeout=7)
        smtp.starttls.assert_called_once()
        ctx = smtp.starttls.call_args.kwargs.get("context")
        self.assertIsNotNone(ctx, "starttls() 不帶 context 就完全不驗憑證，冒充 relay 的人拿得到帳密")
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)
        smtp.login.assert_called_once_with("bot@example.com", "secret")
        smtp.send_message.assert_called_once()
        msg = smtp.send_message.call_args.args[0]
        self.assertEqual(msg["Subject"], "主旨")
        self.assertEqual(msg["From"], "honeypot@example.com")
        self.assertEqual(msg["To"], "a@example.com, b@example.com")
        self.assertEqual(msg.get_content(), "內文\n")

    @mock.patch("honeypot.notify.smtplib.SMTP")
    def test_no_tls_no_login_when_not_configured(self, smtp_cls):
        smtp = smtp_cls.return_value.__enter__.return_value
        cfg = dict(EMAIL_CFG, use_tls=False, username="", password="")
        SmtpMailSender(cfg)("s", "b")
        smtp.starttls.assert_not_called()
        smtp.login.assert_not_called()
        smtp.send_message.assert_called_once()

    @mock.patch("honeypot.notify.smtplib.SMTP")
    def test_notifier_uses_real_sender_by_default(self, smtp_cls):
        """沒注入 mail_sender 時，Notifier 真的會走 smtplib。"""
        smtp = smtp_cls.return_value.__enter__.return_value
        cfg = {"whitelist": [], "notify": {"cooldown_minutes": 0, "email": dict(EMAIL_CFG, enabled=True)}}
        notifier = Notifier(cfg)
        notifier.start()
        notifier.emit(Event(service="http", message="HTTP GET /x", source_ip="1.2.3.4", source_port=9,
                            details={"path": "/x"}))
        notifier.close()
        msg = smtp.send_message.call_args.args[0]
        self.assertIn("1.2.3.4", msg["Subject"])
        self.assertIn("HTTP GET /x", msg["Subject"])
        self.assertIn("path: /x", msg.get_content())


class TlsSettingTests(unittest.TestCase):
    def test_verify_is_default(self):
        ctx = tls_context({})
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_explicit_opt_out(self):
        ctx = tls_context({"tls_verify": False})
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)
        self.assertFalse(ctx.check_hostname)

    @mock.patch("honeypot.notify.smtplib.SMTP")
    def test_server_name_used_for_certificate_check(self, smtp_cls):
        """smtp_server 填 IP 時，憑證比對要用 tls_server_name。"""
        smtp = smtp_cls.return_value.__enter__.return_value
        seen = {}
        smtp.starttls.side_effect = lambda context: seen.setdefault("host", smtp._host)
        SmtpMailSender(dict(EMAIL_CFG, smtp_server="10.0.0.25", tls_server_name="relay.corp.local"))("s", "b")
        smtp_cls.assert_called_once_with("10.0.0.25", 587, timeout=7)
        self.assertEqual(seen["host"], "relay.corp.local")

    def test_strict_x509_off(self):
        """Python 3.13 預設的 X509 嚴格檢查會拒絕很多內部 CA（basicConstraints 沒標 critical），照提示填 CA 仍寄不出信。"""
        ctx = tls_context({})
        self.assertFalse(ctx.verify_flags & ssl.VERIFY_X509_STRICT)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_der_ca_file_rejected_at_startup(self):
        """Windows 憑證匯出精靈預設存 DER：啟動時就要說「要 PEM」，不是等到第一封告警寄不出去。"""
        with tempfile.NamedTemporaryFile("wb", suffix=".cer", delete=False) as fh:
            fh.write(b"\x30\x82\x01\x0a" + bytes(266))                 # DER 的 SEQUENCE 開頭，不是 PEM
        self.addCleanup(os.remove, fh.name)
        cfg = make_cfg(notify={"email": {"enabled": True, "smtp_server": "relay", "to_emails": ["a@b"],
                                         "tls_ca_file": fh.name}})
        with self.assertRaisesRegex(ConfigError, "PEM"):
            validate_config(cfg)

    def test_missing_ca_file_rejected_at_startup(self):
        cfg = make_cfg(notify={"email": {"enabled": True, "smtp_server": "relay", "to_emails": ["a@b"],
                                         "tls_ca_file": os.path.join(tempfile.gettempdir(), "no-such-ca.pem")}})
        with self.assertRaises(ConfigError):
            validate_config(cfg)


if __name__ == "__main__":
    unittest.main()
