"""package.py：部署包的 _pth 要含 ..、執行期檔案（含密碼的 config.json、log）不能進 zip、
版本號兩個檔一起 +1、.bat 一律 CRLF。全部在暫存資料夾做，不下載、不碰 dist/。"""

from __future__ import annotations

import os
import tempfile
import unittest
import zipfile

import package

PTH = "python313.zip\n.\n\n# Uncomment to run site.main() automatically\n#import site\n"


class _Tmp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def _write(self, rel, text=""):
        path = os.path.join(self.tmp, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return path


class PthTests(_Tmp):
    def _embed_zip(self) -> str:
        path = os.path.join(self.tmp, "embed.zip")
        with zipfile.ZipFile(path, "w") as zf:
            zf.writestr("python313._pth", PTH)
            zf.writestr("python.exe", b"MZ")
        return path

    def _pth_lines(self, pth):
        with open(pth, encoding="utf-8") as fh:
            return fh.read().splitlines()

    def test_pth_gets_parent_dir(self):
        pth = package.extract_python(self._embed_zip(), os.path.join(self.tmp, "py"))
        lines = self._pth_lines(pth)
        self.assertIn("..", lines)
        self.assertIn("python313.zip", lines)            # 原本的內容留著

    def test_pth_parent_dir_added_once(self):
        target = os.path.join(self.tmp, "py")
        package.extract_python(self._embed_zip(), target)
        pth = package.extract_python(self._embed_zip(), target)
        self.assertEqual(self._pth_lines(pth).count(".."), 1)


class ZipTests(_Tmp):
    def test_runtime_files_not_zipped(self):
        out = os.path.join(self.tmp, "dist", "honeypot")
        for rel in ("main.py", "honeypot/__init__.py", "python/python.exe",
                    "config.json", "state.json", "state.json.tmp", "honeypot-2026-11-03.log", "honeypot.log"):
            self._write(os.path.join("dist", "honeypot", rel), "x")
        bundle = os.path.join(self.tmp, "b.zip")
        package.make_zip(out, bundle)
        names = {n.split("/", 1)[1] for n in zipfile.ZipFile(bundle).namelist()}
        self.assertEqual(names, {"main.py", "honeypot/__init__.py", "python/python.exe"})


class BumpTests(_Tmp):
    def setUp(self):
        super().setUp()
        self._write("honeypot/__init__.py", '"""x"""\n__version__ = "0.1.5"\n')
        self._write("pyproject.toml", '[project]\nname = "x"\nversion = "0.1.5"\nrequires-python = ">=3.12"\n')

    def test_bump_updates_both_files(self):
        self.assertEqual(package.bump_version(self.tmp, bump=True), "0.1.6")
        self.assertEqual(package.bump_version(self.tmp, bump=False), "0.1.6")
        with open(os.path.join(self.tmp, "pyproject.toml"), encoding="utf-8") as fh:
            self.assertIn('requires-python = ">=3.12"', fh.read())

    def test_mismatch_refused(self):
        self._write("pyproject.toml", 'version = "0.2.0"\n')
        with self.assertRaises(SystemExit):
            package.bump_version(self.tmp, bump=False)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CopyTests(_Tmp):
    def _root_with(self, bat: bytes) -> str:
        root = os.path.join(self.tmp, "src")
        for name in package.COPY_FILES:
            self._write(os.path.join("src", name), "x\n")
        for name in package.COPY_DIRS:
            self._write(os.path.join("src", name, "__init__.py"), "")
        for name in ("Setup.bat", "Uninstall.bat"):
            with open(os.path.join(root, name), "wb") as fh:
                fh.write(bat)
        return root

    def _copied(self, bat: bytes) -> bytes:
        out = os.path.join(self.tmp, "out")
        os.makedirs(out)
        package.copy_sources(self._root_with(bat), out)
        with open(os.path.join(out, "Setup.bat"), "rb") as fh:
            return fh.read()

    def test_lf_bat_packaged_as_crlf(self):
        """從 LF 的工作區打包（例如沒設 autocrlf 的 clone）：部署包裡的 .bat 照樣是 CRLF。"""
        lf = "@echo off\nrem 會（\necho 需要提權\n".encode("cp950")
        self.assertEqual(self._copied(lf), lf.replace(b"\n", b"\r\n"))

    def test_crlf_bat_left_alone(self):
        crlf = "@echo off\r\necho 需要提權\r\n".encode("cp950")
        self.assertEqual(self._copied(crlf), crlf)


class BatTests(unittest.TestCase):
    """Setup.bat / Uninstall.bat 的提權判斷（真正提權要在部署機上驗）。"""

    def _lines(self, name):
        with open(os.path.join(ROOT, name), "rb") as fh:
            text = fh.read().decode("cp950")
        return [line.strip() for line in text.splitlines() if not line.strip().lower().startswith("rem ")]

    def test_admin_check_does_not_need_server_service(self):
        """net session 要靠 Server 服務：精靈停用檔案分享之後它永遠失敗，.bat 就不斷用 UAC 重開自己。"""
        for name in ("Setup.bat", "Uninstall.bat"):
            with self.subTest(name):
                code = "\n".join(self._lines(name)).lower()
                self.assertNotIn(" session", code)
                self.assertIn("fltmc.exe", code)

    def test_repo_bat_files_are_crlf(self):
        """只有 LF 的 .bat，cmd 會從半行開始執行（.gitattributes 讓任何 checkout 都拿到 CRLF）。"""
        for name in ("Setup.bat", "Uninstall.bat"):
            with self.subTest(name), open(os.path.join(ROOT, name), "rb") as fh:
                data = fh.read()
                self.assertEqual(data.count(b"\n"), data.count(b"\r\n"))

    def test_relaunch_happens_once(self):
        for name in ("Setup.bat", "Uninstall.bat"):
            with self.subTest(name):
                lines = self._lines(name)
                self.assertTrue(any("-ArgumentList 'elevated'" in line for line in lines))
                self.assertIn('if "%~1"=="elevated" (', lines)


if __name__ == "__main__":
    unittest.main()
