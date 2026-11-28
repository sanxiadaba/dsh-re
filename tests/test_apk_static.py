"""APK 静态报告：应用名（arsc）+ --java/--smali 分派与缺引擎门。"""

import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from pwre import apk, cli  # noqa: E402
from pwre.errors import ReError  # noqa: E402
from test_arsc import build_table, string_pool  # noqa: E402

STRINGS = ["manifest", "package", "com.example.app", "application", "label", "Literal Name"]


def manifest_bytes(label_type: int = 0x01, label_value: int = 0x7F010000) -> bytes:
    """最小 AXML：<manifest package=…><application label=…/></manifest>。"""
    body = bytearray()
    for name, attrs in ((0, [(1, 0xFFFFFFFF, 0x03, 2)]),        # package="com.example.app"
                        (3, [(4, 0xFFFFFFFF, label_type, label_value)])):  # application label=…
        values = b"".join(struct.pack("<IIIHBBI", 0xFFFFFFFF, index, raw, 8, 0, kind, value)
                          for index, raw, kind, value in attrs)
        node = struct.pack("<IIHHHHHH", 0xFFFFFFFF, name, 20, 20, len(attrs), 0, 0, 0) + values
        body += struct.pack("<HHIII", 0x0102, 16, 16 + len(node), 1, 0xFFFFFFFF) + node
    pool = string_pool(STRINGS)
    return struct.pack("<HHI", 0x0003, 8, 8 + len(pool) + len(body)) + pool + bytes(body)


def write_apk(path: Path, label_type: int = 0x01, label_value: int = 0x7F010000,
              with_arsc: bool = True) -> Path:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", manifest_bytes(label_type, label_value))
        zf.writestr("classes.dex", b"dex\n035\x00")
        if with_arsc:
            zf.writestr("resources.arsc", build_table())
    return path


class ApkStaticTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.apk = write_apk(self.dir / "sample.apk")

    def tearDown(self):
        self.tmp.cleanup()

    def test_app_label_resolved_from_arsc(self):
        self.assertEqual(apk.analyze(self.apk)["manifest"]["app_label"], "人才助手")
        lines, _ = apk.report(self.apk)
        self.assertTrue(any("应用名" in line and "人才助手" in line for line in lines), lines)

    def test_label_fallbacks(self):
        plain = write_apk(self.dir / "plain.apk", with_arsc=False)
        self.assertEqual(apk.analyze(plain)["manifest"]["app_label"], "0x7f010000")
        literal = write_apk(self.dir / "literal.apk", label_type=0x03,
                            label_value=STRINGS.index("Literal Name"))
        self.assertEqual(apk.analyze(literal)["manifest"]["app_label"], "Literal Name")

    def test_truncated_zip_hint(self):
        broken = self.dir / "broken.apk"
        broken.write_bytes(b"PK\x03\x04" + b"\x00" * 64)
        with self.assertRaises(ReError) as ctx:
            apk.analyze(broken)
        self.assertIn("下载不完整", ctx.exception.hint)
        self.assertIn("字节数", ctx.exception.hint)
        self.assertEqual(cli.main(["apk", str(broken)]), 1)

    def test_java_without_jadx_exits_3(self):
        args = SimpleNamespace(path=str(self.apk), out=None, no_res=False)
        with mock.patch.object(apk.engines, "jadx_path", return_value=None):
            with self.assertRaises(ReError) as ctx:
                apk.cmd_apk_java(args)
        self.assertEqual((ctx.exception.code, "jadx" in ctx.exception.message), (3, True))

    def test_smali_without_apktool_exits_3(self):
        args = SimpleNamespace(path=str(self.apk), out=None)
        with mock.patch.object(apk.engines, "apktool_path", return_value=None):
            with self.assertRaises(ReError) as ctx:
                apk.cmd_apk_smali(args)
        self.assertEqual((ctx.exception.code, "apktool" in ctx.exception.message), (3, True))

    def test_cli_flags(self):
        with mock.patch.object(cli.apk, "cmd_apk_java", return_value=0) as java:
            self.assertEqual(cli.main(["apk", str(self.apk), "--java", "-o", str(self.dir / "o")]), 0)
        java.assert_called_once()
        self.assertEqual(cli.main(["apk", str(self.apk), "--java", "--smali"]), 2)
        self.assertEqual(cli.main(["apk", str(self.apk), "--no-res"]), 2)


if __name__ == "__main__":
    unittest.main()
