"""resources.arsc 解析：现场构造最小表，不依赖样本 APK。"""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pwre import arsc  # noqa: E402
from pwre.errors import ReError  # noqa: E402


def string_pool(strings) -> bytes:
    """UTF-8 全局字符串池（flag 0x100），和 AXML 用的是同一种 ResStringPool。"""
    body, offsets = bytearray(), []
    for text in strings:
        offsets.append(len(body))
        raw = text.encode("utf-8")
        body += bytes([len(text), len(raw)]) + raw + b"\x00"
    while len(body) % 4:
        body += b"\x00"
    start = 28 + 4 * len(strings)
    head = struct.pack("<HHIIIIII", 0x0001, 28, start + len(body), len(strings), 0, 0x100, start, 0)
    return head + b"".join(struct.pack("<I", item) for item in offsets) + bytes(body)


def _entry(data_type: int, data: int, complex_: bool = False) -> bytes:
    """ResTable_entry（8 字节）+ Res_value（8 字节）；复杂资源只留 flags 供跳过。"""
    head = struct.pack("<HHI", 8, 0x0001 if complex_ else 0, 0)
    return head if complex_ else head + struct.pack("<HBBI", 8, 0, data_type, data)


def _type_chunk(type_id: int, blobs: list[bytes]) -> bytes:
    config = struct.pack("<I", 28) + b"\x00" * 24  # size + 全 0 = 默认配置
    offsets, at = [], 0
    for blob in blobs:
        offsets.append(at)
        at += len(blob)
    entries_start = 20 + len(config) + 4 * len(blobs)
    head = struct.pack(
        "<HHIBBHII", 0x0201, 20 + len(config), entries_start + at, type_id, 0, 0, len(blobs), entries_start
    )
    return head + config + b"".join(struct.pack("<I", item) for item in offsets) + b"".join(blobs)


def _package(package_id: int, name: str, children: bytes) -> bytes:
    type_pool, key_pool = string_pool(["string"]), string_pool([""])
    body = type_pool + key_pool + children
    head = struct.pack("<HHI", 0x0200, 288, 288 + len(body)) + struct.pack("<I", package_id)
    head += name.encode("utf-16-le").ljust(256, b"\x00")
    head += struct.pack("<IIIII", 288, 0, 288 + len(type_pool), 0, 0)
    return head + body


def build_table(package_id: int = 0x7F, package: str = "test.pkg") -> bytes:
    """一个 package / 一个 type：字符串、引用、复杂资源、int 各一条。"""
    strings = ["", "app_name", "人才助手"]
    target = (package_id << 24) | (1 << 16)
    blobs = [
        _entry(0x03, strings.index("人才助手")),  # …0000 直接字符串
        _entry(0x01, target),                      # …0001 引用 → …0000
        _entry(0x03, 0, complex_=True),            # …0002 bag/map：跳过
        _entry(0x10, 42),                          # …0003 int：不解析
    ]
    pkg = _package(package_id, package, _type_chunk(1, blobs))
    pool = string_pool(strings)
    return struct.pack("<HHII", 0x0002, 12, 12 + len(pool) + len(pkg), 1) + pool + pkg


class ArscTests(unittest.TestCase):
    def setUp(self):
        self.data = build_table()
        self.table = arsc.parse(self.data)

    def test_pool_and_package(self):
        self.assertEqual(self.table["packages"], {0x7F: "test.pkg"})
        self.assertIn("人才助手", self.table["strings"])
        self.assertEqual(self.table["resources"][0x7F010000], "人才助手")

    def test_resolve_string_reference_and_misses(self):
        self.assertEqual(arsc.resolve(0x7F010000, self.table), "人才助手")
        self.assertEqual(arsc.resolve(0x7F010001, self.table), "人才助手")  # 引用跟一层
        self.assertIsNone(arsc.resolve(0x7F010002, self.table))  # bag/map 跳过
        self.assertIsNone(arsc.resolve(0x7F010003, self.table))  # int 不是字符串
        self.assertIsNone(arsc.resolve(0x7F019999, self.table))
        self.assertIsNone(arsc.resolve(1, {}))

    def test_complex_resource_is_warned(self):
        self.assertEqual(len(self.table["warnings"]), 1)
        self.assertIn("复杂资源", self.table["warnings"][0])
        self.assertIn("0x7f010002", self.table["warnings"][0])

    def test_truncated_or_wrong_file_raises(self):
        for bad in (self.data[: len(self.data) // 2], b"\x03\x00\x08\x00" + b"\x00" * 20, b"\x00" * 8):
            with self.assertRaises(ReError):
                arsc.parse(bad)


if __name__ == "__main__":
    unittest.main()
