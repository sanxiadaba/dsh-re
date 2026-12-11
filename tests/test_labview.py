"""LabVIEW RSRC/LLB/VICD 解析：用真实样本切片做夹具，不联网、不开 GUI。

夹具说明见 ``tests/fixtures/labview/README.md``：
``sample.vi`` 是真实 VI，``sample.llb`` 是用模块自己的 writer 把 3 个真实
VI/控件打成的 LVAR 容器，用来做读写往返。
"""

import io
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from pwre import labview  # noqa: E402
from pwre.errors import ReError  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "labview"
SAMPLE_VI = FIXTURES / "sample.vi"
SAMPLE_LLB = FIXTURES / "sample.llb"

# 真实样本里的块（Space Constant.vi，LV13 编译）
VI_IDENTS = [
    "LVSR", "RTSG", "OBSG", "CCST", "LIvi", "CONP", "TM80", "DFDS",
    "LIds", "VICD", "GCDI", "vers", "SCSR", "DLDR", "FPTD", "CPMp",
    "IPSR", "GCPR", "BDPW", "VITS", "VCTP",
]

# sample.llb 里打包的 3 个真实文件（条目名, 字节数）
LLB_ENTRIES = [
    ("Space Constant.vi", 2570),
    ("Registry View.ctl", 3702),
    ("Three Button Dialog.vi", 5039),
]


def lvzp_payload(container_bytes):
    """从 LLB 容器里取 LVzp 段的原始（仍加密的）载荷。"""
    container = labview.read_container(container_bytes)
    for block in container.blocks:
        if block.ident == "LVzp":
            return block.sections[0].data
    raise AssertionError("容器里没有 LVzp 块")


def patch_u32(data, offset, value):
    """就地改一个大端 u32，用来造损坏样本。"""
    buf = bytearray(data)
    buf[offset : offset + 4] = struct.pack(">I", value & 0xFFFFFFFF)
    return bytes(buf)


def malicious_zip(entries):
    """现场打一个含恶意路径的 zip（不加密，直接喂 extract_zip）。"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, payload in entries:
            zf.writestr(name, payload)
    return buf.getvalue()


class RsrcContainerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vi = SAMPLE_VI.read_bytes()
        cls.llb = SAMPLE_LLB.read_bytes()

    def test_is_rsrc(self):
        self.assertTrue(labview.is_rsrc(self.vi))
        self.assertTrue(labview.is_rsrc(self.llb))
        self.assertTrue(labview.is_rsrc(self.vi[:32]))
        self.assertFalse(labview.is_rsrc(b""))
        self.assertFalse(labview.is_rsrc(b"PK\x03\x04" + b"\x00" * 28))
        self.assertFalse(labview.is_rsrc(self.vi[:20]))

    def test_vi_container(self):
        container = labview.read_container(self.vi)
        self.assertEqual(container.fmtver, 3)
        self.assertEqual(container.file_type, "LVIN")
        self.assertEqual(container.creator, "LBVW")
        self.assertEqual([block.ident for block in container.blocks], VI_IDENTS)

        vicd = next(block for block in container.blocks if block.ident == "VICD")
        self.assertEqual(len(vicd.sections), 1)
        self.assertEqual(vicd.sections[0].idx, 0)
        self.assertEqual(vicd.sections[0].size, 695)  # zlib 压缩后的存储长度
        self.assertEqual(len(vicd.sections[0].data), 695)

        # 每个段的 data 必须和声明的 size 对得上
        for block in container.blocks:
            for section in block.sections:
                self.assertEqual(len(section.data), section.size)

        # LVSR 段名来自信息区段名区（Pascal 串）
        lvsr = next(block for block in container.blocks if block.ident == "LVSR")
        self.assertEqual(lvsr.sections[0].name_offset, 0)
        self.assertEqual(lvsr.sections[0].name, "Space Constant.vi")

    def test_llb_container(self):
        container = labview.read_container(self.llb)
        self.assertEqual(container.file_type, "LVAR")
        self.assertEqual(container.creator, "LBVW")
        self.assertEqual([block.ident for block in container.blocks], ["LVzp"])
        section = container.blocks[0].sections[0]
        self.assertEqual(section.idx, 0)
        self.assertGreater(section.size, 10000)  # 10 KB 级的真实切片
        self.assertEqual(len(section.data), section.size)
        decrypted = labview.lvzp_decrypt(section.data)
        self.assertEqual(decrypted[:4], b"PK\x03\x04")

    def test_unknown_block_is_kept(self):
        """不认识的 ident 也要能原样列出来（CLI 再决定跳过不跳过）。"""
        payload = b"hello"
        data = labview.pack_container([("ZZZZ", [payload]), ("LVzp", [b"PK\x03\x04"])])
        container = labview.read_container(data)
        self.assertEqual([block.ident for block in container.blocks], ["ZZZZ", "LVzp"])
        self.assertEqual(container.blocks[0].sections[0].data, payload)

    def test_roundtrip_is_byte_stable(self):
        container = labview.read_container(self.llb)
        self.assertEqual(labview.pack_container(container.blocks), self.llb)


class LvzpTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vi = SAMPLE_VI.read_bytes()
        cls.llb = SAMPLE_LLB.read_bytes()
        cls.encrypted = lvzp_payload(cls.llb)
        cls.zip_bytes = labview.lvzp_decrypt(cls.encrypted)

    def test_xor_roundtrip_bytes(self):
        payload = bytes(range(256)) * 2 + b"LabVIEW LLB\x00\xff"
        self.assertEqual(labview.lvzp_encrypt(labview.lvzp_decrypt(payload)), payload)
        self.assertEqual(labview.lvzp_decrypt(labview.lvzp_encrypt(payload)), payload)
        self.assertEqual(labview.lvzp_decrypt(b""), b"")

    def test_xor_roundtrip_fixture(self):
        self.assertEqual(self.zip_bytes[:4], b"PK\x03\x04")
        self.assertEqual(labview.lvzp_encrypt(self.zip_bytes), self.encrypted)
        self.assertEqual(labview.lvzp_decrypt(labview.lvzp_encrypt(self.zip_bytes)), self.zip_bytes)

    def test_zip_entries(self):
        entries = labview.zip_entries(self.zip_bytes)
        self.assertEqual([(name, size) for name, size, _off in entries], LLB_ENTRIES)
        for name, size, offset in entries:
            self.assertGreaterEqual(offset, 0)
            self.assertLess(offset + size, len(self.zip_bytes))
            self.assertEqual(len(self.zip_bytes[offset : offset + size]), size)
            # compress=False 用 ZIP_STORED，数据偏移处就是原文
            with zipfile.ZipFile(io.BytesIO(self.zip_bytes)) as zf:
                self.assertEqual(self.zip_bytes[offset : offset + size], zf.read(name))
        # 真实 VI 条目：切片必须和 sample.vi 完全一致
        first = entries[0]
        self.assertEqual(first[0], "Space Constant.vi")
        self.assertEqual(self.zip_bytes[first[2] : first[2] + first[1]], self.vi)

    def test_extract_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = labview.extract_zip(self.zip_bytes, Path(tmp) / "out")
            self.assertEqual(sorted(path.name for path in written), sorted(name for name, _ in LLB_ENTRIES))
            for path in written:
                self.assertTrue(path.is_file())
                self.assertTrue(path.resolve().is_relative_to((Path(tmp) / "out").resolve()))
            self.assertEqual((Path(tmp) / "out" / "Space Constant.vi").read_bytes(), self.vi)

    def test_extract_rejects_traversal(self):
        cases = [
            [("../escape.txt", b"x")],
            [("dir/../../escape.txt", b"x")],
            [("/absolute.txt", b"x")],
            [("C:/windows.txt", b"x")],
            [("..\\escape.txt", b"x")],
        ]
        for entries in cases:
            with tempfile.TemporaryDirectory() as tmp:
                out = Path(tmp) / "out"
                with self.assertRaises(ReError):
                    labview.extract_zip(malicious_zip(entries), out)
                self.assertFalse((Path(tmp) / "escape.txt").exists())
                self.assertFalse((Path(tmp) / "absolute.txt").exists())

    def test_non_zip_raises(self):
        for bad in (b"", b"not a zip at all", b"\x00" * 128):
            with self.assertRaises(ReError):
                labview.zip_entries(bad)


class VicdTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vi = SAMPLE_VI.read_bytes()
        cls.parts = labview.vicd_parts(cls.vi)

    def test_parts(self):
        parts = self.parts
        self.assertGreater(len(parts["code"]), 0)
        self.assertIsInstance(parts["code"], bytes)
        # 本机真实样本（LV13/i386）头部 44 字节，机器码到补丁表为止
        self.assertEqual(parts["code_offset"], 44)
        self.assertEqual(len(parts["code"]), 900)
        # 符号表：有就是 str，没有就是 None（本机 LV13 样本没有）
        self.assertTrue(parts["map"] is None or isinstance(parts["map"], str))
        if parts["map"] is None:
            self.assertEqual(parts["map_offset"], 0)

    def test_code_and_map_helpers(self):
        self.assertEqual(labview.vicd_code(self.vi), self.parts["code"])
        self.assertEqual(labview.vicd_map(self.vi), self.parts["map"] or "")

    def test_vi_blocks(self):
        blocks = dict(labview.vi_blocks(self.vi))
        self.assertEqual(len(blocks), len(VI_IDENTS))
        self.assertEqual(blocks["LVSR"], 136)
        self.assertEqual(blocks["VICD"], 695)
        self.assertEqual(blocks["vers"], 60)  # 5 个 12 字节段

    def test_container_without_vicd_raises(self):
        with self.assertRaises(ReError):
            labview.vicd_parts(SAMPLE_LLB.read_bytes())

    def test_symbol_map_detected_when_appended(self):
        """真实样本没有符号表，但 footer 之后若附了链接器符号表要能认出来。"""
        container = labview.read_container(self.vi)
        vicd = next(block for block in container.blocks if block.ident == "VICD")
        section = vicd.sections[0]
        # VICD 段载荷 = u32 明文长度 + zlib 流
        raw = zlib.decompress(section.data[4:])
        symbol_map = b" 0001:00001C78       _Z17_InitCodePtrsProcPP13VICodePtrsRec\n"
        new_raw = raw + symbol_map
        new_payload = struct.pack(">I", len(new_raw)) + zlib.compress(new_raw)
        section.data = new_payload
        section.size = len(new_payload)

        rebuilt = labview.pack_container(container.blocks, file_type="LVIN")
        parts = labview.vicd_parts(rebuilt)
        self.assertIsInstance(parts["map"], str)
        self.assertIn("_Z17_InitCodePtrsProc", parts["map"])
        self.assertEqual(parts["map_offset"], len(raw))
        self.assertEqual(parts["code"], self.parts["code"])  # 机器码不受影响


class WriterTests(unittest.TestCase):
    def test_pack_llb_roundtrip(self):
        entries = [("dir/a.vi", b"AAA" * 100), ("b.ctl", bytes(range(64)))]
        data = labview.pack_llb(entries)
        container = labview.read_container(data)
        self.assertEqual(container.file_type, "LVAR")
        self.assertEqual([block.ident for block in container.blocks], ["LVzp"])
        decrypted = labview.lvzp_decrypt(container.blocks[0].sections[0].data)
        listed = [(name, size) for name, size, _off in labview.zip_entries(decrypted)]
        self.assertEqual(listed, [(name, len(payload)) for name, payload in entries])
        with tempfile.TemporaryDirectory() as tmp:
            written = labview.extract_zip(decrypted, tmp)
            self.assertEqual(len(written), 2)
            self.assertEqual((Path(tmp) / "dir" / "a.vi").read_bytes(), b"AAA" * 100)
            self.assertEqual((Path(tmp) / "b.ctl").read_bytes(), bytes(range(64)))

    def test_pack_llb_deflate(self):
        payload = b"LabVIEW" * 500
        data = labview.pack_llb([("x.vi", payload)], compress=True)
        section = labview.read_container(data).blocks[0].sections[0]
        self.assertLess(section.size, len(payload))  # 确实压过
        decrypted = labview.lvzp_decrypt(section.data)
        # 解压后大小照旧报 file_size；偏移处是压缩流，不能再按 size 直接切片
        self.assertEqual(labview.zip_entries(decrypted)[0][:2], ("x.vi", len(payload)))
        with tempfile.TemporaryDirectory() as tmp:
            written = labview.extract_zip(decrypted, tmp)
            self.assertEqual(written[0].read_bytes(), payload)

    def test_pack_llb_is_deterministic(self):
        entries = [("a.vi", b"abc"), ("b.vi", b"def")]
        self.assertEqual(labview.pack_llb(entries), labview.pack_llb(entries))

    def test_pack_container_preserves_real_data_region(self):
        """对真实 VI 重打包：数据区（段数据 + 对齐）应与 LabVIEW 写的逐字节一致。"""
        vi = SAMPLE_VI.read_bytes()
        container = labview.read_container(vi)
        rebuilt = labview.pack_container(container.blocks, file_type="LVIN")
        _, _, data_off, data_size = struct.unpack_from(">IIII", vi, 16)
        _, _, rdata_off, rdata_size = struct.unpack_from(">IIII", rebuilt, 16)
        self.assertEqual((rdata_off, rdata_size), (data_off, data_size))
        self.assertEqual(
            rebuilt[rdata_off : rdata_off + rdata_size],
            vi[data_off : data_off + data_size],
        )
        self.assertEqual(labview.vicd_code(rebuilt), labview.vicd_code(vi))

    def test_pack_container_requires_blocks(self):
        with self.assertRaises(ReError):
            labview.pack_container([])
        with self.assertRaises(ReError):
            labview.pack_container([("ZZZZ", [])])
        with self.assertRaises(ReError):
            labview.pack_llb([])

    def test_pack_container_rejects_traversal_names(self):
        for name in ("../x.vi", "/abs.vi", "C:/x.vi"):
            with self.assertRaises(ReError):
                labview.pack_llb([(name, b"x")])


class MalformedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vi = SAMPLE_VI.read_bytes()
        cls.info_off = struct.unpack_from(">I", cls.vi, 16)[0]

    def test_truncated_header(self):
        for bad in (b"", b"RSRC\r\n\x00\x03LVAR", self.vi[:16]):
            with self.assertRaises(ReError):
                labview.read_container(bad)

    def test_bad_signature(self):
        with self.assertRaises(ReError):
            labview.read_container(b"PK\x03\x04" + b"\x00" * 28)

    def test_absurd_info_size(self):
        bad = patch_u32(self.vi, 20, 0xFFFFFFFF)
        with self.assertRaises(ReError):
            labview.read_container(bad)

    def test_absurd_data_size(self):
        bad = patch_u32(self.vi, 28, 0xFFFFFFFF)
        with self.assertRaises(ReError):
            labview.read_container(bad)

    def test_absurd_block_count(self):
        bad = patch_u32(self.vi, self.info_off + 52, 0xFFFF)
        with self.assertRaises(ReError):
            labview.read_container(bad)

    def test_truncated_info_region(self):
        bad = self.vi[: self.info_off + 40]
        with self.assertRaises(ReError):
            labview.read_container(bad)

    def test_absurd_section_size(self):
        data = bytearray(labview.pack_llb([("a.vi", b"payload")]))
        data[32:36] = struct.pack(">I", 0x7FFFFFFF)  # 数据区第一段的长度字段
        with self.assertRaises(ReError):
            labview.read_container(bytes(data))

    def test_truncated_section_data(self):
        small = labview.pack_llb([("a.vi", b"x" * 200)])
        bad = small[: 32 + 4 + 10]  # 数据区只剩 10 字节，info 区全没了
        with self.assertRaises(ReError):
            labview.read_container(bad)


if __name__ == "__main__":
    unittest.main()
