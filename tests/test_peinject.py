"""``pwre.peinject`` 的字节级回归测试。

样本在测试时用 ``tests/fixtures/peinject/make_min_pe.py`` 现造（PE32 与 PE32+），
断言全部落在字节和语义上：结构体字段、跳板机器码、落盘长度、导入描述符顺序。
事故教训各有对应用例：

* 跳板写 RVA -> ``install_entry_stub`` 必须拒绝（0xC0000005）；
* 落盘长度短于 ``SizeOfRawData`` -> ``verify`` 必须报"截断"（"不是有效的 Win32 应用程序"）。
"""

import shutil
import struct
import sys
import unittest
from pathlib import Path

import pefile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures" / "peinject"))

import make_min_pe  # noqa: E402

from pwre import peinject  # noqa: E402
from pwre.errors import ReError  # noqa: E402

FILE_ALIGN = 0x200
IMAGE_SCN_MEM_EXECUTE = 0x20000000
DYNAMIC_BASE = 0x0040

SMOKE_KEYS = ("started", "exited", "exit_code", "crashed", "still_running", "killed")


class Layout:
    """测试自己按结构体再读一遍 PE，不借用被测模块的内部解析器。"""

    def __init__(self, data: bytes):
        self.data = data
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        self.e_lfanew = e_lfanew
        self.machine, self.num_sections = struct.unpack_from("<HH", data, e_lfanew + 4)
        self.size_optional = struct.unpack_from("<H", data, e_lfanew + 20)[0]
        self.characteristics = struct.unpack_from("<H", data, e_lfanew + 22)[0]
        self.opt = e_lfanew + 24
        magic = struct.unpack_from("<H", data, self.opt)[0]
        if magic not in (0x10B, 0x20B):
            raise AssertionError(f"bad magic {magic:#x}")
        self.bits = 32 if magic == 0x10B else 64
        self.entry = struct.unpack_from("<I", data, self.opt + 16)[0]
        self.image_base = struct.unpack_from(
            "<I" if self.bits == 32 else "<Q",
            data,
            self.opt + (28 if self.bits == 32 else 24),
        )[0]
        self.section_align, self.file_align = struct.unpack_from("<II", data, self.opt + 32)
        self.size_image = struct.unpack_from("<I", data, self.opt + 56)[0]
        self.size_headers = struct.unpack_from("<I", data, self.opt + 60)[0]
        self.dll_chars = struct.unpack_from("<H", data, self.opt + 70)[0]
        self.ddir = self.opt + (96 if self.bits == 32 else 112)
        self.sections = []
        table = self.opt + self.size_optional
        for index in range(self.num_sections):
            offset = table + index * 40
            name = data[offset:offset + 8].rstrip(b"\0").decode("latin-1")
            vsize, rva, raw_size, raw_offset, _a, _b, _c, _d, chars = struct.unpack_from(
                "<IIIIIIHHI", data, offset + 8
            )
            self.sections.append({
                "index": index,
                "name": name,
                "vsize": vsize,
                "rva": rva,
                "raw_size": raw_size,
                "raw_offset": raw_offset,
                "chars": chars,
                "header": offset,
            })

    def directory(self, index: int) -> tuple[int, int]:
        return struct.unpack_from("<II", self.data, self.ddir + index * 8)

    def section_containing(self, rva: int) -> dict:
        for section in self.sections:
            if section["rva"] <= rva < section["rva"] + max(section["vsize"], section["raw_size"]):
                return section
        raise AssertionError(f"RVA {rva:#x} 不在任何节内")

    def offset_of(self, rva: int) -> int:
        section = self.section_containing(rva)
        delta = rva - section["rva"]
        if delta >= section["raw_size"]:
            raise AssertionError(f"RVA {rva:#x} 落在节的虚拟尾部，没有落盘字节")
        return section["raw_offset"] + delta


def _cstr(data: bytes, offset: int) -> str:
    end = data.index(b"\0", offset)
    return data[offset:end].decode("latin-1")


def _pristine(bits: int = 32) -> bytes:
    return make_min_pe.build_pe32() if bits == 32 else make_min_pe.build_pe32plus()


# --------------------------------------------------------------------------
# verify
# --------------------------------------------------------------------------

class VerifyTests(unittest.TestCase):
    def test_pristine_pe32_is_ok(self):
        data = _pristine(32)
        report = peinject.verify(data)
        self.assertEqual(report["problems"], [])
        self.assertTrue(report["ok"])
        info = report["info"]
        self.assertEqual(info["format"], "PE32")
        self.assertEqual(info["bits"], 32)
        self.assertEqual(info["image_base"], 0x400000)
        self.assertEqual(info["entry_rva"], 0x1000)
        self.assertEqual(info["entry_va"], 0x401000)
        self.assertEqual(info["imports"], {"kernel32.dll": ["ExitProcess"]})
        self.assertFalse(info["has_reloc"])
        self.assertEqual([s["name"] for s in info["sections"]], [".text", ".rdata"])
        self.assertEqual(info["sections"][0]["raw_size"], FILE_ALIGN)
        self.assertEqual(info["directories"]["IMPORT"], {"rva": 0x2000, "size": 40})

    def test_pristine_pe32plus_is_ok(self):
        report = peinject.verify(_pristine(64))
        self.assertEqual(report["problems"], [])
        self.assertTrue(report["ok"])
        info = report["info"]
        self.assertEqual(info["format"], "PE32+")
        self.assertEqual(info["image_base"], 0x140000000)
        self.assertEqual(info["entry_va"], 0x140001000)
        self.assertEqual(info["imports"], {"kernel32.dll": ["ExitProcess"]})

    def test_truncated_raw_data_is_reported(self):
        pristine = _pristine(32)
        layout = Layout(pristine)
        last = layout.sections[-1]
        broken = pristine[:-7]   # 最后一节落盘数据少 7 字节
        self.assertLess(len(broken), last["raw_offset"] + last["raw_size"])
        report = peinject.verify(broken)
        self.assertFalse(report["ok"])
        self.assertTrue(report["problems"], "截断必须产生至少一条问题")
        self.assertTrue(
            any("截断" in p and "SizeOfRawData" in p for p in report["problems"]),
            report["problems"],
        )
        # 致命项排在最前，别让普通警告盖掉真正原因
        self.assertTrue(report["problems"][0].startswith("致命："))

    def test_entry_in_non_executable_section_is_reported(self):
        data = bytearray(_pristine(32))
        layout = Layout(data)
        struct.pack_into("<I", data, layout.opt + 16, 0x2000)   # 指向 .rdata
        report = peinject.verify(bytes(data))
        self.assertFalse(report["ok"])
        self.assertTrue(
            any("IMAGE_SCN_MEM_EXECUTE" in p for p in report["problems"]),
            report["problems"],
        )

    def test_unmapped_data_directory_is_reported(self):
        data = bytearray(_pristine(32))
        layout = Layout(data)
        struct.pack_into("<II", data, layout.ddir + 14 * 8, 0x2800, 0x10)  # COM_DESCRIPTOR
        report = peinject.verify(bytes(data))
        self.assertFalse(report["ok"])
        self.assertTrue(
            any("COM_DESCRIPTOR" in p and "没有被任何节映射" in p for p in report["problems"]),
            report["problems"],
        )

    def test_unmapped_hint_name_is_reported(self):
        data = bytearray(_pristine(32))
        layout = Layout(data)
        ilt_rva = 0x2000 + make_min_pe.ILT_OFFSET
        struct.pack_into("<I", data, layout.offset_of(ilt_rva), 0x2800)  # 指向未映射 RVA
        report = peinject.verify(bytes(data))
        self.assertFalse(report["ok"])
        self.assertTrue(
            any("hint/name" in p and "没有被任何节映射" in p for p in report["problems"]),
            report["problems"],
        )

    def test_unterminated_iat_is_reported(self):
        data = bytearray(_pristine(32))
        layout = Layout(data)
        rdata = layout.sections[-1]
        ilt_rva = 0x2000 + make_min_pe.ILT_OFFSET
        iat_rva = 0x2100
        struct.pack_into("<IIIII", data, layout.offset_of(0x2000), ilt_rva, 0, 0, 0x2048, iat_rva)
        start = rdata["raw_offset"] + (iat_rva - rdata["rva"])
        data[start:start + 0x100] = b"\xff" * 0x100   # 全是"按序号导入"，永远读不到 0
        report = peinject.verify(bytes(data))
        self.assertFalse(report["ok"])
        self.assertTrue(
            any("IAT 数组" in p and "越出" in p for p in report["problems"]),
            report["problems"],
        )

    def test_broken_dos_header_returns_problem_not_exception(self):
        report = peinject.verify(b"MZ" + b"\0" * 10)
        self.assertFalse(report["ok"])
        self.assertTrue(any("DOS 头" in p for p in report["problems"]), report["problems"])

    def test_e_lfanew_out_of_range_is_reported(self):
        data = bytearray(_pristine(32))
        struct.pack_into("<I", data, 0x3C, 0x10000)
        report = peinject.verify(bytes(data))
        self.assertFalse(report["ok"])
        self.assertTrue(any("e_lfanew" in p for p in report["problems"]), report["problems"])


# --------------------------------------------------------------------------
# add_import
# --------------------------------------------------------------------------

class AddImportTests(unittest.TestCase):
    def test_add_import_layout(self):
        pristine = _pristine(32)
        out, report = peinject.add_import(pristine, "licgate.dll", "CheckLicense")
        self.assertTrue(report["ok"])
        self.assertTrue(report["verify"]["ok"], report["verify"]["problems"])
        self.assertEqual(peinject.verify(out)["problems"], [])

        layout = Layout(out)
        section = layout.sections[-1]
        self.assertEqual(layout.num_sections, 3)
        self.assertEqual(section["name"], ".licgate")
        self.assertEqual(section["chars"] & 0xE0000000, 0xE0000000)   # RWX
        self.assertEqual(section["raw_size"] % layout.file_align, 0)
        # 落盘数据必须真的补齐：多一个字节都不行，少一个字节就是"不是有效 Win32 应用"
        self.assertEqual(section["raw_offset"] + section["raw_size"], len(out))
        self.assertEqual(len(out) % FILE_ALIGN, 0)

        # 导入目录指向新节
        import_rva, import_size = layout.directory(1)
        self.assertEqual(import_rva, section["rva"])
        self.assertGreaterEqual(import_rva, section["rva"])
        self.assertLess(import_rva, section["rva"] + section["vsize"])
        self.assertEqual(import_size, 3 * 20)   # 原 1 条 + 新 1 条 + 终止符

        # 描述符数组：原描述符原样复制，新描述符在倒数第二，最后是全 0 终止符
        pristine_layout = Layout(pristine)
        original_rva, _ = pristine_layout.directory(1)
        original = struct.unpack_from("<IIIII", pristine, pristine_layout.offset_of(original_rva))
        desc_off = layout.offset_of(import_rva)
        descs = [struct.unpack_from("<IIIII", out, desc_off + index * 20) for index in range(3)]
        self.assertEqual(descs[0], original)
        self.assertEqual(descs[2], (0, 0, 0, 0, 0))
        new = descs[1]
        self.assertEqual(_cstr(out, layout.offset_of(new[3])), "licgate.dll")

        # 新描述符的 ILT / IAT 各两项：hint/name RVA + 0
        ilt_rva, iat_rva = new[0], new[4]
        self.assertNotEqual(ilt_rva, 0)
        self.assertNotEqual(iat_rva, 0)
        self.assertGreaterEqual(ilt_rva, section["rva"])
        self.assertGreaterEqual(iat_rva, section["rva"])
        hint_rva = struct.unpack_from("<I", out, layout.offset_of(ilt_rva))[0]
        self.assertEqual(struct.unpack_from("<I", out, layout.offset_of(ilt_rva) + 4)[0], 0)
        self.assertEqual(struct.unpack_from("<I", out, layout.offset_of(iat_rva))[0], hint_rva)
        self.assertEqual(struct.unpack_from("<I", out, layout.offset_of(iat_rva) + 4)[0], 0)
        self.assertGreaterEqual(hint_rva, section["rva"])
        self.assertLess(hint_rva, section["rva"] + section["vsize"])
        self.assertEqual(struct.unpack_from("<H", out, layout.offset_of(hint_rva))[0], 0)
        self.assertEqual(_cstr(out, layout.offset_of(hint_rva) + 2), "CheckLicense")

        # 报告：IAT 是 VA，不是 RVA
        self.assertEqual(report["iat_rva"], iat_rva)
        self.assertEqual(report["iat_va"], layout.image_base + iat_rva)
        self.assertGreater(report["iat_va"], layout.image_base)
        self.assertTrue(report["iat_va_is_va"])
        self.assertIn("VA", report["iat_va_note"])
        self.assertEqual(report["section"]["rva"], section["rva"])
        self.assertEqual(report["import"]["descriptor_index"], 1)
        self.assertEqual(report["import"]["ilt_rva"], ilt_rva)
        self.assertEqual(report["import"]["iat_rva"], iat_rva)

        # 无 .reloc 的固定基址必须说清楚
        self.assertFalse(report["reloc"]["has_reloc"])
        self.assertFalse(report["reloc"]["relocatable"])
        self.assertIn("ImageBase", report["reloc"]["note"])

    def test_add_import_twice_keeps_all_descriptors(self):
        staged, _ = peinject.add_import(_pristine(32), "licgate.dll", "CheckLicense")
        out, report = peinject.add_import(staged, "other.dll", "GateCheck", section_name=".gate2")
        self.assertTrue(report["ok"])
        self.assertEqual(peinject.verify(out)["problems"], [])
        layout = Layout(out)
        self.assertEqual(layout.num_sections, 4)
        import_rva, import_size = layout.directory(1)
        self.assertEqual(import_size, 4 * 20)   # 2 原 + 1 新 + 终止符
        desc_off = layout.offset_of(import_rva)
        descs = [struct.unpack_from("<IIIII", out, desc_off + index * 20) for index in range(4)]
        self.assertEqual([_cstr(out, layout.offset_of(d[3])) for d in descs[:3]],
                         ["kernel32.dll", "licgate.dll", "other.dll"])
        self.assertEqual(descs[3], (0, 0, 0, 0, 0))
        imports = peinject.verify(out)["info"]["imports"]
        self.assertEqual(imports["other.dll"], ["GateCheck"])
        self.assertEqual(imports["licgate.dll"], ["CheckLicense"])

    def test_size_of_headers_is_bumped_for_new_section_header(self):
        data = bytearray(_pristine(32))
        layout = Layout(data)
        struct.pack_into("<I", data, layout.opt + 60, 0x1A0)   # 节表要写到 0x1B0，装不下
        out, report = peinject.add_import(bytes(data), "licgate.dll", "CheckLicense")
        self.assertTrue(report["headers_bumped"], report)
        self.assertEqual(report["size_of_headers"], FILE_ALIGN)
        new_layout = Layout(out)
        self.assertEqual(new_layout.num_sections, 3)
        self.assertEqual(new_layout.size_headers, FILE_ALIGN)
        table_end = new_layout.opt + new_layout.size_optional + 3 * 40
        self.assertLessEqual(table_end, new_layout.size_headers)
        self.assertEqual(new_layout.sections[0]["raw_offset"], FILE_ALIGN)  # 没有盖住第一个节
        self.assertEqual(peinject.verify(out)["problems"], [])

    def test_duplicate_section_name_is_rejected(self):
        staged, _ = peinject.add_import(_pristine(32), "licgate.dll", "CheckLicense")
        with self.assertRaises(ReError) as ctx:
            peinject.add_import(staged, "other.dll", "Gate")
        self.assertIn(".licgate", ctx.exception.message)
        self.assertTrue(ctx.exception.hint)

    def test_non_ascii_import_name_is_rejected(self):
        with self.assertRaises(ReError) as ctx:
            peinject.add_import(_pristine(32), "licgate.dll", "检查许可")
        self.assertIn("ASCII", ctx.exception.message)


# --------------------------------------------------------------------------
# install_entry_stub
# --------------------------------------------------------------------------

class InstallStubTests(unittest.TestCase):
    def _staged(self, bits=32):
        return peinject.add_import(_pristine(bits), "licgate.dll", "CheckLicense")

    def test_rva_is_rejected(self):
        """0xC0000005 的教训：跳板里写 RVA 必须当场拒绝。"""
        staged, report = self._staged()
        before = bytes(staged)
        with self.assertRaises(ReError) as ctx:
            peinject.install_entry_stub(staged, report["iat_rva"])
        self.assertIn("RVA", ctx.exception.message)
        self.assertTrue(ctx.exception.hint)
        self.assertIn("0xC0000005", ctx.exception.hint)
        self.assertEqual(staged, before, "拒绝时不应该改动任何字节")

    def test_stub_bytes_are_exact_and_absolute(self):
        staged, report = self._staged()
        patched, stub_report = peinject.install_entry_stub(staged, report["iat_va"])
        self.assertTrue(peinject.verify(patched)["problems"] == [])
        layout = Layout(patched)
        self.assertEqual(layout.entry, stub_report["stub"]["rva"])
        self.assertEqual(stub_report["stub"]["length"], 13)
        offset = layout.offset_of(layout.entry)
        iat_va = layout.image_base + report["import"]["iat_rva"]
        delta = report["entry_va"] - (layout.image_base + layout.entry + 13)
        expected = (
            b"\x60\xff\x15" + struct.pack("<I", iat_va)
            + b"\x61\xe9" + struct.pack("<i", delta)
        )
        self.assertEqual(bytes(patched[offset:offset + 13]), expected)
        self.assertEqual(bytes(patched[offset:offset + 13]).hex(), stub_report["stub"]["bytes"])
        self.assertEqual(stub_report["stub"]["va"], layout.image_base + layout.entry)
        self.assertEqual(
            stub_report["va_assertion"],
            f"iat_va({iat_va:#x}) == ImageBase({layout.image_base:#x}) "
            f"+ iat_rva({report['import']['iat_rva']:#x})",
        )
        # 操作数是 VA；如果误写成 RVA，就是那次 0xC0000005
        operand = struct.unpack_from("<I", patched, offset + 3)[0]
        self.assertEqual(operand, iat_va)
        self.assertNotEqual(operand, report["import"]["iat_rva"])
        # 跳转确实回到原入口
        rel = struct.unpack_from("<i", patched, offset + 9)[0]
        self.assertEqual(layout.entry + layout.image_base + 13 + rel, report["entry_va"])
        # 落盘长度仍是 FileAlignment 整数倍
        self.assertEqual(len(patched) % FILE_ALIGN, 0)
        # 跳板在可执行节里，入口点落在它身上
        section = layout.section_containing(layout.entry)
        self.assertEqual(section["name"], ".licgate")
        self.assertTrue(section["chars"] & IMAGE_SCN_MEM_EXECUTE)
        self.assertGreaterEqual(len(patched), section["raw_offset"] + section["raw_size"])
        # 用了绝对 VA，必须把 ASLR 关掉
        self.assertFalse(layout.dll_chars & DYNAMIC_BASE)
        self.assertTrue(stub_report["dynamic_base_cleared"])

    def test_extra_align_controls_placement_not_bytes(self):
        staged, report = self._staged()
        plain, plain_report = peinject.install_entry_stub(
            staged, report["iat_va"], extra_align=False)
        aligned, aligned_report = peinject.install_entry_stub(
            staged, report["iat_va"], extra_align=True)
        section_rva = report["section"]["rva"]
        self.assertEqual(plain_report["section"]["stub_offset"], report["section"]["vsize"])
        self.assertEqual(plain_report["stub"]["rva"], section_rva + report["section"]["vsize"])
        self.assertEqual(aligned_report["section"]["stub_offset"],
                         (report["section"]["vsize"] + 15) // 16 * 16)
        self.assertEqual(aligned_report["stub"]["rva"] % 16, 0)
        # 前 7 字节（pushad + call [va]）完全一致，只有 rel32 随落点变化
        self.assertEqual(bytes.fromhex(plain_report["stub"]["bytes"])[:7],
                         bytes.fromhex(aligned_report["stub"]["bytes"])[:7])
        self.assertTrue(peinject.verify(plain)["ok"])
        self.assertTrue(peinject.verify(aligned)["ok"])

    def test_oep_accepts_rva(self):
        staged, report = self._staged()
        patched, stub_report = peinject.install_entry_stub(
            staged, report["iat_va"], oep=report["entry_rva"])
        self.assertTrue(stub_report["oep"]["given_as_rva"])
        self.assertEqual(stub_report["oep"]["va"], report["entry_va"])
        self.assertEqual(peinject.verify(patched)["problems"], [])

    def test_non_executable_section_is_rejected(self):
        staged, report = self._staged()
        with self.assertRaises(ReError) as ctx:
            peinject.install_entry_stub(staged, report["iat_va"], section=".rdata")
        self.assertIn("IMAGE_SCN_MEM_EXECUTE", ctx.exception.message)
        self.assertTrue(ctx.exception.hint)

    def test_unmapped_iat_is_rejected(self):
        staged, report = self._staged()
        with self.assertRaises(ReError) as ctx:
            peinject.install_entry_stub(staged, report["image_base"] + 0x3F00)
        self.assertIn("没有被任何节映射", ctx.exception.message)

    def test_raw_data_grows_when_section_is_full(self):
        staged, report = self._staged()
        layout = Layout(staged)
        section = layout.sections[-1]
        data = bytearray(staged)
        struct.pack_into("<I", data, section["header"] + 8, section["raw_size"])  # VirtualSize 顶满
        patched, stub_report = peinject.install_entry_stub(bytes(data), report["iat_va"])
        self.assertTrue(stub_report["section"]["raw_grew"])
        self.assertEqual(stub_report["section"]["stub_offset"], section["raw_size"])
        self.assertEqual(stub_report["section"]["raw_size"], section["raw_size"] * 2)
        self.assertEqual(len(patched), section["raw_offset"] + section["raw_size"] * 2)
        self.assertEqual(len(patched) % FILE_ALIGN, 0)
        self.assertTrue(peinject.verify(patched)["ok"], peinject.verify(patched)["problems"])


    def test_non_x86_machine_is_rejected(self):
        staged, report = self._staged(64)
        layout = Layout(staged)
        data = bytearray(staged)
        struct.pack_into("<H", data, layout.e_lfanew + 4, 0xAA64)   # ARM64
        with self.assertRaises(ReError) as ctx:
            peinject.install_entry_stub(bytes(data), report["iat_va"])
        self.assertIn("x86/x64", ctx.exception.message)
        self.assertTrue(ctx.exception.hint)

    def test_growing_over_overlay_is_rejected(self):
        staged, report = self._staged()
        layout = Layout(staged)
        section = layout.sections[-1]
        data = bytearray(staged)
        struct.pack_into("<I", data, section["header"] + 8, section["raw_size"])  # 顶满
        data.extend(b"\xaa" * 16)   # 节后附加数据（overlay）
        with self.assertRaises(ReError) as ctx:
            peinject.install_entry_stub(bytes(data), report["iat_va"])
        self.assertIn("附加数据", ctx.exception.message)
        self.assertTrue(ctx.exception.hint)


# --------------------------------------------------------------------------
# inject
# --------------------------------------------------------------------------

class InjectTests(unittest.TestCase):
    def test_inject_pe32_end_to_end(self):
        pristine = _pristine(32)
        out, report = peinject.inject(pristine, "licgate.dll", "CheckLicense")
        self.assertTrue(report["ok"])
        self.assertTrue(report["verify"]["ok"], report["verify"]["problems"])
        self.assertEqual(peinject.verify(out)["problems"], [])

        layout = Layout(out)
        iat_va = layout.image_base + report["iat_rva"]
        self.assertEqual(report["iat_va"], iat_va)
        offset = layout.offset_of(layout.entry)
        delta = report["original_entry_va"] - (layout.image_base + layout.entry + 13)
        expected = (
            b"\x60\xff\x15" + struct.pack("<I", iat_va)
            + b"\x61\xe9" + struct.pack("<i", delta)
        )
        self.assertEqual(bytes(out[offset:offset + 13]), expected)
        self.assertEqual(struct.unpack_from("<I", out, offset + 3)[0], iat_va)   # ImageBase + RVA
        self.assertNotEqual(struct.unpack_from("<I", out, offset + 3)[0], report["iat_rva"])
        self.assertEqual(layout.entry + layout.image_base + 13 + struct.unpack_from("<i", out, offset + 9)[0],
                         report["original_entry_va"])
        self.assertEqual(layout.section_containing(layout.entry)["name"], ".licgate")

        # "不是有效的 Win32 应用程序"的教训：每个节的落盘数据和文件长度都对齐
        self.assertEqual(len(out) % FILE_ALIGN, 0)
        for section in layout.sections:
            self.assertLessEqual(section["raw_offset"] + section["raw_size"], len(out))
            self.assertEqual(section["raw_size"] % FILE_ALIGN, 0)

        # 原来那份 fixture 的导入还在，新导入可用 pefile 独立读到
        pe = pefile.PE(data=out)
        self.assertEqual([entry.dll.decode("latin-1") for entry in pe.DIRECTORY_ENTRY_IMPORT],
                         ["kernel32.dll", "licgate.dll"])
        self.assertEqual([imp.name.decode() for imp in pe.DIRECTORY_ENTRY_IMPORT[-1].imports],
                         ["CheckLicense"])
        self.assertEqual(pe.OPTIONAL_HEADER.AddressOfEntryPoint, layout.entry)
        # 绝对 VA 依赖固定基址：DYNAMIC_BASE 必须被清掉
        self.assertFalse(pe.OPTIONAL_HEADER.DllCharacteristics & DYNAMIC_BASE)
        self.assertTrue(report["dynamic_base_cleared"])
        self.assertEqual(report["reloc"]["image_base"], layout.image_base)

    def test_inject_pe32plus_uses_64bit_stub(self):
        out, report = peinject.inject(_pristine(64), "licgate.dll", "CheckLicense")
        self.assertTrue(report["verify"]["ok"], report["verify"]["problems"])
        self.assertEqual(report["bits"], 64)
        layout = Layout(out)
        offset = layout.offset_of(layout.entry)
        stub = bytes(out[offset:offset + 41])
        iat_va = layout.image_base + report["iat_rva"]
        self.assertEqual(len(stub), 41)
        self.assertEqual(stub[0:1], b"\x9c")             # pushfq，不是长模式下非法的 0x60
        self.assertEqual(stub[12:14], b"\x48\xb8")       # mov rax, imm64
        self.assertEqual(struct.unpack_from("<Q", stub, 14)[0], iat_va)
        self.assertEqual(stub[22:24], b"\xff\x10")       # call qword ptr [rax]
        self.assertEqual(stub[-5:-4], b"\xe9")
        delta = struct.unpack_from("<i", stub, 37)[0]
        self.assertEqual(layout.image_base + layout.entry + 41 + delta,
                         report["original_entry_va"])
        # x64 映像基址在 4GB 以上：这就是为什么不能用 32 位 disp 形式
        self.assertGreater(iat_va, 0xFFFFFFFF)
        pe = pefile.PE(data=out)
        self.assertEqual(pe.DIRECTORY_ENTRY_IMPORT[-1].dll,
                         b"licgate.dll")

    def test_inject_refuses_non_pe(self):
        with self.assertRaises(ReError) as ctx:
            peinject.inject(b"this is not a pe at all", "licgate.dll", "CheckLicense")
        self.assertTrue(ctx.exception.message)


# --------------------------------------------------------------------------
# rva/va helpers
# --------------------------------------------------------------------------

class AddressHelperTests(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(peinject.rva_to_va(0x400000, 0x1000), 0x401000)
        self.assertEqual(peinject.va_to_rva(0x400000, 0x401000), 0x1000)
        self.assertEqual(peinject.rva_to_va(0x140000000, 0x2000), 0x140002000)

    def test_va_to_rva_rejects_rva(self):
        with self.assertRaises(ReError) as ctx:
            peinject.va_to_rva(0x400000, 0x1000)
        self.assertIn("RVA", ctx.exception.message)
        self.assertIn("ImageBase", ctx.exception.hint)

    def test_section_for_rva(self):
        data = _pristine(32)
        text = peinject.section_for_rva(data, 0x1000)
        self.assertEqual(text["name"], ".text")
        self.assertTrue(text["executable"])
        data_section = peinject.section_for_rva(data, 0x2000)
        self.assertEqual(data_section["name"], ".rdata")
        self.assertFalse(data_section["executable"])
        self.assertIsNone(peinject.section_for_rva(data, 0x9000))


# --------------------------------------------------------------------------
# smoke_run
# --------------------------------------------------------------------------

class SmokeRunTests(unittest.TestCase):
    def test_report_shape_and_killed_long_running(self):
        ping = shutil.which("ping")
        if not ping:
            self.skipTest("本机没有 ping.exe")
        report = peinject.smoke_run(ping, 0.5, ["127.0.0.1", "-n", "30"])
        for key in SMOKE_KEYS:
            self.assertIn(key, report)
        for key in ("started", "exited", "crashed", "still_running", "killed"):
            self.assertIsInstance(report[key], bool)
        self.assertTrue(report["started"])
        self.assertTrue(report["still_running"])
        self.assertTrue(report["killed"])
        self.assertFalse(report["exited"])
        self.assertIsNone(report["exit_code"])
        self.assertFalse(report["crashed"])
        self.assertIsInstance(report["pid"], int)
        self.assertIn("强制结束", report["note"])

    def test_short_lifetime_is_flagged_as_crash(self):
        where = shutil.which("where")
        if not where:
            self.skipTest("本机没有 where.exe")
        report = peinject.smoke_run(where, 5.0)
        self.assertTrue(report["started"])
        self.assertTrue(report["exited"])
        self.assertIsNotNone(report["exit_code"])
        self.assertFalse(report["killed"])
        self.assertLess(report["lifetime"], 0.3)
        self.assertTrue(report["crashed"])
        self.assertTrue(report["short_lived"])
        self.assertIn("0.3", report["reason"])

    def test_missing_path_does_not_raise(self):
        report = peinject.smoke_run("definitely-not-here.exe", 0.5)
        self.assertFalse(report["started"])
        self.assertFalse(report["exited"])
        self.assertIsNone(report["exit_code"])
        self.assertIn("不存在", report["reason"])

    def test_non_positive_budget_is_rejected(self):
        with self.assertRaises(ReError):
            peinject.smoke_run("x.exe", 0)


if __name__ == "__main__":
    unittest.main()
