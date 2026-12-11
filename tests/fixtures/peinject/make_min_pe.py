"""生成 peinject 测试用的最小 PE（PE32 与 PE32+）。

样本不依赖本机任何文件：两个节，``.text`` 可执行、``.rdata`` 放导入表，
``FileAlignment=0x200``、``SectionAlignment=0x1000``，导入
``kernel32.dll!ExitProcess``，入口在 ``.text`` 第一条指令。

两个样本都故意不带 ``.reloc``：``add_import`` 报告里"ImageBase 不能移动"的分支
要有样本可测。

测试直接 import 本模块取 bytes；也可以单独运行，把样本写到本目录::

    python tests/fixtures/peinject/make_min_pe.py
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path

FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000
E_LFANEW = 0x40
IMAGE_BASE_32 = 0x400000
IMAGE_BASE_64 = 0x140000000

TEXT_RVA = 0x1000
DATA_RVA = 0x2000
SIZE_OF_HEADERS = 0x200
SIZE_OF_IMAGE = 0x3000
ENTRY_RVA = TEXT_RVA

# mov eax, 42 ; ret
CODE = bytes.fromhex("B8 2A 00 00 00 C3")

DLL_NAME = b"kernel32.dll"
FUNC_NAME = b"ExitProcess"

# .rdata 里的布局（相对 DATA_RVA）
ILT_OFFSET = 0x28
DLL_NAME_OFFSET = 0x48
HINT_NAME_OFFSET = 0x60
RDATA_VSIZE = 0x70


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) // alignment * alignment


def _import_blob(bits: int) -> bytes:
    """一个描述符 + 全 0 终止符 + ILT/IAT 各两项 + hint/name + DLL 名。"""
    thunk = 8 if bits == 64 else 4
    fmt = "<Q" if bits == 64 else "<I"
    iat_offset = ILT_OFFSET + 2 * thunk
    ilt_rva = DATA_RVA + ILT_OFFSET
    iat_rva = DATA_RVA + iat_offset
    hint_rva = DATA_RVA + HINT_NAME_OFFSET
    dll_rva = DATA_RVA + DLL_NAME_OFFSET

    blob = bytearray(RDATA_VSIZE)
    # 描述符：OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name, FirstThunk
    struct.pack_into("<IIIII", blob, 0, ilt_rva, 0, 0, dll_rva, iat_rva)
    # 0x14..0x27 保持全 0 = 描述符数组终止符
    struct.pack_into(fmt, blob, ILT_OFFSET, hint_rva)
    struct.pack_into(fmt, blob, iat_offset, hint_rva)
    struct.pack_into("<H", blob, HINT_NAME_OFFSET, 0)  # Hint
    blob[HINT_NAME_OFFSET + 2:HINT_NAME_OFFSET + 2 + len(FUNC_NAME)] = FUNC_NAME
    blob[DLL_NAME_OFFSET:DLL_NAME_OFFSET + len(DLL_NAME)] = DLL_NAME
    return bytes(blob)


def build_pe(bits: int = 32) -> bytes:
    """按位宽拼一个 pefile/Windows 都认的最小 PE。"""
    if bits not in (32, 64):
        raise ValueError(f"bits 只能是 32 或 64，收到 {bits!r}")
    optional_size = 0xE0 if bits == 32 else 0xF0
    base = IMAGE_BASE_32 if bits == 32 else IMAGE_BASE_64
    machine = 0x014C if bits == 32 else 0x8664
    characteristics = 0x0102 if bits == 32 else 0x0022  # EXECUTABLE(_IMAGE) | 32BIT / LARGE_ADDRESS_AWARE
    dll_characteristics = 0x0140  # NX_COMPAT | DYNAMIC_BASE（install_entry_stub 会把后一位清掉）

    text = CODE
    rdata = _import_blob(bits)
    text_raw_offset = SIZE_OF_HEADERS
    data_raw_offset = text_raw_offset + FILE_ALIGN
    total = data_raw_offset + FILE_ALIGN
    blob = bytearray(total)

    # ---- DOS 头 ----
    blob[0:2] = b"MZ"
    struct.pack_into("<I", blob, 0x3C, E_LFANEW)
    blob[E_LFANEW:E_LFANEW + 4] = b"PE\0\0"

    # ---- 文件头 ----
    file_header = E_LFANEW + 4
    struct.pack_into(
        "<HHIIIHH", blob, file_header,
        machine, 2, 0, 0, 0, optional_size, characteristics,
    )

    # ---- 可选头 ----
    opt = file_header + 20
    struct.pack_into("<HBB", blob, opt, 0x20B if bits == 64 else 0x10B, 14, 0)
    struct.pack_into("<III", blob, opt + 4, FILE_ALIGN, FILE_ALIGN, 0)
    struct.pack_into("<I", blob, opt + 16, ENTRY_RVA)
    struct.pack_into("<I", blob, opt + 20, TEXT_RVA)     # BaseOfCode
    if bits == 32:
        struct.pack_into("<I", blob, opt + 24, DATA_RVA)  # BaseOfData
        struct.pack_into("<I", blob, opt + 28, base)
    else:
        struct.pack_into("<Q", blob, opt + 24, base)
    struct.pack_into("<II", blob, opt + 32, SECTION_ALIGN, FILE_ALIGN)
    struct.pack_into("<HHHHHH", blob, opt + 40, 6, 0, 0, 0, 6, 0)  # OS/Image/Subsystem 版本
    struct.pack_into("<I", blob, opt + 52, 0)            # Win32VersionValue
    struct.pack_into("<III", blob, opt + 56, SIZE_OF_IMAGE, SIZE_OF_HEADERS, 0)
    struct.pack_into("<HH", blob, opt + 68, 3, dll_characteristics)  # Subsystem=CUI
    if bits == 32:
        struct.pack_into("<IIII", blob, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<II", blob, opt + 88, 0, 16)
        ddir = opt + 96
    else:
        struct.pack_into("<QQQQ", blob, opt + 72, 0x100000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<II", blob, opt + 104, 0, 16)
        ddir = opt + 112
    # 只有导入目录非 0：RVA 0x2000，两个描述符 = 40 字节
    struct.pack_into("<II", blob, ddir + 8, DATA_RVA, 2 * 20)

    # ---- 节表 ----
    table = opt + optional_size
    struct.pack_into(
        "<8sIIIIIIHHI", blob, table,
        b".text", len(text), TEXT_RVA, FILE_ALIGN, text_raw_offset,
        0, 0, 0, 0, 0x60000020,  # CODE | EXECUTE | READ
    )
    struct.pack_into(
        "<8sIIIIIIHHI", blob, table + 40,
        b".rdata", RDATA_VSIZE, DATA_RVA, FILE_ALIGN, data_raw_offset,
        0, 0, 0, 0, 0x40000040,  # INITIALIZED_DATA | READ
    )

    blob[text_raw_offset:text_raw_offset + len(text)] = text
    blob[data_raw_offset:data_raw_offset + len(rdata)] = rdata
    return bytes(blob)


def build_pe32() -> bytes:
    return build_pe(32)


def build_pe32plus() -> bytes:
    return build_pe(64)


def main() -> None:
    here = Path(__file__).resolve().parent
    for name, payload in (("min_pe32.exe", build_pe32()), ("min_pe64.exe", build_pe32plus())):
        target = here / name
        target.write_bytes(payload)
        digest = hashlib.sha256(payload).hexdigest()[:16]
        print(f"{target}  {len(payload)} 字节  sha256={digest}")


if __name__ == "__main__":
    main()
