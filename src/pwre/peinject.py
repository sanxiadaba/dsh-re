"""PE 注入原语：加一个导入门 DLL，再把入口点搬到一段 x86/x64 跳板上。

为什么这个模块存在（真实事故）
------------------------------

某个 32 位 LabVIEW 程序被这样打过补丁：追加一个节，复制原导入描述符数组，加一条门
DLL 的描述符，再把 AddressOfEntryPoint 指向一段 ``pushad; call [IAT]; popad; jmp OEP``
的跳板。两处翻车：

1. 跳板里的 IAT 地址写成了 RVA，不是 ``ImageBase + RVA``。进程 0xC0000005，
   出错地址不在任何模块里——因为那个"地址"落在 0x0000xxxx 的空洞。
2. 追加的原始数据比 ``SizeOfRawData`` 短。PE 变成"不是有效的 Win32 应用程序"，
   连一句有用的错误都没有。

所以本模块不只做变换，还要自证：

* 所有 VA 都由 :func:`rva_to_va` 现算，跳板操作数是 VA；写回后从字节里读回来比对，
  对不上直接 :class:`ReError`；
* 每处落盘长度都按 ``FileAlignment`` 补齐；:func:`verify` 逐节核对
  ``len(file) >= PointerToRawData + SizeOfRawData``；
* :func:`inject` 结束前跑 :func:`verify`，有问题就抛 :class:`ReError`，
  绝不把半成品交出去；
* :func:`install_entry_stub` 会清掉 ``DYNAMIC_BASE``：跳板写死了绝对 VA，
  基址再被 ASLR 挪走就又是一次 0xC0000005。

跳板字节（PE32，13 字节，本模块选定的形式）::

    60                  pushad
    FF 15 <iat_va:u32>  call dword ptr [iat_va]   ; iat_va = ImageBase + IAT RVA
    61                  popad
    E9 <rel32>          jmp OEP                    ; rel32 相对下一条指令

PE32+ 不能用 0x60（长模式下非法），改用 41 字节的 64 位等价形式::

    9C                          pushfq
    50 51 52                    push rax / rcx / rdx
    41 50 41 51 41 52 41 53     push r8 / r9 / r10 / r11
    48 B8 <iat_va:u64>          mov rax, iat_va
    FF 10                       call qword ptr [rax]
    41 5B 41 5A 41 59 41 58     pop r11 / r10 / r9 / r8
    5A 59 58 9D                 pop rdx / rcx / rax / popfq
    E9 <rel32>                  jmp OEP

``extra_align`` 只决定跳板落点（默认把起点对齐到 16 字节），不改变跳板形式：
事故的根因是地址口径和落盘长度，不是栈对齐。默认路径保持 13 字节，测试可以逐字节
断言；需要 16 字节栈对齐的样本请手工换成 ``mov eax,esp; and esp,-16; push eax;
pushad; ...`` 的 21 字节变体，别把两种形式悄悄混在一起。

边界
----

* 只吃内存里的 ``bytes``、只吐 ``bytes``，不落盘（唯一例外是 :func:`smoke_run`，
  它显式启动进程）。写文件、dry-run、回读校验归 CLI/patch 计划层。
* PE 结构用 ``struct`` 自己读，不走 pefile：pefile 遇到被截断的节会直接抛
  ``PEFormatError``，而 :func:`verify` 的价值恰恰是把"哪里短了、短多少"说清楚。
* 只支持 x86 / x64。ARM64 的定长跳转指令与寻址方式完全不同，不在本模块范围内。
"""

from __future__ import annotations

import os
import struct
import subprocess
import time
from pathlib import Path

from .errors import ReError

# --------------------------------------------------------------------------
# 常量
# --------------------------------------------------------------------------

MAX_DESCRIPTORS = 4096          # 导入描述符数组的防御上限
MAX_THUNKS = 8192               # ILT/IAT 数组的防御上限
MAX_NAME = 4096                 # hint/name、DLL 名的最长读取长度
SECTION_HEADER_SIZE = 40
IMPORT_DESCRIPTOR_SIZE = 20

MEM_EXECUTE = 0x20000000
MEM_READ = 0x40000000
MEM_WRITE = 0x80000000
CNT_CODE = 0x00000020
SECTION_RWX = CNT_CODE | MEM_EXECUTE | MEM_READ | MEM_WRITE   # 0xE0000020

IMAGE_FILE_DLL = 0x00002000
IMAGE_FILE_RELOCS_STRIPPED = 0x0001
DYNAMIC_BASE = 0x0040

SEC_VIRTUAL_SIZE = 8            # 节表项里 VirtualSize 的偏移
SEC_RAW_SIZE = 16               # 节表项里 SizeOfRawData 的偏移

STUB32_LEN = 13                 # PE32 跳板长度
STUB64_LEN = 41                 # PE32+ 跳板长度
SHORT_LIFETIME = 0.3            # 短于此生命周期视为"启动即崩"
NTSTATUS_CRASH = 0xC0000000     # Windows 异常退出码起点

DIRECTORY_NAMES = (
    "EXPORT", "IMPORT", "RESOURCE", "EXCEPTION", "SECURITY", "BASERELOC",
    "DEBUG", "ARCHITECTURE", "GLOBALPTR", "TLS", "LOAD_CONFIG", "BOUND_IMPORT",
    "IAT", "DELAY_IMPORT", "COM_DESCRIPTOR", "RESERVED",
)

MACHINE_NAMES = {
    0x014C: "i386",
    0x8664: "AMD64",
    0x01C4: "ARMNT",
    0xAA64: "ARM64",
}

# 跳板操作数在跳板内的偏移：PE32 是 call 的 disp32，PE32+ 是 mov rax 的 imm64
STUB32_OPERAND_OFFSET = 3
STUB64_OPERAND_OFFSET = 14


# --------------------------------------------------------------------------
# 入口参数与对齐
# --------------------------------------------------------------------------

def _as_bytes(data, where: str) -> bytes:
    if isinstance(data, (bytes, bytearray, memoryview)):
        return bytes(data)
    raise ReError(
        f"{where} 要 bytes，收到 {type(data).__name__}",
        hint="先用 Path.read_bytes() 读出整个文件再传进来；本模块只处理内存里的字节",
    )


def _align(value: int, alignment: int) -> int:
    if alignment <= 0:
        return value
    return (value + alignment - 1) // alignment * alignment


def _u16(data, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _u64(data, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


# --------------------------------------------------------------------------
# VA / RVA
# --------------------------------------------------------------------------

def rva_to_va(image_base: int, rva: int) -> int:
    """RVA -> VA。全模块只有这一处做加法，两种地址口径不许混着用。"""
    if isinstance(image_base, bool) or not isinstance(image_base, int):
        raise ReError(f"image_base 要整数，收到 {type(image_base).__name__}", hint="从 PE 可选头里取 ImageBase")
    if isinstance(rva, bool) or not isinstance(rva, int):
        raise ReError(f"rva 要整数，收到 {type(rva).__name__}", hint="RVA 是相对映像基址的偏移，节表里的 VirtualAddress 就是它")
    if image_base < 0 or rva < 0:
        raise ReError(f"ImageBase={image_base:#x} / RVA={rva:#x} 不能是负数", hint="检查是不是把十进制和十六进制混了")
    return image_base + rva


def va_to_rva(image_base: int, va: int) -> int:
    """VA -> RVA。

    传进来的值比 ImageBase 还小，那它几乎一定是 RVA——这正是 0xC0000005 事故的
    形状，所以这里直接拒绝，不做"善意猜测"。
    """
    if isinstance(va, bool) or not isinstance(va, int):
        raise ReError(f"va 要整数，收到 {type(va).__name__}", hint="VA = ImageBase + RVA")
    if va < image_base:
        raise ReError(
            f"VA {va:#x} 比 ImageBase {image_base:#x} 还小：这看起来是 RVA，不是 VA",
            hint=f"VA = ImageBase + RVA；如果手里是 RVA，先加基址：{va:#x} + {image_base:#x} = {va + image_base:#x}",
        )
    return va - image_base


def section_for_rva(data: bytes, rva: int) -> dict | None:
    """返回覆盖这个 RVA 的节；没有任何节覆盖时返回 None。

    覆盖判定用 ``max(VirtualSize, SizeOfRawData)``：装载器映射的是一整节，
    落在只占虚拟空间的尾部也算"在这一节里"（但那里没有落盘字节）。
    """
    pe = _parse(data, "section_for_rva")
    if isinstance(rva, bool) or not isinstance(rva, int) or rva < 0:
        raise ReError(f"rva 要非负整数，收到 {rva!r}", hint="RVA 从 0 开始，节表里的 VirtualAddress 就是它")
    section = pe.mapped(rva)
    if section is None:
        return None
    return _section_dict(section, pe.image_base)


def _section_dict(section: "_Section", image_base: int) -> dict:
    return {
        "index": section.index,
        "name": section.name,
        "rva": section.rva,
        "va": image_base + section.rva,
        "vsize": section.vsize,
        "raw_offset": section.raw_offset,
        "raw_size": section.raw_size,
        "characteristics": section.characteristics,
        "executable": section.executable,
        "writable": section.writable,
        "header_offset": section.header_offset,
    }


# --------------------------------------------------------------------------
# PE 结构（只用 struct，遇到坏文件要能说清楚哪里坏）
# --------------------------------------------------------------------------

class _Section:
    """节表里的一行。只存 RVA，VA 需要时现算。"""

    __slots__ = ("index", "name", "vsize", "rva", "raw_size", "raw_offset",
                 "characteristics", "header_offset")

    def __init__(self, index: int, name: str, vsize: int, rva: int, raw_size: int,
                 raw_offset: int, characteristics: int, header_offset: int):
        self.index = index
        self.name = name
        self.vsize = vsize
        self.rva = rva
        self.raw_size = raw_size
        self.raw_offset = raw_offset
        self.characteristics = characteristics
        self.header_offset = header_offset

    @property
    def span(self) -> int:
        return max(self.vsize, self.raw_size)

    @property
    def end_rva(self) -> int:
        return self.rva + self.span

    @property
    def executable(self) -> bool:
        return bool(self.characteristics & MEM_EXECUTE)

    @property
    def writable(self) -> bool:
        return bool(self.characteristics & MEM_WRITE)


class _PE:
    """从 bytes 重新解析出来的 PE 视图；不做任何缓存假设，随用随读。"""

    def __init__(self, data: bytes):
        self.data = data
        self.length = len(data)
        if self.length < 0x40:
            raise ReError(
                f"文件只有 {self.length} 字节，装不下 DOS 头（0x40）",
                hint="确认拿到的是完整的 PE 文件，不是下载了一半或被截断的样本",
            )
        if data[:2] != b"MZ":
            raise ReError(
                f"缺少 MZ 头（前两字节是 {data[:2].hex() or '空'}）",
                hint="PE 以 4D 5A 开头；ELF/固件/脚本先用 re id 认格式",
            )
        self.e_lfanew = _u32(data, 0x3C)
        if self.e_lfanew < 0x40 or self.e_lfanew + 24 > self.length:
            raise ReError(
                f"e_lfanew={self.e_lfanew:#x} 不在文件内（可在 {0x40:#x}..{max(0, self.length - 24):#x}）",
                hint="DOS 头里的 PE 头偏移被改坏了；换一份干净的原始文件",
            )
        if data[self.e_lfanew:self.e_lfanew + 4] != b"PE\0\0":
            raise ReError(
                f"e_lfanew={self.e_lfanew:#x} 处不是 PE\\0\\0 签名",
                hint="这可能只是 DOS 程序，或者 PE 头被截断/被壳改过",
            )
        self.machine = _u16(data, self.e_lfanew + 4)
        self.number_of_sections = _u16(data, self.e_lfanew + 6)
        self.size_of_optional_header = _u16(data, self.e_lfanew + 20)
        self.characteristics = _u16(data, self.e_lfanew + 22)
        if self.number_of_sections == 0:
            raise ReError("NumberOfSections 为 0，PE 至少要有一个节", hint="文件头被改坏了；换干净样本")
        if self.number_of_sections > 96:
            raise ReError(
                f"NumberOfSections={self.number_of_sections} 超过 Windows 装载器上限（96）",
                hint="节表被改坏了；先用 re pe 看结构，别在这份文件上继续加节",
            )

        self.optional_offset = self.e_lfanew + 24
        magic = _u16(data, self.optional_offset)
        if magic == 0x10B:
            self.bits = 32
            minimum = 0xE0
            self.directory_offset = 96
        elif magic == 0x20B:
            self.bits = 64
            minimum = 0xF0
            self.directory_offset = 112
        else:
            raise ReError(
                f"OptionalHeader.Magic={magic:#x} 既不是 PE32(0x10b) 也不是 PE32+(0x20b)",
                hint="先用 re id 确认是不是 16 位/ROM 映像；本模块只处理 PE32/PE32+",
            )
        if self.size_of_optional_header < minimum:
            raise ReError(
                f"SizeOfOptionalHeader={self.size_of_optional_header:#x} 小于 {self.bits} 位 PE 要求的 {minimum:#x}",
                hint="可选头被裁短了，读不出数据目录；换干净样本",
            )
        if self.optional_offset + self.size_of_optional_header > self.length:
            raise ReError(
                f"可选头要读到 {self.optional_offset + self.size_of_optional_header:#x}，文件只有 {self.length:#x} 字节",
                hint="文件头被截断；先把完整文件拿回来",
            )

        opt = self.optional_offset
        self.entry = _u32(data, opt + 16)
        self.image_base = _u64(data, opt + 24) if self.bits == 64 else _u32(data, opt + 28)
        self.section_alignment = _u32(data, opt + 32)
        self.file_alignment = _u32(data, opt + 36)
        self.size_of_image = _u32(data, opt + 56)
        self.size_of_headers = _u32(data, opt + 60)
        self.dll_characteristics = _u16(data, opt + 70)
        self.number_of_rva_and_sizes = _u32(data, opt + (92 if self.bits == 32 else 108))

        self.directories = [(0, 0)] * 16
        for index in range(min(self.number_of_rva_and_sizes, 16)):
            offset = opt + self.directory_offset + index * 8
            if offset + 8 > opt + self.size_of_optional_header:
                break
            self.directories[index] = (_u32(data, offset), _u32(data, offset + 4))

        self.section_table_offset = opt + self.size_of_optional_header
        self.section_table_end = self.section_table_offset + self.number_of_sections * SECTION_HEADER_SIZE
        if self.section_table_end > self.length:
            raise ReError(
                f"节表要读到 {self.section_table_end:#x}，文件只有 {self.length:#x} 字节（截断）",
                hint="文件头/节表被截断；先补齐文件再操作",
            )
        self.sections: list[_Section] = []
        for index in range(self.number_of_sections):
            offset = self.section_table_offset + index * SECTION_HEADER_SIZE
            raw_name, vsize, rva, raw_size, raw_offset, _rel, _lin, _nrel, _nlin, chars = (
                struct.unpack_from("<8sIIIIIIHHI", data, offset)
            )
            self.sections.append(_Section(
                index,
                raw_name.rstrip(b"\0").decode("latin-1"),
                vsize,
                rva,
                raw_size,
                raw_offset,
                chars,
                offset,
            ))

    # ---- 头部字段的文件偏移 --------------------------------------------
    @property
    def is_dll(self) -> bool:
        return bool(self.characteristics & IMAGE_FILE_DLL)

    @property
    def entry_field(self) -> int:
        return self.optional_offset + 16

    @property
    def number_of_sections_field(self) -> int:
        return self.e_lfanew + 6

    @property
    def size_of_image_field(self) -> int:
        return self.optional_offset + 56

    @property
    def size_of_headers_field(self) -> int:
        return self.optional_offset + 60

    @property
    def dll_characteristics_field(self) -> int:
        return self.optional_offset + 70

    @property
    def import_directory_field(self) -> int:
        return self.optional_offset + self.directory_offset + 8

    def directory(self, index: int) -> tuple[int, int]:
        if index >= len(self.directories):
            return (0, 0)
        return self.directories[index]

    # ---- RVA 访问 ------------------------------------------------------
    def mapped(self, rva: int, length: int = 1) -> _Section | None:
        """RVA 区间被某个节映射时返回该节（含只占虚拟空间的尾部）。"""
        for section in self.sections:
            delta = rva - section.rva
            if delta >= 0 and delta + length <= section.span:
                return section
        return None

    def read_rva(self, rva: int, length: int = 1) -> bytes | None:
        """读 RVA 处 length 字节；必须整段落在同一节的落盘数据里。"""
        for section in self.sections:
            delta = rva - section.rva
            if delta < 0 or delta + length > section.raw_size:
                continue
            offset = section.raw_offset + delta
            if offset + length > self.length:
                return None
            return self.data[offset:offset + length]
        return None

    def read_cstring(self, rva: int) -> bytes | None:
        """读 NUL 结尾字符串；必须在节的落盘数据内遇到 NUL，否则 None。"""
        for section in self.sections:
            delta = rva - section.rva
            if delta < 0:
                continue
            available = section.raw_size - delta
            if available <= 0:
                continue
            offset = section.raw_offset + delta
            end = min(offset + available, self.length, offset + MAX_NAME)
            chunk = self.data[offset:end]
            nul = chunk.find(b"\0")
            if nul < 0:
                return None
            return chunk[:nul]
        return None

    # ---- 摘要 ----------------------------------------------------------
    def brief(self) -> dict:
        return {
            "format": "PE32+" if self.bits == 64 else "PE32",
            "bits": self.bits,
            "machine": self.machine,
            "machine_name": MACHINE_NAMES.get(self.machine, f"0x{self.machine:04x}"),
            "dll": self.is_dll,
            "image_base": self.image_base,
            "entry_rva": self.entry,
            "entry_va": self.image_base + self.entry,
            "section_alignment": self.section_alignment,
            "file_alignment": self.file_alignment,
            "size_of_image": self.size_of_image,
            "size_of_headers": self.size_of_headers,
            "number_of_sections": self.number_of_sections,
            "characteristics": self.characteristics,
            "dll_characteristics": self.dll_characteristics,
            "file_size": self.length,
            "sections": [_section_dict(section, self.image_base) for section in self.sections],
            "directories": {
                DIRECTORY_NAMES[index]: {"rva": rva, "size": size}
                for index, (rva, size) in enumerate(self.directories)
                if rva
            },
        }


def _parse(data, where: str = "PE") -> _PE:
    raw = _as_bytes(data, where)
    try:
        return _PE(raw)
    except ReError:
        raise
    except (struct.error, IndexError, ValueError) as exc:
        raise ReError(
            f"PE 结构解析失败（{type(exc).__name__}: {exc}）",
            hint="文件可能被截断或被壳改过；先用 re pe 交叉核对，或换一份干净样本",
        ) from exc


# --------------------------------------------------------------------------
# verify：把"为什么打不开"说清楚
# --------------------------------------------------------------------------

class _Problems:
    """按严重度排序的问题清单：致命的永远排在警告前面。"""

    def __init__(self):
        self._rows: list[tuple[int, str]] = []
        self._seen: set[str] = set()

    def _add(self, rank: int, text: str) -> None:
        if text in self._seen:
            return
        self._seen.add(text)
        self._rows.append((rank, text))

    def fatal(self, text: str) -> None:
        self._add(0, "致命：" + text)

    def warn(self, text: str) -> None:
        self._add(1, "警告：" + text)

    def text(self) -> list[str]:
        return [text for _, text in sorted(self._rows, key=lambda row: row[0])]


def _check_headers(pe: _PE, problems: _Problems) -> None:
    if pe.size_of_headers < pe.section_table_end:
        problems.fatal(
            f"SizeOfHeaders={pe.size_of_headers:#x} 没盖住节表（节表要写到 {pe.section_table_end:#x}）"
        )
    if pe.size_of_headers > pe.length:
        problems.fatal(
            f"文件头被截断：SizeOfHeaders={pe.size_of_headers:#x}，文件只有 {pe.length:#x} 字节"
        )
    alignment = pe.file_alignment
    section_alignment = pe.section_alignment
    if alignment == 0:
        problems.fatal("FileAlignment 为 0，没法按对齐落盘")
    else:
        if alignment & (alignment - 1):
            problems.fatal(f"FileAlignment={alignment:#x} 不是 2 的幂")
        if not 0x200 <= alignment <= 0x10000:
            problems.warn(f"FileAlignment={alignment:#x} 超出常见范围 0x200..0x10000")
        if pe.size_of_headers % alignment:
            problems.warn(
                f"SizeOfHeaders={pe.size_of_headers:#x} 不是 FileAlignment={alignment:#x} 的整数倍"
            )
    if section_alignment == 0:
        problems.fatal("SectionAlignment 为 0，节没法映射")
    else:
        if section_alignment & (section_alignment - 1):
            problems.fatal(f"SectionAlignment={section_alignment:#x} 不是 2 的幂")
        if section_alignment < alignment:
            problems.fatal(
                f"SectionAlignment={section_alignment:#x} 小于 FileAlignment={alignment:#x}"
            )


def _check_sections(pe: _PE, problems: _Problems) -> None:
    alignment = pe.file_alignment
    section_alignment = pe.section_alignment
    virtual_ranges: list[tuple[int, int, str]] = []
    raw_ranges: list[tuple[int, int, str]] = []
    deepest_end = 0
    for section in pe.sections:
        label = section.name or f"section[{section.index}]"
        if not section.name:
            problems.warn(f"第 {section.index} 个节的节名是空的")
        if section.vsize == 0:
            problems.warn(f"节 {label} 的 VirtualSize 为 0，装载器只能按 SizeOfRawData 映射")
        if section.vsize and section.raw_size == 0:
            problems.warn(f"节 {label} 只有虚拟空间（SizeOfRawData 为 0），文件里没有对应字节")
        if section.raw_size and section.raw_offset == 0:
            problems.warn(f"节 {label} 的 SizeOfRawData={section.raw_size:#x}，但 PointerToRawData 为 0")
        if section.raw_offset and section.raw_offset < pe.size_of_headers:
            problems.warn(
                f"节 {label} 的原始数据从 {section.raw_offset:#x} 开始，和文件头（SizeOfHeaders={pe.size_of_headers:#x}）重叠"
            )
        if section.raw_size:
            end = section.raw_offset + section.raw_size
            if section.raw_offset >= pe.length or end > pe.length:
                problems.fatal(
                    f"节 {label} 的原始数据被截断：PointerToRawData {section.raw_offset:#x} + "
                    f"SizeOfRawData {section.raw_size:#x} = {end:#x}，"
                    f"文件只有 {pe.length:#x} 字节（缺 {end - pe.length:#x} 字节）"
                )
            if alignment and section.raw_size % alignment:
                problems.warn(
                    f"节 {label} 的 SizeOfRawData={section.raw_size:#x} 不是 "
                    f"FileAlignment={alignment:#x} 的整数倍"
                )
            raw_ranges.append((section.raw_offset, section.raw_offset + section.raw_size, label))
        if section_alignment and section.rva % section_alignment:
            problems.warn(
                f"节 {label} 的 RVA {section.rva:#x} 没有按 SectionAlignment={section_alignment:#x} 对齐"
            )
        virtual_ranges.append((section.rva, section.rva + section.span, label))
        # SizeOfImage 是 VirtualSize 口径：SizeOfRawData 可以比它大，装载器按虚拟大小算
        deepest_end = max(deepest_end, section.rva + (section.vsize or section.raw_size))

    for ranges, kind in ((virtual_ranges, "虚拟地址"), (raw_ranges, "原始数据")):
        ordered = sorted(ranges)
        for index in range(1, len(ordered)):
            prev_end, prev_label = ordered[index - 1][1], ordered[index - 1][2]
            start, label = ordered[index][0], ordered[index][2]
            if prev_end > start:
                problems.warn(f"节 {prev_label} 与节 {label} 的{kind}范围重叠（{start:#x} < {prev_end:#x}）")

    if pe.sections:
        required = _align(deepest_end, section_alignment) if section_alignment else deepest_end
        if pe.size_of_image < required:
            problems.fatal(
                f"SizeOfImage={pe.size_of_image:#x} 小于节表要求的 {required:#x}"
                f"（最后一节的虚拟范围到 {deepest_end:#x}）"
            )
        if section_alignment and pe.size_of_image % section_alignment:
            problems.warn(
                f"SizeOfImage={pe.size_of_image:#x} 不是 SectionAlignment={section_alignment:#x} 的整数倍"
            )


def _check_directories(pe: _PE, problems: _Problems) -> None:
    for index in range(min(16, len(pe.directories))):
        rva, size = pe.directories[index]
        if rva == 0:
            continue
        name = DIRECTORY_NAMES[index] if index < len(DIRECTORY_NAMES) else f"#{index}"
        if index == 4:  # IMAGE_DIRECTORY_ENTRY_SECURITY 存的是文件偏移，不是 RVA
            if rva + size > pe.length:
                problems.fatal(
                    f"数据目录 SECURITY 指向文件偏移 {rva:#x} + {size:#x}，"
                    f"超出文件长度 {pe.length:#x}"
                )
            continue
        if size == 0:
            if pe.mapped(rva) is None:
                problems.warn(f"数据目录 {name} 的 RVA {rva:#x} 没有对应的节，但 Size 为 0")
            continue
        if rva >= pe.size_of_image:
            problems.fatal(
                f"数据目录 {name} 的 RVA {rva:#x} 超出 SizeOfImage={pe.size_of_image:#x}"
            )
        elif pe.mapped(rva) is None:
            problems.fatal(
                f"数据目录 {name} 的 RVA {rva:#x}（大小 {size:#x}）没有被任何节映射"
            )
        elif rva + size > pe.size_of_image:
            problems.warn(
                f"数据目录 {name} 的 RVA {rva:#x} + {size:#x} 越过 SizeOfImage={pe.size_of_image:#x}"
            )


def _check_entry(pe: _PE, problems: _Problems) -> None:
    if not pe.sections:
        problems.fatal("没有节，入口点无处安放")
        return
    if pe.entry == 0:
        if not pe.is_dll:
            problems.warn("AddressOfEntryPoint 为 0（不是 DLL 却没有入口点）")
        return
    section = pe.mapped(pe.entry)
    if section is None:
        problems.fatal(
            f"入口点 RVA {pe.entry:#x}（VA {pe.image_base + pe.entry:#x}）不在任何节内"
        )
        return
    if not section.executable:
        problems.fatal(
            f"入口点 RVA {pe.entry:#x} 落在节 {section.name}，"
            "该节没有 IMAGE_SCN_MEM_EXECUTE"
        )
        return
    delta = pe.entry - section.rva
    if delta >= section.raw_size:
        problems.fatal(
            f"入口点 RVA {pe.entry:#x} 在节 {section.name} 只占虚拟空间的尾部"
            f"（节内偏移 {delta:#x}，落盘数据只有 {section.raw_size:#x} 字节）"
        )


def _check_imports(pe: _PE, problems: _Problems) -> dict:
    """校验导入目录，返回 {dll: [函数名...]}。"""
    imports: dict[str, list[str]] = {}
    rva, size = pe.directory(1)
    if rva == 0:
        return imports
    if size == 0:
        problems.warn("导入目录的 Size 为 0")
    section = pe.mapped(rva)
    if section is None:
        problems.fatal(f"导入目录 RVA {rva:#x} 没有被任何节映射")
        return imports

    terminated = False
    for index in range(MAX_DESCRIPTORS):
        entry_rva = rva + index * IMPORT_DESCRIPTOR_SIZE
        blob = pe.read_rva(entry_rva, IMPORT_DESCRIPTOR_SIZE)
        if blob is None:
            problems.fatal(
                f"导入描述符数组在 {entry_rva:#x}（第 {index} 项）越出节 "
                f"{section.name} 的落盘数据"
            )
            return imports
        if blob == b"\0" * IMPORT_DESCRIPTOR_SIZE:
            terminated = True
            break
        original_thunk, _stamp, _chain, name_rva, first_thunk = struct.unpack("<IIIII", blob)
        dll = _import_dll_name(pe, name_rva, index, problems)
        label = dll or f"<第 {index} 个描述符>"
        funcs = _check_thunks(
            pe, original_thunk or first_thunk, label,
            "ILT" if original_thunk else "IAT(当 ILT 用)", problems,
        )
        if first_thunk == 0:
            problems.fatal(f"导入 {label} 的 FirstThunk(IAT) RVA 为 0")
        else:
            iat_funcs = _check_thunks(pe, first_thunk, label, "IAT", problems)
            if original_thunk and len(iat_funcs) != len(funcs):
                problems.warn(
                    f"导入 {label} 的 ILT 与 IAT 条目数不一致"
                    f"（{len(funcs)} vs {len(iat_funcs)}）"
                )
        imports[label] = funcs
    else:
        problems.fatal(f"导入描述符数组超过 {MAX_DESCRIPTORS} 项仍未遇到全 0 结尾")
        return imports
    if not terminated:
        problems.fatal("导入描述符数组没有以全 0 描述符结尾")
    return imports


def _import_dll_name(pe: _PE, rva: int, index: int, problems: _Problems) -> str:
    if rva == 0:
        problems.fatal(f"第 {index} 个导入描述符的 Name RVA 为 0")
        return ""
    section = pe.mapped(rva)
    if section is None:
        problems.fatal(f"第 {index} 个导入描述符的 Name RVA {rva:#x} 没有被任何节映射")
        return ""
    raw = pe.read_cstring(rva)
    if raw is None:
        problems.fatal(
            f"第 {index} 个导入描述符的 DLL 名字（RVA {rva:#x}）在节 "
            f"{section.name} 的落盘数据里没有 NUL 结尾"
        )
        return ""
    name = raw.decode("latin-1")
    if not name:
        problems.warn(f"第 {index} 个导入描述符的 DLL 名字是空串")
    return name


def _check_thunks(pe: _PE, table_rva: int, dll: str, label: str,
                  problems: _Problems) -> list[str]:
    funcs: list[str] = []
    if table_rva == 0:
        return funcs
    width = 8 if pe.bits == 64 else 4
    fmt = "<Q" if pe.bits == 64 else "<I"
    mask = 1 << (63 if pe.bits == 64 else 31)
    section = pe.mapped(table_rva)
    if section is None:
        problems.fatal(f"导入 {dll} 的 {label} RVA {table_rva:#x} 没有被任何节映射")
        return funcs
    for index in range(MAX_THUNKS):
        entry_rva = table_rva + index * width
        blob = pe.read_rva(entry_rva, width)
        if blob is None:
            problems.fatal(
                f"导入 {dll} 的 {label} 数组在 {entry_rva:#x}（第 {index} 项）"
                f"越出节 {section.name} 的落盘数据"
            )
            return funcs
        value = struct.unpack(fmt, blob)[0]
        if value == 0:
            return funcs
        if value & mask:
            funcs.append(f"#{value & 0xFFFF}")
            continue
        funcs.append(_hint_name(pe, value, dll, label, index, problems))
    problems.fatal(f"导入 {dll} 的 {label} 数组超过 {MAX_THUNKS} 项仍未遇到 0 结尾")
    return funcs


def _hint_name(pe: _PE, rva: int, dll: str, label: str, index: int,
               problems: _Problems) -> str:
    section = pe.mapped(rva)
    if section is None:
        problems.fatal(
            f"导入 {dll} 的 {label}[{index}] 的 hint/name RVA {rva:#x} 没有被任何节映射"
        )
        return f"<未映射 {rva:#x}>"
    if pe.read_rva(rva, 2) is None:
        problems.fatal(
            f"导入 {dll} 的 {label}[{index}] 的 hint/name RVA {rva:#x} 没有落盘字节"
        )
        return f"<无字节 {rva:#x}>"
    raw = pe.read_cstring(rva + 2)
    if raw is None:
        problems.fatal(
            f"导入 {dll} 的 {label}[{index}] 的 hint/name 字符串（RVA {rva + 2:#x}）"
            f"在节 {section.name} 的落盘数据里没有 NUL 结尾"
        )
        return f"<无结尾 {rva:#x}>"
    name = raw.decode("latin-1")
    if not name:
        problems.warn(f"导入 {dll} 的 {label}[{index}] 的函数名是空串")
    return name


def verify(data: bytes) -> dict:
    """逐项核对一个 PE，返回 ``{"ok", "problems", "info"}``。

    检查顺序就是严重度顺序：先头部，再节表/原始数据，再数据目录，最后入口点与导入表。
    ``problems`` 里每条都是中文，致命项前缀"致命："，警告前缀"警告："，致命项在前。

    ``info`` 里带 ``format / bits / image_base / entry_rva / entry_va / sections /
    directories / imports / has_reloc / relocatable`` 等，供 CLI 直接展示。

    注意：头都解析不了时只返回一条致命问题——那时候后面的结构无从谈起，这一条本身
    就足够拒绝这个文件了。
    """
    raw = _as_bytes(data, "verify")
    problems = _Problems()
    try:
        pe = _PE(raw)
    except ReError as exc:
        return {"ok": False, "problems": ["致命：" + exc.message], "info": {}}

    info = pe.brief()
    _check_headers(pe, problems)
    _check_sections(pe, problems)
    _check_directories(pe, problems)
    _check_entry(pe, problems)
    imports = _check_imports(pe, problems)

    has_reloc = pe.directory(5)[0] != 0 or any(section.name == ".reloc" for section in pe.sections)
    info["imports"] = imports
    info["has_reloc"] = has_reloc
    info["relocatable"] = has_reloc and not (pe.characteristics & IMAGE_FILE_RELOCS_STRIPPED)
    info["signed"] = pe.directory(4)[0] != 0
    text = problems.text()
    return {"ok": not text, "problems": text, "info": info}


# --------------------------------------------------------------------------
# add_import：复制描述符数组 + 追加一条，放进新的 RWX 节
# --------------------------------------------------------------------------

def _clean_text(value, what: str, limit: int) -> bytes:
    if not isinstance(value, str) or not value:
        raise ReError(
            f"{what} 要一个非空字符串",
            hint='例如 dll="licgate.dll"、func="CheckLicense"',
        )
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError:
        raise ReError(
            f"{what} 含非 ASCII 字符：{value!r}",
            hint="导入表里的 DLL/函数名都是单字节 ASCII；中文放到别处",
        ) from None
    if b"\0" in raw:
        raise ReError(f"{what} 里不能有 NUL 字节", hint="C 字符串以 NUL 结尾，不能出现在内容里")
    if len(raw) > limit:
        raise ReError(
            f"{what} 太长：{len(raw)} 字节（上限 {limit}）",
            hint="Windows 的导入名字不会这么长；检查是不是把整段命令贴进来了",
        )
    return raw


def _section_name_bytes(value) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise ReError("section_name 要一个非空节名", hint="节名最长 8 字节，例如 .licgate")
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError:
        raise ReError(
            f"section_name 只能 ASCII：{value!r}",
            hint="PE 节名是 8 字节 ASCII；例如 .licgate / .gate2",
        ) from None
    if b"\0" in raw:
        raise ReError("section_name 里不能有 NUL 字节", hint="节名用可见 ASCII，长度不超过 8")
    if len(raw) > 8:
        raise ReError(
            f"section_name 太长：{len(raw)} 字节，PE 节名最多 8 字节",
            hint="换成短名字，例如 .licgate / .gate / .gate2",
        )
    return raw.ljust(8, b"\0")


def _read_descriptors(pe: _PE) -> list[bytes]:
    """读原有导入描述符数组（不含 0 结尾）；没有导入目录时返回空表。"""
    rva, _size = pe.directory(1)
    if rva == 0:
        return []
    section = pe.mapped(rva)
    if section is None:
        raise ReError(
            f"导入目录 RVA {rva:#x} 没有被任何节映射，不能作为复制源",
            hint="先用 re pe 看导入表；导入表本身坏了就别往上叠新描述符",
        )
    blobs: list[bytes] = []
    for index in range(MAX_DESCRIPTORS):
        entry_rva = rva + index * IMPORT_DESCRIPTOR_SIZE
        blob = pe.read_rva(entry_rva, IMPORT_DESCRIPTOR_SIZE)
        if blob is None:
            raise ReError(
                f"导入描述符数组在 {entry_rva:#x}（第 {index} 项）越出节 "
                f"{section.name} 的落盘数据",
                hint="节表或导入目录被改坏了；先修好原文件，或换一份干净样本",
            )
        if blob == b"\0" * IMPORT_DESCRIPTOR_SIZE:
            return blobs
        blobs.append(blob)
    raise ReError(
        f"导入描述符数组超过 {MAX_DESCRIPTORS} 项仍未结束",
        hint="数组没有按 0 描述符结尾；先修导入表，再加门 DLL",
    )


def _next_section_rva(pe: _PE, size_of_headers: int | None = None) -> int:
    """新节的 RVA：接在文件头和所有节的虚拟范围之后，按 SectionAlignment 对齐。

    ``size_of_headers`` 传入抬高后的值，避免新节和刚扩容的文件头重叠。
    """
    alignment = pe.section_alignment
    headers = pe.size_of_headers if size_of_headers is None else size_of_headers
    end = _align(headers, alignment)
    for section in pe.sections:
        end = max(end, section.rva + _align(section.span, alignment))
    return _align(end, alignment)


def _reloc_info(pe: _PE) -> dict:
    has_directory = pe.directory(5)[0] != 0
    has_section = any(section.name == ".reloc" for section in pe.sections)
    stripped = bool(pe.characteristics & IMAGE_FILE_RELOCS_STRIPPED)
    has_reloc = has_directory or has_section
    can_move = has_reloc and not stripped
    if can_move:
        note = (
            f"有重定位表：ImageBase 可能被系统挪动（ASLR）；跳板里的绝对 VA "
            f"依赖加载基址，install_entry_stub 会清掉 DYNAMIC_BASE 把基址钉住"
        )
    else:
        note = (
            "无 .reloc 且 ImageBase 不能移动（固定基址）：跳板里写死的绝对 VA 只有"
            "按这个基址加载时才成立；如果目标被强制换基址，必须改用基址无关寻址"
        )
    return {
        "has_reloc": has_reloc,
        "relocatable": can_move,
        "relocs_stripped": stripped,
        "image_base": pe.image_base,
        "note": note,
    }


def add_import(data: bytes, dll: str, func: str,
               section_name: str = ".licgate") -> tuple[bytes, dict]:
    """复制原导入描述符数组，追加一条 ``dll!func``，放进新的 RWX 节。

    布局（全部落在新节里）::

        +0x000  [原描述符 0..N-1 原样复制]    20*N 字节
        +....   [新描述符]                    20 字节
        +....   [全 0 终止符]                 20 字节
        +....   [新描述符的 ILT：hint/name RVA, 0]
        +....   [新描述符的 IAT：hint/name RVA, 0]   ← stub 从这里 call
        +....   "func\\0"
        +....   "dll\\0"

    新节 ``SizeOfRawData`` 按 ``FileAlignment`` 补齐，文件按需补零——这一步是
    "不是有效的 Win32 应用程序"事故的正面回答：落盘字节必须真的够
    ``PointerToRawData + SizeOfRawData``。

    报告里的 ``iat_va`` 是 **VA**（``ImageBase + IAT_RVA``），并带
    ``iat_va_note`` 说明；``reloc`` 说明该文件的 ImageBase 能不能移动。
    函数本身不落盘，也不替调用方决定是否接受原文件已有的问题（``report["verify"]``
    如实报告，:func:`inject` 会因此拒绝交付）。
    """
    raw = _as_bytes(data, "add_import")
    pe = _parse(raw, "add_import")
    dll_raw = _clean_text(dll, "dll", 255)
    func_raw = _clean_text(func, "func", 255)
    name_raw = _section_name_bytes(section_name)
    section_text = name_raw.rstrip(b"\0").decode("ascii")
    if pe.file_alignment <= 0 or pe.section_alignment <= 0:
        raise ReError(
            f"FileAlignment={pe.file_alignment:#x} / SectionAlignment={pe.section_alignment:#x}，"
            "不能安全地加节",
            hint="先修好可选头里的对齐字段；节对齐为 0 的文件装载器也不认",
        )
    if any(section.name == section_text for section in pe.sections):
        raise ReError(
            f"已经有同名节 {section_text}",
            hint="换一个 section_name（例如 .gate2）；一个节里塞两套导入表会互相覆盖",
        )

    thunk = 8 if pe.bits == 64 else 4
    thunk_fmt = "<Q" if pe.bits == 64 else "<I"
    existing = _read_descriptors(pe)
    count = len(existing)

    descriptor_length = (count + 2) * IMPORT_DESCRIPTOR_SIZE
    ilt_offset = descriptor_length
    iat_offset = _align(ilt_offset + 2 * thunk, 16)
    hint_offset = _align(iat_offset + 2 * thunk, 16)
    dll_offset = _align(hint_offset + 2 + len(func_raw) + 1, 16)
    payload_length = dll_offset + len(dll_raw) + 1

    # 先确定节表落点和 SizeOfHeaders（必要时抬高），新节 RVA 必须排在抬高后的文件头之后
    header_offset = pe.section_table_offset + pe.number_of_sections * SECTION_HEADER_SIZE
    header_end = header_offset + SECTION_HEADER_SIZE
    size_of_headers = pe.size_of_headers
    headers_bumped = False
    warnings: list[str] = []
    if header_end > size_of_headers:
        first_raw = min(
            (section.raw_offset for section in pe.sections if section.raw_size),
            default=pe.length,
        )
        grown = _align(header_end, pe.file_alignment)
        if grown > first_raw:
            raise ReError(
                f"节表放不下第 {pe.number_of_sections + 1} 个节：表项要写到 {header_end:#x}，"
                f"SizeOfHeaders 只有 {size_of_headers:#x}，第一个节的原始数据从 {first_raw:#x} 开始",
                hint="这个 PE 的头部空间不够；先扩 SizeOfHeaders（或用 patch 的 add_section），"
                     "再往里加节",
            )
        size_of_headers = grown
        headers_bumped = True
        warnings.append(
            f"SizeOfHeaders 从 {pe.size_of_headers:#x} 抬到 {size_of_headers:#x}，"
            "以容纳新的节表项"
        )

    section_rva = _next_section_rva(pe, size_of_headers)
    ilt_rva = section_rva + ilt_offset
    iat_rva = section_rva + iat_offset
    hint_rva = section_rva + hint_offset
    dll_rva = section_rva + dll_offset

    payload = bytearray(payload_length)
    for index, blob in enumerate(existing):
        payload[index * IMPORT_DESCRIPTOR_SIZE:(index + 1) * IMPORT_DESCRIPTOR_SIZE] = blob
    struct.pack_into("<IIIII", payload, count * IMPORT_DESCRIPTOR_SIZE,
                     ilt_rva, 0, 0, dll_rva, iat_rva)
    # (count+1)*20 起是 20 字节全 0 终止符；bytearray 初始化时已经是 0
    struct.pack_into(thunk_fmt, payload, ilt_offset, hint_rva)
    struct.pack_into(thunk_fmt, payload, iat_offset, hint_rva)
    struct.pack_into("<H", payload, hint_offset, 0)
    payload[hint_offset + 2:hint_offset + 2 + len(func_raw)] = func_raw
    payload[dll_offset:dll_offset + len(dll_raw)] = dll_raw

    raw_offset = _align(pe.length, pe.file_alignment)
    raw_size = _align(payload_length, pe.file_alignment)
    size_of_image = max(pe.size_of_image, _align(section_rva + payload_length, pe.section_alignment))
    header = struct.pack(
        "<8sIIIIIIHHI",
        name_raw,
        payload_length,
        section_rva,
        raw_size,
        raw_offset,
        0, 0, 0, 0,
        SECTION_RWX,
    )

    out = bytearray(raw)
    need = raw_offset + raw_size
    if need > len(out):
        out.extend(b"\0" * (need - len(out)))
    out[raw_offset:raw_offset + payload_length] = payload
    out[header_offset:header_end] = header
    struct.pack_into("<H", out, pe.number_of_sections_field, pe.number_of_sections + 1)
    struct.pack_into("<I", out, pe.size_of_image_field, size_of_image)
    if headers_bumped:
        struct.pack_into("<I", out, pe.size_of_headers_field, size_of_headers)
    struct.pack_into("<II", out, pe.import_directory_field, section_rva, descriptor_length)

    image_base = pe.image_base
    iat_va = image_base + iat_rva
    signed = pe.directory(4)[0] != 0
    if signed:
        warnings.append(
            "文件带 Authenticode 签名；加节并改入口点后签名必然失效（要发布就得重新签）"
        )
    last_raw_end = max(
        (section.raw_offset + section.raw_size for section in pe.sections if section.raw_size),
        default=0,
    )
    overlay = max(0, pe.length - last_raw_end)
    if overlay:
        warnings.append(
            f"原文件最后一个节之后还有 {overlay:#x} 字节附加数据（overlay）；"
            "新节追加在它后面，装载器按节表读取，不影响运行"
        )
    old_rva, old_size = pe.directory(1)
    report = {
        "ok": True,
        "dll": dll,
        "func": func,
        "bits": pe.bits,
        "machine": pe.machine,
        "image_base": image_base,
        "section": {
            "name": section_text,
            "index": pe.number_of_sections,
            "rva": section_rva,
            "va": image_base + section_rva,
            "vsize": payload_length,
            "raw_offset": raw_offset,
            "raw_size": raw_size,
            "characteristics": SECTION_RWX,
            "executable": True,
            "writable": True,
        },
        "import": {
            "descriptor_array_rva": section_rva,
            "descriptor_array_va": image_base + section_rva,
            "descriptor_array_size": descriptor_length,
            "descriptor_index": count,
            "descriptor_count": count + 1,
            "descriptor_rva": section_rva + count * IMPORT_DESCRIPTOR_SIZE,
            "descriptor_va": image_base + section_rva + count * IMPORT_DESCRIPTOR_SIZE,
            "ilt_rva": ilt_rva,
            "iat_rva": iat_rva,
            "hint_name_rva": hint_rva,
            "dll_name_rva": dll_rva,
        },
        "iat_rva": iat_rva,
        "iat_va": iat_va,
        "iat_va_is_va": True,
        "iat_va_note": (
            f"IAT VA = ImageBase({image_base:#x}) + IAT RVA({iat_rva:#x}) = {iat_va:#x}；"
            "跳板里必须写这个 VA，写 RVA 会让 call 落到模块外（0xC0000005）"
        ),
        "import_directory": {"rva": section_rva, "size": descriptor_length},
        "old_import_directory": {"rva": old_rva, "size": old_size},
        "entry_rva": pe.entry,
        "entry_va": image_base + pe.entry,
        "oep_va": image_base + pe.entry,
        "size_of_image": size_of_image,
        "size_of_headers": size_of_headers,
        "headers_bumped": headers_bumped,
        "signed": signed,
        "overlay_bytes": overlay,
        "reloc": _reloc_info(pe),
        "warnings": warnings,
    }
    verdict = verify(bytes(out))
    report["verify"] = {"ok": verdict["ok"], "problems": verdict["problems"]}
    return bytes(out), report


# --------------------------------------------------------------------------
# install_entry_stub：13 字节（PE32）/ 41 字节（PE32+）跳板
# --------------------------------------------------------------------------

def _build_stub32(iat_va: int, delta: int) -> bytes:
    if not 0 <= iat_va <= 0xFFFFFFFF:
        raise ReError(
            f"iat_va={iat_va:#x} 超过 32 位，塞不进 PE32 跳板的 disp32",
            hint="PE32 映像的 IAT VA 必须在 4GB 以下；检查 ImageBase 是否被写坏",
        )
    return b"\x60\xff\x15" + struct.pack("<I", iat_va) + b"\x61\xe9" + struct.pack("<i", delta)


def _build_stub64(iat_va: int, delta: int) -> bytes:
    if not 0 <= iat_va <= 0xFFFFFFFFFFFFFFFF:
        raise ReError(f"iat_va={iat_va:#x} 超过 64 位", hint="检查 ImageBase 是否被写坏")
    prefix = bytes((
        0x9C,                    # pushfq
        0x50,                    # push rax
        0x51,                    # push rcx
        0x52,                    # push rdx
        0x41, 0x50,              # push r8
        0x41, 0x51,              # push r9
        0x41, 0x52,              # push r10
        0x41, 0x53,              # push r11
        0x48, 0xB8,              # mov rax, imm64
    ))
    middle = bytes((
        0xFF, 0x10,              # call qword ptr [rax]
        0x41, 0x5B,              # pop r11
        0x41, 0x5A,              # pop r10
        0x41, 0x59,              # pop r9
        0x41, 0x58,              # pop r8
        0x5A,                    # pop rdx
        0x59,                    # pop rcx
        0x58,                    # pop rax
        0x9D,                    # popfq
        0xE9,                    # jmp rel32
    ))
    return prefix + struct.pack("<Q", iat_va) + middle + struct.pack("<i", delta)


def _resolve_oep(pe: _PE, oep) -> tuple[int, int, bool]:
    """把 oep 统一成 (VA, RVA, 是否按 RVA 解释)。None 表示沿用原入口点。"""
    if oep is None:
        return pe.image_base + pe.entry, pe.entry, False
    if isinstance(oep, bool) or not isinstance(oep, int):
        raise ReError(
            f"oep 要整数或 None，收到 {type(oep).__name__}",
            hint="传原入口 VA；如果手里是 RVA，本函数会自动识别（小于 ImageBase）",
        )
    if oep <= 0:
        raise ReError(f"oep={oep:#x} 不合法", hint="跳回 0 等于没得跳；传原入口点的 VA 或 RVA")
    if oep < pe.image_base:
        return pe.image_base + oep, oep, True
    return oep, oep - pe.image_base, False


def install_entry_stub(data: bytes, iat_va: int, oep: int | None = None,
                       extra_align: bool = True,
                       section: str | None = None) -> tuple[bytes, dict]:
    """在节尾追加一段跳板，并让 AddressOfEntryPoint 指向它。

    跳板（PE32，13 字节）::

        60                  pushad
        FF 15 <iat_va:u32>  call dword ptr [iat_va]
        61                  popad
        E9 <rel32>          jmp OEP

    PE32+ 用 41 字节的等价形式（长模式下 0x60 非法），见模块文档。

    ``iat_va`` 必须是 **VA**。小于 ImageBase 的值会被当成 RVA 直接拒绝——这就是
    0xC0000005 事故的教训，这里不做任何"善意猜测"。

    ``oep`` 为 None 时跳回当前 AddressOfEntryPoint；大于等于 ImageBase 按 VA 解释，
    否则按 RVA 解释（报告里 ``oep.given_as_rva`` 会标出来）。

    ``extra_align`` 只影响落点：为 True（默认）时把跳板起点按 16 字节对齐，并在节尾
    留出足够落盘字节能容纳它；为 False 时紧接节内已用字节。跳板形式在两种情况下
    完全一样，只有 ``E9`` 后面的 rel32 随落点变化。

    ``section`` 省略时使用节表最后一节（``add_import`` 新建的节就是最后一节）。

    写完后会从字节里读回操作数，核对 ``iat_va == ImageBase + iat_rva``；跳板用的是
    绝对 VA，所以同时清掉可选头里的 ``DYNAMIC_BASE``，把映像钉在原基址。
    """
    raw = _as_bytes(data, "install_entry_stub")
    pe = _parse(raw, "install_entry_stub")
    image_base = pe.image_base
    if isinstance(iat_va, bool) or not isinstance(iat_va, int):
        raise ReError(
            f"iat_va 要整数，收到 {type(iat_va).__name__}",
            hint="传 add_import 报告里的 iat_va（VA，不是 RVA）",
        )
    if iat_va <= 0:
        raise ReError(f"iat_va={iat_va:#x} 不合法", hint="先 add_import，报告里会给出 IAT 的 VA")
    if iat_va < image_base:
        raise ReError(
            f"iat_va={iat_va:#x} 比 ImageBase={image_base:#x} 小：这看起来是 RVA，不是 VA",
            hint=(
                f"stub 里的 call [iat] 必须写绝对地址 ImageBase + RVA = "
                f"{image_base + iat_va:#x}；直接写 RVA 会让调用落到模块外，正是 0xC0000005 的成因"
            ),
        )
    iat_rva = va_to_rva(image_base, iat_va)
    if pe.machine not in (0x014C, 0x8664):
        machine_name = MACHINE_NAMES.get(pe.machine, f"0x{pe.machine:04x}")
        raise ReError(
            f"Machine={machine_name} 不是 x86/x64，本模块的跳板指令用不了",
            hint="ARM64 的 B/BL 是定长指令、寻址方式不同，得另外写跳板；这里只处理 i386/AMD64",
        )
    if iat_rva >= pe.size_of_image:
        raise ReError(
            f"iat_va={iat_va:#x}（RVA {iat_rva:#x}）超出 SizeOfImage={pe.size_of_image:#x}",
            hint="先 add_import 把 IAT 建进新节；或者核对报告里的 iat_va",
        )
    iat_section = pe.mapped(iat_rva)
    if iat_section is None:
        raise ReError(
            f"iat_va={iat_va:#x}（RVA {iat_rva:#x}）没有被任何节映射",
            hint="IAT 必须落在某个节里；先用 add_import 建好 IAT",
        )
    if pe.file_alignment <= 0:
        raise ReError("FileAlignment 为 0，不能把跳板按对齐落盘", hint="先修可选头里的对齐字段")

    if section is None:
        target = pe.sections[-1]
    else:
        target = next((item for item in pe.sections if item.name == section), None)
        if target is None:
            existing = ", ".join(item.name or f"section[{item.index}]" for item in pe.sections)
            raise ReError(
                f"找不到节 {section}",
                hint=f"现有节：{existing}；add_import 建的节默认叫 .licgate",
            )
    if not target.executable:
        raise ReError(
            f"节 {target.name} 没有 IMAGE_SCN_MEM_EXECUTE，放不了跳板",
            hint="用 add_import 新建的 .licgate（0xE0000020，RWX），或用 section 指向可执行节",
        )
    if target.raw_size == 0:
        raise ReError(
            f"节 {target.name} 没有落盘数据（SizeOfRawData 为 0），追加不了跳板",
            hint="先用 add_import 建一个带数据的节",
        )

    used = target.vsize if 0 < target.vsize <= target.raw_size else target.raw_size
    stub_offset = _align(used, 16) if extra_align else used
    stub_rva = target.rva + stub_offset
    stub_va = image_base + stub_rva
    stub_length = STUB32_LEN if pe.bits == 32 else STUB64_LEN
    next_va = stub_va + stub_length

    target_va, target_rva, oep_as_rva = _resolve_oep(pe, oep)
    delta = target_va - next_va
    if not -(1 << 31) <= delta <= (1 << 31) - 1:
        raise ReError(
            f"从跳板 {next_va:#x} 跳回 OEP {target_va:#x} 的距离 {delta} 超出 rel32 ±2GB",
            hint="换一个离 OEP 更近的节放跳板，或者先用 5 字节 E9 跳到近处的代码洞再转",
        )
    stub = (_build_stub32(iat_va, delta) if pe.bits == 32
            else _build_stub64(iat_va, delta))

    stub_end = stub_offset + stub_length
    new_raw_size = target.raw_size
    raw_grew = False
    if stub_end > target.raw_size:
        later = [item for item in pe.sections
                 if item.raw_size and item.raw_offset > target.raw_offset]
        if later:
            raise ReError(
                f"节 {target.name} 的原始数据后面还有节 {later[0].name}，不能就地加长",
                hint="把跳板放进文件里最后一个节（add_import 新建的节就是最后一个）",
            )
        tail = target.raw_offset + target.raw_size
        if tail < pe.length:
            raise ReError(
                f"节 {target.name} 的原始数据之后还有 {pe.length - tail:#x} 字节附加数据，"
                "就地加长会把它盖掉",
                hint="用 add_import 新建一个节放跳板，别在原文件的节尾巴上加长",
            )
        new_raw_size = _align(stub_end, pe.file_alignment)
        raw_grew = True
    new_vsize = max(target.vsize, stub_end)
    new_size_of_image = max(
        pe.size_of_image,
        _align(target.rva + new_vsize, pe.section_alignment) if pe.section_alignment
        else target.rva + new_vsize,
    )

    dll_before = pe.dll_characteristics
    dll_after = dll_before & ~DYNAMIC_BASE

    out = bytearray(raw)
    need = target.raw_offset + new_raw_size
    if need > len(out):
        out.extend(b"\0" * (need - len(out)))
    stub_offset_in_file = target.raw_offset + stub_offset
    out[stub_offset_in_file:stub_offset_in_file + stub_length] = stub
    struct.pack_into("<I", out, target.header_offset + SEC_VIRTUAL_SIZE, new_vsize)
    struct.pack_into("<I", out, target.header_offset + SEC_RAW_SIZE, new_raw_size)
    struct.pack_into("<I", out, pe.size_of_image_field, new_size_of_image)
    struct.pack_into("<I", out, pe.entry_field, stub_rva)
    if dll_after != dll_before:
        struct.pack_into("<H", out, pe.dll_characteristics_field, dll_after)

    # 回读自证：跳板字节、操作数口径、入口点是否真的落在可执行节
    back = bytes(out[stub_offset_in_file:stub_offset_in_file + stub_length])
    if back != stub:
        raise ReError(
            "写入后回读的跳板字节与预期不一致",
            hint="这是模块内部错误；请把输入、iat_va、oep 一并报出来",
        )
    operand_offset = STUB32_OPERAND_OFFSET if pe.bits == 32 else STUB64_OPERAND_OFFSET
    operand_fmt = "<I" if pe.bits == 32 else "<Q"
    operand = struct.unpack_from(operand_fmt, out, stub_offset_in_file + operand_offset)[0]
    if operand != iat_va:
        raise ReError(
            f"回读的跳板操作数 {operand:#x} 不等于 iat_va {iat_va:#x}",
            hint="地址口径又混了：操作数必须是 ImageBase + IAT RVA",
        )
    if iat_va != rva_to_va(pe.image_base, iat_rva):
        raise ReError(
            f"iat_va={iat_va:#x} != ImageBase + IAT RVA = {rva_to_va(pe.image_base, iat_rva):#x}",
            hint="跳板里的地址必须是 VA；写成 RVA 会让进程 0xC0000005",
        )
    final = _parse(bytes(out), "install_entry_stub")
    final_section = final.mapped(final.entry)
    if final_section is None or not final_section.executable:
        raise ReError(
            f"写入后入口点 RVA {final.entry:#x} 不在可执行节内",
            hint="换一个可执行节放跳板；这次没有写出可交付的文件",
        )

    layout = (
        "60 pushad | FF 15 <iat_va u32> call dword ptr [iat_va] | 61 popad | E9 <rel32> jmp OEP"
        if pe.bits == 32 else
        "9C pushfq | 50/51/52/41 50/41 51/41 52/41 53 push | "
        "48 B8 <iat_va u64> mov rax,iat_va | FF 10 call qword ptr [rax] | "
        "41 5B/41 5A/41 59/41 58/5A/59/58 pop | 9D popfq | E9 <rel32> jmp OEP"
    )
    report = {
        "ok": True,
        "bits": pe.bits,
        "image_base": image_base,
        "iat_va": iat_va,
        "iat_rva": iat_rva,
        "iat_section": iat_section.name,
        "va_assertion": f"iat_va({iat_va:#x}) == ImageBase({image_base:#x}) + iat_rva({iat_rva:#x})",
        "stub": {
            "rva": stub_rva,
            "va": stub_va,
            "file_offset": stub_offset_in_file,
            "length": stub_length,
            "bytes": stub.hex(),
            "operand_offset": operand_offset,
            "operand": f"{iat_va:#x}",
            "layout": layout,
        },
        "oep": {
            "va": target_va,
            "rva": target_rva,
            "given_as_rva": oep_as_rva,
        },
        "jump": {
            "rel32": delta,
            "next_va": next_va,
            "target_va": target_va,
            "target_rva": target_rva,
        },
        "entry": {
            "before_rva": pe.entry,
            "before_va": image_base + pe.entry,
            "after_rva": stub_rva,
            "after_va": stub_va,
        },
        "section": {
            "name": target.name,
            "index": target.index,
            "rva": target.rva,
            "va": image_base + target.rva,
            "raw_offset": target.raw_offset,
            "raw_size": new_raw_size,
            "vsize": new_vsize,
            "stub_offset": stub_offset,
            "raw_grew": raw_grew,
        },
        "extra_align": bool(extra_align),
        "dynamic_base_cleared": dll_after != dll_before,
        "dll_characteristics_before": dll_before,
        "dll_characteristics_after": dll_after,
        "size_of_image": new_size_of_image,
    }
    return bytes(out), report


# --------------------------------------------------------------------------
# inject：add_import + install_entry_stub + verify
# --------------------------------------------------------------------------

def inject(data: bytes, dll: str, func: str) -> tuple[bytes, dict]:
    """一步到位：加导入、装跳板、自检；自检不过就抛 :class:`ReError`。

    这是唯一该被 CLI 直接调用的入口。返回的 bytes 已经通过 :func:`verify`，
    报告里 ``verify`` 是完整自检结果，``add_import`` / ``install`` 是两步的原始报告。
    """
    raw = _as_bytes(data, "inject")
    staged, import_report = add_import(raw, dll, func)
    injected, stub_report = install_entry_stub(
        staged,
        import_report["iat_va"],
        oep=import_report["entry_va"],
    )
    verdict = verify(injected)
    if not verdict["ok"]:
        raise ReError(
            "注入后的 PE 自检没过，拒绝交付：" + "；".join(verdict["problems"][:5]),
            hint="这是 add_import/install_entry_stub 写出来的结构问题，文件不要落盘；"
                 "把 verify 的 problems 全文带回来定位",
        )
    report = {
        "ok": True,
        "dll": dll,
        "func": func,
        "bits": import_report["bits"],
        "image_base": import_report["image_base"],
        "iat_va": import_report["iat_va"],
        "iat_rva": import_report["iat_rva"],
        "original_entry_rva": import_report["entry_rva"],
        "original_entry_va": import_report["entry_va"],
        "entry_rva": stub_report["entry"]["after_rva"],
        "entry_va": stub_report["entry"]["after_va"],
        "section": import_report["section"],
        "import": import_report["import"],
        "stub": stub_report["stub"],
        "jump": stub_report["jump"],
        "reloc": import_report["reloc"],
        "dynamic_base_cleared": stub_report["dynamic_base_cleared"],
        "add_import": import_report,
        "install": stub_report,
        "verify": verdict,
    }
    return injected, report


# --------------------------------------------------------------------------
# smoke_run：真跑一次，看是活着还是立刻死
# --------------------------------------------------------------------------

def _terminate(proc: subprocess.Popen) -> None:
    """先 terminate 再 kill，最后一定 wait 收尸，绝不留下孤儿进程。"""
    for killer in (proc.terminate, proc.kill):
        if proc.poll() is not None:
            return
        try:
            killer()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
            return
        except subprocess.TimeoutExpired:
            continue
    try:
        proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        pass


def _normalize_exit_code(code: int | None) -> int | None:
    if code is None:
        return None
    if code < 0:  # Windows 上有些路径会把 DWORD 退出码报成有符号数
        code += 1 << 32
    return code


def smoke_run(path, seconds: float = 3.0, args: list[str] | None = None) -> dict:
    """启动目标，最多等 ``seconds`` 秒，返回它到底是活着、正常退出还是崩了。

    返回字段：``started / exited / exit_code / crashed / still_running / killed``，
    另附 ``path / command / pid / lifetime / reason / note / seconds`` 便于人看。

    崩溃判定：退出码 ``>= 0xC0000000``（NTSTATUS 异常），或生命周期短于
    ``SHORT_LIFETIME``（0.3 秒，启动即崩的典型形状，``short_lived=True`` 会同时标出，
    即使退出码是 0 也算——smoke 关心的是"能不能活下来"）。超时仍活着的进程会被强制
    结束，此时 ``still_running`` 与 ``killed`` 为 True、``exited`` 为 False。

    ``args`` 是给测试/CLI 传参用的可选扩展：``smoke_run(ping, 0.5, ["127.0.0.1", "-n", "30"])``。
    """
    target = Path(path)
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or seconds <= 0:
        raise ReError(
            f"seconds 要正数，收到 {seconds!r}",
            hint="例如 smoke_run(path, 3.0)；0 或负数会让等待毫无意义",
        )
    if args is None:
        argv = [str(target)]
    else:
        argv = [str(target), *[str(item) for item in args]]

    report = {
        "path": str(target),
        "command": argv,
        "pid": None,
        "started": False,
        "exited": False,
        "exit_code": None,
        "crashed": False,
        "still_running": False,
        "killed": False,
        "short_lived": False,
        "lifetime": None,
        "seconds": float(seconds),
        "reason": "",
        "note": "",
    }
    if not target.is_file():
        report["reason"] = f"文件不存在：{target}"
        return report

    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    started_at = time.monotonic()
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
        )
    except OSError as exc:
        report["reason"] = f"启动失败：{exc}"
        return report
    report["started"] = True
    report["pid"] = proc.pid
    try:
        try:
            code = proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            report["still_running"] = True
            report["killed"] = True
            report["note"] = (
                f"{seconds:g}s 内没有退出，已强制结束；这类目标要么在等输入，"
                "要么入口就卡住了"
            )
            report["reason"] = "超时仍在运行"
            _terminate(proc)
            return report
        lifetime = time.monotonic() - started_at
        report["exited"] = True
        report["exit_code"] = _normalize_exit_code(code)
        report["lifetime"] = round(lifetime, 3)
        exit_code = report["exit_code"]
        if exit_code is None:
            report["reason"] = "拿不到退出码"
        elif exit_code >= NTSTATUS_CRASH:
            report["crashed"] = True
            report["reason"] = f"退出码 {exit_code:#010x} 是 Windows NTSTATUS 异常（>= 0xC0000000）"
        elif lifetime < SHORT_LIFETIME:
            report["short_lived"] = True
            report["crashed"] = True
            report["reason"] = (
                f"进程只活了 {lifetime:.3f}s（< {SHORT_LIFETIME:g}s），"
                "疑似启动即崩或根本没跑起来"
            )
        elif exit_code:
            report["reason"] = f"退出码 {exit_code}（非 0）"
        else:
            report["reason"] = "正常退出，退出码 0"
        return report
    finally:
        if proc.poll() is None:
            _terminate(proc)
