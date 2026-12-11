"""LabVIEW RSRC 资源容器、LLB 载荷与 VI 机器码（VICD）解析。

LabVIEW 的 .vi/.ctl/.llb，以及用 LabVIEW 打包的 exe 里的资源，外面都套着一层
RSRC 容器（NeXT/Apple 风格的四字符资源表）。它分三段：文件头、数据区、信息区。

文件头 32 字节，全部大端::

    偏移  长度  含义
    0     6     签名 b"RSRC\\r\\n"（2.x/3.x 时代是 b"RSRC\\0\\0"）
    6     2     格式版本，当前都是 3
    8     4     文件类型四字符：LVIN=VI、LVAR=LLB、LVCC=控件、LVSB=子程序……
    12    4     创建者四字符，LabVIEW 固定 LBVW
    16    4     info_offset  信息区起点（指向第二个同样的 RSRC 头）
    20    4     info_size    信息区长度（含第二个头）
    24    4     data_offset  数据区起点（正常是 32，紧跟文件头）
    28    4     data_size    数据区长度

信息区先放一个 32 字节的 RSRC 头（字段与文件头一致），后面依次是：

* BlockInfoListHeader：5 个大端 u32 —— ``dataset_int1``、``dataset_int2``、
  ``dataset_int3``(恒为 32)、``blockinfo_offset``(恒为 52)、``blockinfo_size``。
  ``blockinfo_offset`` 相对**信息区起点**指向 BlockInfoHeader；
  ``blockinfo_size`` 是"块信息 + 段起始表"的总长，也正好是段名区起点。
* BlockInfoHeader：u32 ``count``，真实块数 = count + 1。
* 每个块一条 BlockHeader：``ident[4]`` + u32 ``count`` + u32 ``offset``。
  真实段数同样是 ``count + 1``（实测 LV13 的 VI 与 32 MB 的 LLB 都是这个
  "+1" 规则；pylabview 的 ``for i in range(header.count + 1)`` 也如此）。
  ``offset`` 相对 ``blockinfo_offset``。
* 每个段一条 BlockSectionStart，20 字节：``section_idx``、
  ``name_offset``（0xffffffff 表示没有名字）、``int3``、
  ``data_offset``（相对容器 data_offset）、``int5``。
* 其后是段名区；名字是 Pascal 串（1 字节长度 + 文本），``name_offset``
  相对段名区起点。

数据区里每个段是 **4 字节大端长度 + 该长度字节的原始数据**，数据按 4 字节
对齐。注意：有些资料把这里写成"16 字节 section data 头"，但在真实样本上不成立
——实测 LV13 的 VI 和 32 MB 的 LLB，下一段的偏移都正好是 ``4 + size`` 再向上
取 4 的倍数；pylabview 的 ``BlockSectionData`` 结构也只有 4 字节。本模块按实测
的 4 字节实现。

LLB 的 ``LVzp`` 段是一段被 LabVIEW 私有 XOR 流加密的标准 zip（LLB 里所有 VI
的集合）；解密后条目名就是 VI/控件在 LLB 里的名字。其余块（FLAG、LVSR、
VITS……）本模块只按 ident 列出，不解释内容；不认识的 ident 也照样保留。

VI 本身也是一个 RSRC 容器（类型 LVIN）。编译过的 VI 里 ``VICD``（VI Compiled
Data）段放机器码。段数据可能整体是 ``u32 解压后长度 + zlib 流``（LV 8.6 之后
默认），解压后结构以 LV13/i386 实测为例::

    0x00  u32  initProcOffset   初始化函数在 codeBlob 里的偏移（小端，i386）
    0x04  4B   codeID           b"i386"；x64 是 b"ux64"/b"mx64" 等
    0x08  u32  pTabOffset       补丁表偏移 = 机器码结束位置
    0x0C  u32  codeFlags
    0x10  u32  version          0x00800013 这类编码，大端
    0x14  4B   verifier         b"code"
    0x18  u32  numberOfBasicBlocks
    0x1C  u32  compilerOptimizationLevel  （LV12+；更老这里是 codeEndOffset）
    0x20  ...  hostCodeEntryVI  （i386 4 字节、x64 8 字节）
    ....  u32  codeEndOffset    补丁表 + footer 的结束位置
    ....  u32  signatureName
    ----  codeBlob：从头部结束到 pTabOffset，这一段才是机器码
    ----  pTabOffset..codeEndOffset 是补丁/重定位表
    ----  codeEndOffset 起是 footer：b"CODE" + 若干 u32（LV13/i386 共 24 字节）

实测 LV13 的 VI：i386 的头部 44 字节，codeBlob 为 ``44..pTabOffset``，补丁表
为 ``pTabOffset..codeEndOffset``，footer 从 codeEndOffset 到段尾，**没有**文本
符号表——app.zip 里 2003 个已编译 VI/控件全都找不到
`` 0001:00001C78       _Z17_InitCodePtrsProcPP13VICodePtrsRec`` 这种符号表。
某些构建会把链接器的 "Publics by Value" 符号表附在 footer 之后，本模块按文本
特征识别并放进 ``vicd_parts()["map"]``；没有就是 ``None``。

只依赖标准库；所有解析失败都抛 :class:`pwre.errors.ReError` 并带修复建议。
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from .errors import ReError

RSRC_SIGNATURE = b"RSRC\r\n"
RSRC_SIGNATURE_OLD = b"RSRC\x00\x00"
RSRC_SIGNATURES = (RSRC_SIGNATURE, RSRC_SIGNATURE_OLD)

HEADER_SIZE = 32
BLOCKINFO_LIST_SIZE = 20
BLOCKINFO_HEADER_SIZE = 4
BLOCK_HEADER_SIZE = 12
SECTION_START_SIZE = 20
SECTION_DATA_HEADER_SIZE = 4

# 防御性上限：真实文件远小于这些值，超过就说明偏移字段坏了
MAX_BLOCKS = 4096
MAX_SECTIONS = 1 << 16
MAX_SECTION_SIZE = 1 << 30
MAX_NAME_LEN = 4096

# 文件类型四字符 → 常见扩展名（给 CLI 做展示用）
FILE_TYPE_EXT = {
    "LVIN": "vi",
    "LVAR": "llb",
    "LVCC": "ctl",
    "LVSB": "lsb",
    "LVPJ": "lvproj",
    "LIBR": "lvlib",
    "LIBP": "lvlibp",
    "CLIB": "lvclass",
    "sVIN": "vit",
    "sVCC": "ctt",
    "LVXC": "xctl",
    "LVDL": "dlog",
    "LMNU": "mnu",
    "iUWl": "uir",
}

# i386/x86 是 little-endian，PPC/m68k 是 big-endian
CODE_ID_LE = {b"i386", b"ux86", b"m386", b"ux64", b"mx64", b"wx64"}
CODE_ID_BE = {b"ppc ", b"ppc64", b"m68k"}
CODE_ID_X64 = {b"ux64", b"mx64", b"wx64"}

LVZP_KEY_SEED = 0xEDB88320
_ROT32_MASK = 0xFFFFFFFF


# ---------------------------------------------------------------------------
# 基础结构
# ---------------------------------------------------------------------------


@dataclass
class Section:
    """一个资源段。``data`` 是数据区里原样存着的字节（可能是 zlib 压缩后的）。"""

    idx: int
    name_offset: int
    data_offset: int
    size: int
    data: bytes = b""
    name: str | None = None


@dataclass
class Block:
    """一个资源块，按 ident 区分（LVzp、VICD、LVSR……）。"""

    ident: str
    sections: list[Section] = field(default_factory=list)


@dataclass
class Container:
    """解析完的 RSRC 容器。"""

    fmtver: int
    file_type: str
    creator: str
    blocks: list[Block] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------


def _fourcc_str(raw: bytes) -> str:
    """四字符标识转字符串；非 ASCII 就按 latin-1 兜底，保证不抛异常。"""
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _fourcc_bytes(text: str) -> bytes:
    """字符串转四字符标识：不足补空格，超出截断。"""
    raw = text.encode("latin-1", "replace")
    return raw[:4].ljust(4, b" ")


def _read_u32(data: bytes, offset: int, what: str) -> int:
    """读一个大端 u32，越界就抛 ReError（不返回 None，免得调用方漏判）。"""
    if offset < 0 or offset + 4 > len(data):
        raise ReError(
            f"{what} 越界：偏移 0x{offset:X} 需要 4 字节，实际只有 {len(data)} 字节",
            hint="文件被截断或偏移字段损坏；重新导出原始 .vi/.llb 后再试",
        )
    return int.from_bytes(data[offset : offset + 4], "big")


def _parse_header(data: bytes, offset: int, what: str) -> tuple:
    """解析一个 32 字节 RSRC 头，返回 (fmtver, file_type, creator, info_off, info_size, data_off, data_size)。"""
    if offset < 0 or offset + HEADER_SIZE > len(data):
        raise ReError(
            f"{what}被截断：需要 {HEADER_SIZE} 字节，偏移 0x{offset:X} 之后只有 "
            f"{max(0, len(data) - offset)} 字节",
            hint="文件没拷全，或者根本不是 RSRC 容器；用 re id 再认一次格式",
        )
    sig, fmtver, ftype, creator, info_off, info_size, data_off, data_size = struct.unpack_from(
        ">6sH4s4sIIII", data, offset
    )
    if sig not in RSRC_SIGNATURES:
        raise ReError(
            f"{what}签名不对：{sig!r}，期望 b'RSRC\\r\\n'",
            hint="VI/LLB/控件是 RSRC 容器；exe、zip 等别的格式走对应的子命令",
        )
    return (
        fmtver,
        _fourcc_str(ftype),
        _fourcc_str(creator),
        info_off,
        info_size,
        data_off,
        data_size,
    )


def _looks_text(raw: bytes) -> bool:
    """粗略判断一段字节是不是可读文本（符号表是纯 ASCII）。"""
    if not raw:
        return False
    good = sum(1 for b in raw if b in (0x09, 0x0A, 0x0D) or 0x20 <= b <= 0x7E)
    return good / len(raw) >= 0.9


# ---------------------------------------------------------------------------
# RSRC 容器读取
# ---------------------------------------------------------------------------


def is_rsrc(data: bytes) -> bool:
    """判断一段字节是不是 RSRC 容器（只看 32 字节头里的签名）。"""
    return len(data) >= HEADER_SIZE and bytes(data[:6]) in RSRC_SIGNATURES


def read_container(data: bytes) -> Container:
    """解析 RSRC 容器，返回 :class:`Container`。

    把信息区里的块表、段起始表、段名区和数据区里的段数据全部读出来。
    不认识的 ident 也保留（只按四字符展示），方便 CLI 原样列出来。
    """
    data = bytes(data)
    fmtver, file_type, creator, info_off, info_size, data_off, data_size = _parse_header(
        data, 0, "RSRC 文件头"
    )
    if info_off < HEADER_SIZE or info_off + info_size > len(data):
        raise ReError(
            f"RSRC 信息区越界：偏移 0x{info_off:X} + 长度 0x{info_size:X} 超出文件 "
            f"0x{len(data):X} 字节",
            hint="info_offset/info_size 字段损坏；容器可能只拷了一半",
        )
    if data_off < HEADER_SIZE or data_off + data_size > len(data):
        raise ReError(
            f"RSRC 数据区越界：偏移 0x{data_off:X} + 长度 0x{data_size:X} 超出文件 "
            f"0x{len(data):X} 字节",
            hint="data_offset/data_size 字段损坏；确认拷的是完整容器而不是资源片段",
        )
    if info_size < HEADER_SIZE + BLOCKINFO_LIST_SIZE + BLOCKINFO_HEADER_SIZE + BLOCK_HEADER_SIZE:
        raise ReError(
            f"RSRC 信息区太小（{info_size} 字节），装不下块表",
            hint="这不是正常的 VI/LLB；可能把数据区当成了信息区",
        )

    # 信息区开头还有一份同样的 RSRC 头，只用来确认结构完整
    _parse_header(data, info_off, "RSRC 信息区头")

    list_off = info_off + HEADER_SIZE
    _dataset1, _dataset2, dataset3, blockinfo_offset, blockinfo_size = struct.unpack_from(
        ">5I", data, list_off
    )
    if dataset3 != HEADER_SIZE:
        raise ReError(
            f"BlockInfoListHeader 的 dataset_int3 应为 32，实际 {dataset3}",
            hint="偏移字段对不上，容器不是 LabVIEW 生成的或已损坏",
        )
    if blockinfo_offset < BLOCKINFO_LIST_SIZE or blockinfo_offset > info_size - BLOCKINFO_HEADER_SIZE:
        raise ReError(
            f"BlockInfoHeader 偏移不合理：{blockinfo_offset}（信息区 {info_size} 字节）",
            hint="blockinfo_offset 字段损坏；换一份原始文件",
        )
    if blockinfo_size < blockinfo_offset or blockinfo_size > info_size:
        raise ReError(
            f"BlockInfo 区长度不合理：blockinfo_size={blockinfo_size}，"
            f"blockinfo_offset={blockinfo_offset}，info_size={info_size}",
            hint="blockinfo_size 字段损坏；换一份原始文件",
        )

    blockinfo_off = info_off + blockinfo_offset
    blockinfo_end = info_off + info_size
    block_count = _read_u32(data, blockinfo_off, "BlockInfoHeader.blockinfo_count") + 1
    if block_count < 1 or block_count > MAX_BLOCKS:
        raise ReError(
            f"块数量异常：{block_count}（上限 {MAX_BLOCKS}）",
            hint="blockinfo_count 字段损坏；这不是正常 VI/LLB",
        )

    header_table_off = blockinfo_off + BLOCKINFO_HEADER_SIZE
    if header_table_off + BLOCK_HEADER_SIZE * block_count > blockinfo_end:
        raise ReError(
            f"块头表越界：{block_count} 个块头需要 "
            f"{BLOCK_HEADER_SIZE * block_count} 字节，信息区放不下",
            hint="blockinfo_count 或 info_size 字段损坏",
        )

    raw_blocks: list[tuple[str, int, int]] = []
    for i in range(block_count):
        off = header_table_off + i * BLOCK_HEADER_SIZE
        ident = _fourcc_str(data[off : off + 4])
        section_count = _read_u32(data, off + 4, f"块 {ident} 的段数") + 1
        section_off = _read_u32(data, off + 8, f"块 {ident} 的段表偏移")
        if section_count < 1 or section_count > MAX_SECTIONS:
            raise ReError(
                f"块 {ident} 的段数异常：{section_count}（上限 {MAX_SECTIONS}）",
                hint="段的 count 字段损坏；这不是正常 VI/LLB",
            )
        raw_blocks.append((ident, section_count, section_off))

    names_start = info_off + blockinfo_size
    blocks: list[Block] = []
    for ident, section_count, section_off in raw_blocks:
        table_off = blockinfo_off + section_off
        if table_off < header_table_off or table_off + SECTION_START_SIZE * section_count > blockinfo_end:
            raise ReError(
                f"块 {ident} 的段起始表越界：偏移 0x{table_off:X}，"
                f"{section_count} 条 × {SECTION_START_SIZE} 字节",
                hint="段的 offset 字段损坏；这不是正常 VI/LLB",
            )
        sections: list[Section] = []
        for j in range(section_count):
            entry = table_off + j * SECTION_START_SIZE
            idx, name_offset, _int3, rel_offset, _int5 = struct.unpack_from(">5I", data, entry)
            if rel_offset + SECTION_DATA_HEADER_SIZE > data_size:
                raise ReError(
                    f"块 {ident} 段 {idx} 的数据偏移越界：0x{rel_offset:X}，"
                    f"数据区只有 0x{data_size:X} 字节",
                    hint="段的 data_offset 字段损坏；文件可能被截断",
                )
            pos = data_off + rel_offset
            size = _read_u32(data, pos, f"块 {ident} 段 {idx} 的长度")
            if size > MAX_SECTION_SIZE or size > data_size - rel_offset - SECTION_DATA_HEADER_SIZE:
                raise ReError(
                    f"块 {ident} 段 {idx} 的长度异常：{size} 字节，"
                    f"数据区剩余 {data_size - rel_offset - SECTION_DATA_HEADER_SIZE} 字节",
                    hint="段长度字段损坏或文件被截断",
                )
            payload = data[pos + SECTION_DATA_HEADER_SIZE : pos + SECTION_DATA_HEADER_SIZE + size]
            name = _read_section_name(data, names_start, blockinfo_end, name_offset)
            sections.append(
                Section(
                    idx=idx,
                    name_offset=name_offset,
                    data_offset=rel_offset,
                    size=size,
                    data=payload,
                    name=name,
                )
            )
        blocks.append(Block(ident=ident, sections=sections))

    return Container(fmtver=fmtver, file_type=file_type, creator=creator, blocks=blocks)


def _read_section_name(data: bytes, names_start: int, names_end: int, name_offset: int) -> str | None:
    """读段名（Pascal 串）；没有名字或偏移坏了就返回 None，不打断整个解析。"""
    if name_offset == 0xFFFFFFFF:
        return None
    pos = names_start + name_offset
    if pos < names_start or pos >= names_end:
        return None
    length = data[pos]
    if length == 0 or length > MAX_NAME_LEN or pos + 1 + length > names_end:
        return None
    raw = data[pos + 1 : pos + 1 + length]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


# ---------------------------------------------------------------------------
# LLB 的 LVzp 载荷：LabVIEW 私有 XOR 流 + zip
# ---------------------------------------------------------------------------


def _lvzp_stream(data: bytes, encrypt: bool) -> bytes:
    """XOR 流的核心循环。

    状态 ``key`` 从 0xEDB88320 起步；解密时::

        plain = (key ^ cipher) & 0xFF
        key   = plain ^ rol32(key, 1)

    加密是它的逆：先算 ``cipher = key ^ plain``，再用 ``plain`` 推进 key。
    """
    key = LVZP_KEY_SEED
    out = bytearray(len(data))
    if encrypt:
        for i in range(len(data)):
            plain = data[i]
            out[i] = (key ^ plain) & 0xFF
            key = (plain ^ ((key << 1) | (key >> 31))) & _ROT32_MASK
    else:
        for i in range(len(data)):
            plain = (key ^ data[i]) & 0xFF
            out[i] = plain
            key = (plain ^ ((key << 1) | (key >> 31))) & _ROT32_MASK
    return bytes(out)


def lvzp_decrypt(data: bytes) -> bytes:
    """把 LLB 的 LVzp 段解密成标准 zip 字节。

    这是逐字节的状态链（每字节都依赖前一字节），纯 Python 大约 1 MB/s；
    32 MB 的 exe 内嵌 LLB 要几十秒，CLI 侧最好提示一句再跑。
    """
    return _lvzp_stream(bytes(data), encrypt=False)


def lvzp_encrypt(data: bytes) -> bytes:
    """把标准 zip 字节加密成 LLB 的 LVzp 段（:func:`lvzp_decrypt` 的逆）。"""
    return _lvzp_stream(bytes(data), encrypt=True)


def _open_zip(zip_bytes: bytes) -> tuple[zipfile.ZipFile, io.BytesIO]:
    """用 BytesIO 打开 zip，顺便把底层 buffer 交回去算数据偏移。"""
    buf = io.BytesIO(zip_bytes)
    try:
        zf = zipfile.ZipFile(buf)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ReError(
            "LVzp 载荷不是合法 zip",
            hint="LVzp 段要先 lvzp_decrypt 再交给 zipfile；若仍失败说明载荷损坏或不是 LLB",
        ) from exc
    return zf, buf


def _entry_data_offset(buf: io.BytesIO, info: zipfile.ZipInfo, total: int) -> int:
    """算条目数据在 zip 内的偏移（本地文件头 + 文件名 + extra）。"""
    if info.header_offset < 0 or info.header_offset + 30 > total:
        raise ReError(
            f"zip 条目 {info.filename!r} 的本地头偏移越界：{info.header_offset}",
            hint="zip 目录损坏；重新导出 LLB",
        )
    buf.seek(info.header_offset)
    head = buf.read(30)
    if len(head) < 30 or head[:4] != b"PK\x03\x04":
        raise ReError(
            f"zip 条目 {info.filename!r} 的本地文件头签名不对",
            hint="zip 结构和中央目录不一致；载荷可能被改坏",
        )
    name_len = int.from_bytes(head[26:28], "little")
    extra_len = int.from_bytes(head[28:30], "little")
    offset = info.header_offset + 30 + name_len + extra_len
    stored = info.compress_size if info.compress_size else info.file_size
    if offset + stored > total:
        raise ReError(
            f"zip 条目 {info.filename!r} 的数据越界：偏移 {offset} + 存储长度 {stored} "
            f"超出 {total} 字节",
            hint="zip 被截断；LLB 载荷不完整",
        )
    return offset


def zip_entries(zip_bytes: bytes) -> list[tuple[str, int, int]]:
    """列出 zip 里的条目，返回 ``[(名字, 解压后大小, 数据在 zip 内的偏移)]``。

    偏移是**数据本身**在 zip 文件里的位置（本地头之后），便于直接切片取证；
    不是中央目录里的 header_offset。LabVIEW 的 LLB 载荷都是 ZIP_STORED，
    所以 ``zip_bytes[offset:offset + size]`` 就是原文；如果是 DEFLATE 条目，
    ``size`` 仍是解压后大小，实际存储长度要看 zip 目录里的 compress_size。
    """
    zf, buf = _open_zip(bytes(zip_bytes))
    buf.seek(0, io.SEEK_END)
    total = buf.tell()
    entries: list[tuple[str, int, int]] = []
    for info in zf.infolist():
        if info.is_dir():
            continue
        entries.append((info.filename, info.file_size, _entry_data_offset(buf, info, total)))
    return entries


def _safe_parts(name: str) -> list[str]:
    """把 zip 条目名拆成安全路径段；绝对路径、盘符、.. 一律拒绝。"""
    if not name or "\x00" in name:
        raise ReError(
            f"zip 条目名非法：{name!r}",
            hint="空的或含 NUL 的条目名按恶意输入处理",
        )
    text = name.replace("\\", "/")
    if text.startswith("/"):
        raise ReError(
            f"zip 条目是绝对路径，拒绝解压：{name}",
            hint="只允许相对路径；绝对路径会写到目标目录之外",
        )
    if re.match(r"^[A-Za-z]:", text):
        raise ReError(
            f"zip 条目带盘符，拒绝解压：{name}",
            hint="只允许相对路径；盘符会写到目标目录之外",
        )
    parts = [part for part in text.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ReError(
            f"zip 条目试图向上穿越目录，拒绝解压：{name}",
            hint="只允许解压到目标目录内部；.. 会覆盖目录外的文件",
        )
    if not parts:
        raise ReError(
            f"zip 条目名为空：{name!r}",
            hint="跳过这种条目，或重新打包 LLB",
        )
    return parts


def extract_zip(zip_bytes: bytes, outdir) -> list[Path]:
    """把 zip 解到 ``outdir``，返回写出的文件路径列表。

    只解文件，不保留权限位；目录条目会建目录但不进返回值。
    路径穿越（``..``、绝对路径、盘符）直接抛 :class:`ReError`。
    """
    zf, _buf = _open_zip(bytes(zip_bytes))
    root = Path(outdir).expanduser().resolve()
    root.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for info in zf.infolist():
        parts = _safe_parts(info.filename)
        target = root.joinpath(*parts)
        is_dir = info.filename.endswith(("/", "\\"))
        if is_dir:
            target.mkdir(parents=True, exist_ok=True)
            continue
        if info.flag_bits & 0x01:
            raise ReError(
                f"zip 条目 {info.filename!r} 带密码，无法直接解压",
                hint="LabVIEW LVzp 载荷里的 zip 一般不再加密；先解密 LVzp 再试",
            )
        resolved = target.resolve()
        if not resolved.is_relative_to(root):
            raise ReError(
                f"zip 条目越界，拒绝解压：{info.filename}",
                hint="解析后的路径不在目标目录内；按恶意压缩包处理",
            )
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(zf.read(info))
        written.append(target)
    return written


# ---------------------------------------------------------------------------
# VI：RSRC 里的块清单与 VICD 机器码
# ---------------------------------------------------------------------------


def vi_blocks(vi_bytes: bytes) -> list[tuple[str, int]]:
    """列出 VI 容器里的块：``[(ident, 原始数据总长)]``。

    长度按段数据区里**存储**的字节数累加（VICD 这种 zlib 压缩段是压缩后大小，
    解压后的大小由 :func:`vicd_parts` 负责）。
    """
    container = read_container(vi_bytes)
    return [(block.ident, sum(section.size for section in block.sections)) for block in container.blocks]


def _is_zlib(buf: bytes) -> bool:
    """看两字节头是否合法 zlib（CMF/FLG）。"""
    return len(buf) >= 2 and (buf[0] & 0x0F) == 8 and ((buf[0] << 8) | buf[1]) % 31 == 0


def _inflate_section(data: bytes) -> bytes:
    """段数据如果 是 ``u32 明文长度 + zlib 流`` 就解压，否则原样返回。

    判断条件很严：zlib 头合法、能解开、且长度与头部声明一致，三者都满足才认。
    """
    if len(data) >= 8 and _is_zlib(data[4:]):
        declared = int.from_bytes(data[:4], "big")
        try:
            out = zlib.decompress(data[4:])
        except zlib.error:
            return data
        if len(out) == declared:
            return out
    return data


def _vi_major_version(container: Container) -> int:
    """从 vers / LVSR 块里取 LabVIEW 主版本号；取不到返回 0。"""
    for block in container.blocks:
        if block.ident != "vers":
            continue
        for section in block.sections:
            if section.idx == 4 and len(section.data) >= 4:
                code = int.from_bytes(section.data[:4], "big")
                return ((code >> 28) & 0x0F) * 10 + ((code >> 24) & 0x0F)
    for block in container.blocks:
        if block.ident != "LVSR":
            continue
        for section in block.sections:
            if len(section.data) >= 8:
                code = int.from_bytes(section.data[4:8], "big")
                return ((code >> 28) & 0x0F) * 10 + ((code >> 24) & 0x0F)
    return 0


def _vicd_endian(raw: bytes) -> str:
    """按 codeID 决定字节序；未知 codeID 就看哪种字节序能得到合理的 pTabOffset。"""
    code_id = raw[4:8]
    if code_id in CODE_ID_LE:
        return "little"
    if code_id in CODE_ID_BE:
        return "big"
    for endian in ("little", "big"):
        ptab = int.from_bytes(raw[8:12], endian)
        if 12 <= ptab <= len(raw):
            return endian
    return "little"


def _vicd_candidates(code_id: bytes, major: int) -> list[tuple[int, int, int]]:
    """返回候选的 (头部长度, codeEndOffset 位置, footer 长度)。"""
    arch = 8 if code_id in CODE_ID_X64 else 4
    layouts = []
    if major >= 12 or major == 0:
        # init/codeID/pTab/flags/version/verifier/nBlocks/optLevel
        # + hostCodeEntryVI(arch) + codeEnd(4) + signatureName(4)
        layouts.append((40 + arch, 32 + arch, 12 + 3 * arch))
    if major == 0 or 5 <= major < 12:
        # init/codeID/pTab/flags/version/verifier/nBlocks
        # + codeEnd(arch) + hostCodeEntryVI(4) + signatureName(4)
        layouts.append((36 + arch, 28, 12 + 2 * arch))
    return layouts


def _vicd_layout(
    raw: bytes, code_id: bytes, endian: str, major: int
) -> tuple[int, int, int, int]:
    """挑一个能通过 footer 校验的头部布局，返回 (头长, pTab, codeEnd, footer 长)。"""
    ptab = int.from_bytes(raw[8:12], endian)
    if not (12 <= ptab <= len(raw)):
        raise ReError(
            f"VICD 补丁表偏移越界：0x{ptab:X}，段长 0x{len(raw):X}",
            hint="字节序猜错或 VICD 段被截断；换一份原始 VI",
        )
    candidates = _vicd_candidates(code_id, major)
    if not candidates:
        raise ReError(
            f"LabVIEW 版本太老（{major}.x），VICD 头部是跳转指令布局，本模块不支持",
            hint="LV5 之前的 VI 请用 pylabview 之类的专用工具",
        )
    arch = 8 if code_id in CODE_ID_X64 else 4
    for header_size, code_end_off, footer_len in candidates:
        if header_size > ptab or code_end_off + 4 > len(raw):
            continue
        # 老布局（LV5~11）的 codeEndOffset 是 arch 宽；新布局（LV12+）恒为 4 字节
        width = arch if code_end_off == 28 else 4
        if code_end_off + width > len(raw):
            continue
        code_end = int.from_bytes(raw[code_end_off : code_end_off + width], endian)
        if code_end < ptab or code_end + footer_len > len(raw):
            continue
        if raw[code_end : code_end + 4] != b"CODE":
            continue
        return header_size, ptab, code_end, footer_len
    raise ReError(
        f"VICD 头部布局对不上（codeID={code_id!r}，LabVIEW {major or '?'}.x，"
        f"pTabOffset=0x{ptab:X}）",
        hint="可能是未编译的 VI 或新的 VICD 变体；先确认 vers 块里的版本号",
    )


def _find_symbol_map(raw: bytes, start: int) -> tuple[str | None, int]:
    """在 footer 之后找链接器符号表文本；没有就返回 (None, 0)。"""
    if start < len(raw):
        tail = raw[start:].rstrip(b"\x00")
        if tail and _looks_text(tail):
            return tail.decode("latin-1"), start
    # 兜底：符号表可能夹在其它数据之后，按 "0001:XXXXXXXX" 行首特征找
    match = re.search(rb"0001:[0-9A-Fa-f]{4,16}", raw)
    if match:
        begin = raw.rfind(b"\n", 0, match.start()) + 1
        chunk = raw[begin:].rstrip(b"\x00")
        if chunk and _looks_text(chunk):
            return chunk.decode("latin-1"), begin
    return None, 0


def _vicd_section(container: Container) -> Section:
    """找 VICD 块并取它的默认段（idx 0，没有就取第一个）。"""
    for block in container.blocks:
        if block.ident != "VICD":
            continue
        for section in block.sections:
            if section.idx == 0:
                return section
        if block.sections:
            return block.sections[0]
    raise ReError(
        "这个容器里没有 VICD 块，取不到机器码",
        hint="VICD 只在编译过的 VI 里；.ctl/.lvlib 或未编译的 VI 没有机器码，"
        "先用 re id 看文件类型",
    )


def vicd_parts(vi_bytes: bytes) -> dict:
    """拆出 VICD 的机器码和符号表。

    返回 ``{"code": bytes, "map": str | None, "code_offset": int, "map_offset": int}``：

    * ``code``：机器码，从 VICD 头部之后到补丁表之前；
    * ``map``：footer 之后的符号表文本，没有就是 ``None``；
    * ``code_offset``：机器码在**解压后的 VICD 段**里的偏移；
    * ``map_offset``：符号表在解压后的 VICD 段里的偏移，没有时为 0。
    """
    container = read_container(vi_bytes)
    section = _vicd_section(container)
    raw = _inflate_section(section.data)
    if len(raw) < 12:
        raise ReError(
            f"VICD 段太短（解压后 {len(raw)} 字节），读不出头部",
            hint="VICD 段损坏；换一份原始 VI",
        )
    code_id = raw[4:8]
    endian = _vicd_endian(raw)
    major = _vi_major_version(container)
    header_size, ptab, code_end, footer_len = _vicd_layout(raw, code_id, endian, major)
    code = bytes(raw[header_size:ptab])
    map_text, map_offset = _find_symbol_map(raw, min(len(raw), code_end + footer_len))
    return {
        "code": code,
        "map": map_text,
        "code_offset": header_size,
        "map_offset": map_offset,
    }


def vicd_code(vi_bytes: bytes) -> bytes:
    """只要机器码，等价于 ``vicd_parts(vi_bytes)["code"]``。"""
    return vicd_parts(vi_bytes)["code"]


def vicd_map(vi_bytes: bytes) -> str:
    """只要符号表文本；没有符号表返回空串。"""
    return vicd_parts(vi_bytes)["map"] or ""


# ---------------------------------------------------------------------------
# 最小写入器：pack_container / pack_llb
# ---------------------------------------------------------------------------


def _normalize_blocks(blocks) -> list[Block]:
    """把各种输入（Block / (ident, bytes) / (ident, [Section|bytes])）统一成 Block 列表。"""
    if isinstance(blocks, Block):
        blocks = [blocks]
    result: list[Block] = []
    for item in blocks:
        if isinstance(item, Block):
            ident, raw_sections = item.ident, list(item.sections)
        elif isinstance(item, (tuple, list)) and len(item) == 2 and isinstance(item[0], str):
            ident, raw_sections = item
            if isinstance(raw_sections, (bytes, bytearray)):
                raw_sections = [bytes(raw_sections)]
            else:
                raw_sections = list(raw_sections)
        else:
            raise ReError(
                f"看不懂的 block 写法：{type(item).__name__}",
                hint="传 Block 对象，或 (ident, bytes) / (ident, [bytes 或 Section])",
            )
        sections: list[Section] = []
        for i, section in enumerate(raw_sections):
            if isinstance(section, Section):
                sections.append(
                    Section(
                        idx=section.idx,
                        name_offset=section.name_offset,
                        data_offset=section.data_offset,
                        size=len(section.data),
                        data=bytes(section.data),
                    )
                )
            elif isinstance(section, (bytes, bytearray)):
                payload = bytes(section)
                sections.append(
                    Section(
                        idx=i,
                        name_offset=0xFFFFFFFF,
                        data_offset=0,
                        size=len(payload),
                        data=payload,
                    )
                )
            else:
                raise ReError(
                    f"块 {ident} 的段类型不支持：{type(section).__name__}",
                    hint="段要么是 Section，要么是 bytes",
                )
        result.append(Block(ident=ident, sections=sections))
    if not result:
        raise ReError("容器里至少要有 1 个 block", hint="pack_container 传 [(ident, bytes)] 形式的块表")
    for block in result:
        if not block.sections:
            raise ReError(
                f"块 {block.ident} 没有 section",
                hint="每个块至少有 1 个段；不要传空列表",
            )
    return result


def pack_container(blocks, file_type: str = "LVAR", creator: str = "LBVW") -> bytes:
    """把块表打成 RSRC 容器，布局与 :func:`read_container` 的预期一一对应。

    数据区在前（紧跟 32 字节文件头），信息区在文件末尾；段数据一律按
    ``4 字节长度 + 数据 + 4 字节对齐``顺序摆放，段名区为空（name_offset 全写
    0xffffffff）。这样 ``pack_container(read_container(x).blocks)`` 对同一份
    输入是字节稳定的。
    """
    normalized = _normalize_blocks(blocks)
    data = bytearray()
    section_offsets: list[list[int]] = []
    for block in normalized:
        offsets: list[int] = []
        for section in block.sections:
            offsets.append(len(data))
            data += struct.pack(">I", len(section.data))
            data += section.data
            data += b"\x00" * ((-len(data)) % 4)
        section_offsets.append(offsets)

    data_size = len(data)
    info_offset = HEADER_SIZE + data_size
    block_count = len(normalized)
    blockinfo_offset = HEADER_SIZE + BLOCKINFO_LIST_SIZE
    total_sections = sum(len(block.sections) for block in normalized)
    blockinfo_size = (
        blockinfo_offset
        + BLOCKINFO_HEADER_SIZE
        + BLOCK_HEADER_SIZE * block_count
        + SECTION_START_SIZE * total_sections
    )
    info_size = blockinfo_size  # 不写段名区

    header = struct.pack(
        ">6sH4s4sIIII",
        RSRC_SIGNATURE,
        3,
        _fourcc_bytes(file_type),
        _fourcc_bytes(creator),
        info_offset,
        info_size,
        HEADER_SIZE,
        data_size,
    )

    info = bytearray(header)  # 信息区开头那份同样的 RSRC 头
    info += struct.pack(">5I", 0, 0, HEADER_SIZE, blockinfo_offset, blockinfo_size)
    info += struct.pack(">I", block_count - 1)

    section_table_offset = BLOCKINFO_HEADER_SIZE + BLOCK_HEADER_SIZE * block_count
    for block in normalized:
        info += struct.pack(
            ">4sII",
            _fourcc_bytes(block.ident),
            len(block.sections) - 1,
            section_table_offset,
        )
        section_table_offset += SECTION_START_SIZE * len(block.sections)

    for block, offsets in zip(normalized, section_offsets):
        for section, data_offset in zip(block.sections, offsets):
            info += struct.pack(">5I", section.idx, 0xFFFFFFFF, 0, data_offset, 0)

    if len(info) != info_size:
        raise ReError(
            f"内部错误：生成的 info 区长 {len(info)} 字节，声明 {info_size} 字节",
            hint="这是写入器 bug，不是输入问题；报告给维护者",
        )
    return header + bytes(data) + bytes(info)


def _clean_entry_name(name: str) -> str:
    """打包前清洗条目名：拒绝绝对路径和 ..，统一用 '/' 分隔。"""
    return "/".join(_safe_parts(name))


def pack_llb(entries, compress: bool = False) -> bytes:
    """把 ``[(名字, 内容字节)]`` 打成一个 LLB：zip 后 XOR 加密进 LVAR 容器。

    ``compress=False`` 用 ZIP_STORED（默认，和 LabVIEW 的 LLB 里已压缩数据更接近，
    也便于按偏移切片）；``compress=True`` 用 ZIP_DEFLATED。
    时间戳固定成 1980-01-01，保证同样输入得到同样字节。
    """
    entries = list(entries)
    if not entries:
        raise ReError("LLB 里至少要有 1 个条目", hint="传 [('名字.vi', 内容字节)]")
    method = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as zf:
        for name, payload in entries:
            clean = _clean_entry_name(name)
            info = zipfile.ZipInfo(clean, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = method
            info.create_system = 0
            info.external_attr = 0o644 << 16
            zf.writestr(info, bytes(payload))
    encrypted = lvzp_encrypt(buf.getvalue())
    block = Block(
        ident="LVzp",
        sections=[
            Section(
                idx=0,
                name_offset=0xFFFFFFFF,
                data_offset=0,
                size=len(encrypted),
                data=encrypted,
            )
        ],
    )
    return pack_container([block], file_type="LVAR", creator="LBVW")
