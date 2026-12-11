"""未知二进制块分诊：先量熵、再找定长分块的重复、最后试解压。

实战场景：一个固件里的载荷长这样——开头 u32 大端长度，后面是 8 字节
一块的密文。只看熵只会得到"高熵，可能是压缩或加密"，没有任何下一步。
这里把这三种证据摆在一起：分块熵的形状、固定块长的重复率、magic 与
全偏移解压命中，最后给一句中文结论和可执行的下一步。
"""

import bz2
import lzma
import struct
import zlib

from .detect import entropy, looks_text
from .out import human_size

# 分块熵默认切 16 段：够看出"前段明文头 + 后段密文"的形状
CHUNK_DEFAULT = 16
# 定长分块只试这些尺寸：4/8/16/32 覆盖常见分组密码和固件对齐
BLOCK_SIZES = (4, 8, 16, 32)
# 头部长度未知，4..16 字节都要试；同一 block_size 下 4 和 12 是同一套边界
ALIGN_MIN, ALIGN_MAX = 4, 16
MIN_BLOCK_BYTES = 64
# 重复率门槛：随机 4 字节块碰撞概率约 1e-5 量级，2% 已明显异常
REPEAT_FLOOR = 0.02
MIN_REPEATED = 8
CHANCE_MARGIN = 20
MAX_DECOMPRESSED = 4 << 20
# magic 只在开头 4 KB 里找：容器/固件头都在这里
MAGIC_WINDOW = 4096
MAX_MAGIC_HITS = 64

COMPRESSION_FORMATS = {
    "zip", "gzip", "zlib", "7z", "rar", "xz", "bzip2", "lzma", "zstd", "lz4",
}

# (格式, 中文名, magic)。zlib 另有头部校验与试解压，见 _zlib_header_ok
SIGNATURES = (
    ("zip", "ZIP 归档", b"PK\x03\x04"),
    ("zip", "ZIP 空归档/分卷尾", b"PK\x05\x06"),
    ("gzip", "gzip 压缩流", b"\x1f\x8b\x08"),
    ("7z", "7-Zip 压缩包", b"7z\xbc\xaf\x27\x1c"),
    ("rar", "RAR v5 压缩包", b"Rar!\x1a\x07\x01\x00"),
    ("rar", "RAR v4 压缩包", b"Rar!\x1a\x07\x00"),
    ("xz", "xz 压缩流", b"\xfd7zXZ\x00"),
    ("zstd", "zstd 压缩流", b"\x28\xb5\x2f\xfd"),
    ("lz4", "LZ4 帧", b"\x04\x22\x4d\x18"),
    ("lzma", "LZMA 裸流（.lzma）", b"\x5d\x00\x00"),
    ("elf", "ELF 可执行文件", b"\x7fELF"),
    ("pe", "PE/DOS 可执行文件（MZ）", b"MZ"),
    ("pdf", "PDF 文档", b"%PDF"),
    ("sqlite", "SQLite 数据库", b"SQLite format 3\x00"),
    ("png", "PNG 图片", b"\x89PNG\r\n\x1a\n"),
    ("jpeg", "JPEG 图片", b"\xff\xd8\xff\xe0"),
    ("jpeg", "JPEG 图片", b"\xff\xd8\xff\xe1"),
    ("uimage", "U-Boot uImage", b"\x27\x05\x19\x56"),
)

UIMAGE_MAGIC = b"\x27\x05\x19\x56"

SRAM_RANGES = (
    (0x20000000, 0x20100000),
    (0x10000000, 0x10010000),
    (0x24000000, 0x24080000),
    (0x30000000, 0x30010000),
)

# 4 字节块用整数比较比 bytes 快；全同字节的块先排除（填充不是密文）
_UNIFORM4 = frozenset(byte * 0x01010101 for byte in range(256))
_STRUCT4 = struct.Struct("<I")


def _empty_probe(reason: str) -> dict:
    return {
        "block_size": None,
        "repeated_blocks": 0,
        "total_blocks": 0,
        "ratio": 0.0,
        "alignment_offsets": [],
        "candidates": [],
        "note": reason,
    }


def _chance_ratio(total: int, block_size: int) -> float:
    """随机数据的期望碰撞率：生日问题的近似值，用来证明重复率不是巧合。"""
    if total < 2:
        return 0.0
    pairs = total * (total - 1) / 2
    return min(0.5, pairs / float(1 << (8 * block_size)))


def _block_stats(data: bytes, start: int, block_size: int) -> dict:
    """从 start 起按 block_size 分组，统计重复块。

    全同字节的块（全零填充、0xFF 填充）直接跳过：它们会让"重复率"爆表，
    但那是填充/表结构，不是分组密码的证据。4 字节块走整数比较，快一倍。
    """
    seen: dict = {}
    total = repeated = 0
    limit = len(data) - block_size + 1
    if block_size == 4:
        unpack = _STRUCT4.unpack_from
        for offset in range(start, limit, 4):
            value = unpack(data, offset)[0]
            if value in _UNIFORM4:
                continue
            total += 1
            count = seen.get(value, 0)
            seen[value] = count + 1
            if count:
                repeated += 1
    else:
        for offset in range(start, limit, block_size):
            block = data[offset : offset + block_size]
            # 先比首尾字节：随机块几乎立刻排除，只有填充块才真的数一遍
            if block[0] == block[-1] and block.count(block[0]) == block_size:
                continue
            total += 1
            count = seen.get(block, 0)
            seen[block] = count + 1
            if count:
                repeated += 1
    ratio = repeated / total if total else 0.0
    return {
        "start": start,
        "total": total,
        "repeated": repeated,
        "ratio": ratio,
        "chance": _chance_ratio(total, block_size),
    }


def block_cipher_probe(data: bytes) -> dict:
    """找固定块长的密文：4/8/16/32 逐档试，重复率明显高于随机才算数。

    判定顺序有讲究：8 字节分组重复时，4 字节分组必然也重复（子块继承了
    重复），所以候选里取"仍然成立的最大块长"。数据太短、像文本、命中压缩
    magic、或只有全零填充时返回 block_size=None，不硬凑结论。
    """
    size = len(data)
    if size < MIN_BLOCK_BYTES:
        return _empty_probe(f"只有 {size} 字节，不够判断分块结构")
    if looks_text(data):
        return _empty_probe("内容像文本：重复来自排版/字段，不是定长密文")
    compression = _first_compression_magic(data)
    if compression:
        return _empty_probe(
            f"偏移 {compression['offset']} 命中 {compression['name']}："
            "重复块更可能来自压缩字典或重复明文，不是固定分组密文"
        )

    per_size: dict[int, list[dict]] = {}
    for block_size in BLOCK_SIZES:
        # 分组只取决于 start % block_size：同一余数用同一套块边界，
        # 只差最前面一块。按余数去重能把 13 次扫描压到 block_size 次。
        by_residue: dict[int, dict] = {}
        rows = []
        for start in range(ALIGN_MIN, ALIGN_MAX + 1):
            residue = start % block_size
            if residue not in by_residue:
                by_residue[residue] = _block_stats(data, start, block_size)
            rows.append({**by_residue[residue], "start": start})
        per_size[block_size] = rows

    best_ratio = max((max(row["ratio"] for row in rows) for rows in per_size.values()), default=0.0)
    strong: list[int] = []
    for block_size in BLOCK_SIZES:
        top = max(per_size[block_size], key=lambda row: row["ratio"])
        if (
            top["repeated"] >= MIN_REPEATED
            and top["ratio"] >= REPEAT_FLOOR
            and top["ratio"] > top["chance"] * CHANCE_MARGIN
            and top["ratio"] >= best_ratio * 0.5
        ):
            strong.append(block_size)

    candidates = []
    for block_size in BLOCK_SIZES:
        top = max(per_size[block_size], key=lambda row: row["ratio"])
        candidates.append(
            {
                "block_size": block_size,
                "ratio": round(top["ratio"], 4),
                "repeated_blocks": top["repeated"],
                "total_blocks": top["total"],
                "chance": float(f"{top['chance']:.3g}"),
                "best_start": top["start"],
            }
        )

    if not strong:
        return {
            **_empty_probe(
                "4/8/16/32 字节分块的重复率都接近随机碰撞概率：不像固定块密文"
                "（也可能是 CBC 这类链式模式，块间没有重复）"
            ),
            "candidates": candidates,
        }

    block_size = max(strong)
    top = max(per_size[block_size], key=lambda row: row["ratio"])
    # 报出去的 repeated/total 用真实起始偏移重算一遍，别拿同余数的替身统计
    top = _block_stats(data, top["start"], block_size)
    floor = max(REPEAT_FLOOR, top["ratio"] * 0.5)
    alignments = [
        row["start"]
        for row in per_size[block_size]
        if row["ratio"] >= floor and row["repeated"] >= MIN_REPEATED
    ]
    note = (
        f"{block_size} 字节分组在偏移 {top['start']} 起重复率 {top['ratio']:.1%}"
        f"（{top['repeated']}/{top['total']} 块），随机碰撞期望只有 {top['chance']:.2e}："
        f"符合 ECB/固定分组密文特征"
    )
    if len(alignments) > 1:
        note += f"；对齐偏移 {alignments} 都能看到信号（头部长度可能是 {alignments[0]} 字节）"
    return {
        "block_size": block_size,
        "repeated_blocks": top["repeated"],
        "total_blocks": top["total"],
        "ratio": round(top["ratio"], 4),
        "alignment_offsets": alignments,
        "candidates": candidates,
        "note": note,
    }


def _zlib_header_ok(data: bytes, offset: int) -> bool:
    """zlib 头：CM=8、CINFO≤8、校验和 mod 31 为 0，且真的能解出一点东西。"""
    if offset + 2 > len(data):
        return False
    cmf, flg = data[offset], data[offset + 1]
    if cmf & 0x0F != 8 or cmf >> 4 > 8:
        return False
    if (cmf << 8 | flg) % 31:
        return False
    if flg & 0x20:  # FDICT：需要预置字典，当不了"独立可解"的命中
        return False
    if offset + 3 > len(data) or data[offset + 2] & 0x06 == 0x06:
        return False
    try:
        blob = zlib.decompressobj().decompress(data[offset:], 256)
    except zlib.error:
        return False
    return bool(blob)


def _gzip_uimage(data: bytes, offset: int) -> bool:
    """gzip 流的头 8 字节解出来是不是 U-Boot uImage magic。"""
    try:
        plain = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(data[offset:], 16)
    except zlib.error:
        return False
    return plain[:4] == UIMAGE_MAGIC


def _arm_vector_candidate(data: bytes, offset: int) -> tuple[int, int] | None:
    """Cortex-M 向量表候选：SP 落在 SRAM、Reset 带 Thumb 位、NMI 合理。"""
    if offset + 12 > len(data):
        return None
    sp, reset, nmi = struct.unpack_from("<III", data, offset)
    if sp == 0 or sp & 3 or not any(low <= sp < high for low, high in SRAM_RANGES):
        return None
    target = reset & ~1
    if not reset & 1 or not 0x00010000 <= target < 0x20000000:
        return None
    nmi_target = nmi & ~1
    nmi_ok = nmi == 0 or (nmi & 1 and 0x00010000 <= nmi_target < 0x20000000)
    if not nmi_ok:
        return None
    return sp, reset


def magic_hits(data: bytes) -> list[dict]:
    """在偏移 0 和开头 4 KB 里找已知容器/固件签名。"""
    if not data:
        return []
    window = data[:MAGIC_WINDOW]
    hits: list[dict] = []

    def add(offset: int, fmt: str, name: str) -> None:
        if len(hits) >= MAX_MAGIC_HITS:
            return
        hits.append(
            {
                "offset": offset,
                "format": fmt,
                "name": name,
                "magic": window[offset : offset + 8].hex(),
            }
        )

    for fmt, name, signature in SIGNATURES:
        if len(signature) == 2 and signature == b"MZ":
            # 偏移 0 的 MZ 就是 DOS/PE 文件；别处只认后面真的跟着 PE 头的
            start = 0
            while len(hits) < MAX_MAGIC_HITS:
                position = window.find(signature, start)
                if position < 0:
                    break
                if position == 0:
                    add(position, fmt, name)
                elif position + 0x40 <= len(window):
                    pe_off = struct.unpack_from("<I", window, position + 0x3C)[0]
                    if window[position + pe_off : position + pe_off + 4] == b"PE\x00\x00":
                        add(position, fmt, name)
                start = position + 1
            continue
        start = 0
        while len(hits) < MAX_MAGIC_HITS:
            position = window.find(signature, start)
            if position < 0:
                break
            if fmt == "gzip" and _gzip_uimage(data, position):
                add(position, "gzip-uimage", "gzip 压缩的 U-Boot uImage")
            else:
                add(position, fmt, name)
            start = position + 1

    # zlib 没有固定 4 字节 magic，按头部结构扫
    position = 0
    while position + 3 < len(window) and len(hits) < MAX_MAGIC_HITS:
        if _zlib_header_ok(data, position):
            add(position, "zlib", "zlib 压缩流")
            position += 2
        else:
            position += 1

    # bzip2：BZh + 压缩级别 1..9
    position = 0
    while position + 4 < len(window) and len(hits) < MAX_MAGIC_HITS:
        if window[position : position + 3] == b"BZh" and 0x31 <= window[position + 3] <= 0x39:
            add(position, "bzip2", "bzip2 压缩流")
            position += 4
        else:
            position += 1

    # ARM 向量表：4 字节对齐扫开头 4 KB
    for position in range(0, min(len(window), MAGIC_WINDOW) - 12 + 1, 4):
        found = _arm_vector_candidate(data, position)
        if found:
            if len(hits) >= MAX_MAGIC_HITS:
                break
            hits.append(
                {
                    "offset": position,
                    "format": "arm-vector",
                    "name": "ARM Cortex-M 向量表候选",
                    "magic": window[position : position + 8].hex(),
                    "detail": f"SP=0x{found[0]:08x} Reset=0x{found[1]:08x}",
                }
            )

    hits.sort(key=lambda item: (item["offset"], item["format"]))
    return hits


def _chunk_stats(data: bytes, chunks: int) -> tuple[list[float], int]:
    chunk_size = max(1, len(data) // max(1, chunks))
    values = [
        round(entropy(data[offset : offset + chunk_size]), 2)
        for offset in range(0, len(data), chunk_size)
    ]
    return values, chunk_size


def _first_compression_magic(data: bytes) -> dict | None:
    for hit in magic_hits(data):
        if hit["format"] in COMPRESSION_FORMATS:
            return hit
    return None


def entropy_profile(data: bytes, chunks: int = CHUNK_DEFAULT) -> dict:
    """整体熵 + 分块熵的 min/max/mean，并给出 text-like/compressed/encrypted/mixed。"""
    size = len(data)
    if size == 0:
        return {
            "size": 0,
            "overall": 0.0,
            "chunks": 0,
            "chunk_size": 0,
            "chunk_entropies": [],
            "min": 0.0,
            "max": 0.0,
            "mean": 0.0,
            "spread": 0.0,
            "verdict": "empty",
            "reason": "空输入：没有字节可分析",
        }

    chunks = max(1, min(int(chunks or CHUNK_DEFAULT), size))
    values, chunk_size = _chunk_stats(data, chunks)
    overall = round(entropy(data), 2)
    low, high = min(values), max(values)
    mean = round(sum(values) / len(values), 2)
    spread = round(high - low, 2)
    magic = _first_compression_magic(data)

    if looks_text(data):
        if spread >= 2.0 and overall >= 6.0:
            # 开头是大段可打印文本、后面突然变高熵：更像"明文头 + 压缩/加密体"
            verdict = "mixed"
            reason = (
                f"开头像文本，但分块熵从 {low} 跳到 {high}（整体 {overall}）："
                "后面很可能接着压缩/加密体，按偏移切开分别处理"
            )
        else:
            verdict = "text-like"
            reason = f"可打印文本占主导（熵 {overall}）：不是压缩也不是加密"
    elif magic:
        verdict = "compressed"
        reason = (
            f"偏移 {magic['offset']} 命中 {magic['name']}，熵 {overall} "
            f"是压缩后的正常值（压缩流不一定从 0 开始）"
        )
    elif spread >= 2.0:
        verdict = "mixed"
        reason = (
            f"分块熵 {low}~{high} 差异很大：可能有明文头/表，后面才是压缩或加密体，"
            "按偏移切开分别处理"
        )
    elif overall >= 7.5:
        verdict = "encrypted"
        reason = f"整体熵 {overall}，分块熵稳定在 {low}~{high}：没有明文结构，疑似加密/压缩"
    elif overall >= 6.5:
        verdict = "compressed"
        reason = f"整体熵 {overall}，分块熵稳定在 {low}~{high}：像压缩或打包后的数据"
    elif overall < 3.0:
        verdict = "mixed"
        reason = f"整体熵只有 {overall}：像全零/重复填充或稀疏表结构，不是压缩也不是加密"
    else:
        verdict = "mixed"
        reason = f"整体熵 {overall}，分块熵 {low}~{high}：混合内容，需要看头部和字符串"

    return {
        "size": size,
        "overall": overall,
        "chunks": len(values),
        "chunk_size": chunk_size,
        "chunk_entropies": values,
        "min": low,
        "max": high,
        "mean": mean,
        "spread": spread,
        "verdict": verdict,
        "reason": reason,
    }


def _plausible_output(out: bytes, eof: bool) -> bool:
    """解出一点东西 + 要么流完整、要么够长，避免把随机头当命中。"""
    if len(out) < 16:
        return False
    return eof or len(out) >= 512


def _try_zlib(payload: bytes) -> tuple[bytes, bool] | None:
    try:
        obj = zlib.decompressobj()
        out = obj.decompress(payload, MAX_DECOMPRESSED)
    except zlib.error:
        return None
    return (out, obj.eof) if _plausible_output(out, obj.eof) else None


def _try_gzip(payload: bytes) -> tuple[bytes, bool] | None:
    try:
        obj = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = obj.decompress(payload, MAX_DECOMPRESSED)
    except zlib.error:
        return None
    return (out, obj.eof) if _plausible_output(out, obj.eof) else None


def _try_xz(payload: bytes) -> tuple[bytes, bool] | None:
    try:
        obj = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
        out = obj.decompress(payload, MAX_DECOMPRESSED)
    except (lzma.LZMAError, EOFError):
        return None
    return (out, obj.eof) if _plausible_output(out, obj.eof) else None


def _try_bzip2(payload: bytes) -> tuple[bytes, bool] | None:
    try:
        obj = bz2.BZ2Decompressor()
        out = obj.decompress(payload, MAX_DECOMPRESSED)
    except (OSError, EOFError, ValueError):
        return None
    return (out, obj.eof) if _plausible_output(out, obj.eof) else None


def _try_zstd(payload: bytes) -> tuple[bytes, bool] | None:
    try:
        import zstandard
    except ImportError:
        return None
    try:
        out = zstandard.ZstdDecompressor().decompress(payload, max_output_size=MAX_DECOMPRESSED)
    except Exception:
        return None
    # zstd 的 max_output_size 是截断而不是报错；输出没到上限就当作完整
    return (out, len(out) < MAX_DECOMPRESSED) if len(out) >= 16 else None


def _try_lz4(payload: bytes) -> tuple[bytes, bool] | None:
    try:
        import lz4.frame
    except ImportError:
        return None
    try:
        out = lz4.frame.decompress(payload)
    except Exception:
        return None
    return (out[:MAX_DECOMPRESSED], len(out) <= MAX_DECOMPRESSED) if len(out) >= 16 else None


def try_decompress(data: bytes, max_offsets: int = 4096) -> dict | None:
    """在 0..max_offsets 的每个偏移上试 zlib/gzip/xz/bzip2/zstd/lz4，返回首个可信命中。

    只按 magic 真的去解，不做 6×4096 次盲目解压；输出上限 4 MB，防解压炸弹。
    lz4/zstd 是可选依赖：没装对应库就跳过，不影响其它格式。
    """
    size = len(data)
    if size < 16 or max_offsets <= 0:
        return None
    limit = min(size - 4, int(max_offsets))
    for offset in range(max(0, limit) + 1):
        attempt = None
        fmt = ""
        first = data[offset]
        if first == 0x1F and data[offset + 1] == 0x8B and data[offset + 2] == 0x08:
            fmt, attempt = "gzip", _try_gzip(data[offset:])
        elif first == 0xFD and data[offset : offset + 6] == b"\xfd7zXZ\x00":
            fmt, attempt = "xz", _try_xz(data[offset:])
        elif first == 0x42 and data[offset : offset + 3] == b"BZh" and 0x31 <= data[offset + 3] <= 0x39:
            fmt, attempt = "bzip2", _try_bzip2(data[offset:])
        elif first == 0x28 and data[offset : offset + 4] == b"\x28\xb5\x2f\xfd":
            fmt, attempt = "zstd", _try_zstd(data[offset:])
        elif first == 0x04 and data[offset : offset + 4] == b"\x04\x22\x4d\x18":
            fmt, attempt = "lz4", _try_lz4(data[offset:])
        elif first & 0x0F == 8 and _zlib_header_ok(data, offset):
            fmt, attempt = "zlib", _try_zlib(data[offset:])
        if attempt is None:
            continue
        out, complete = attempt
        return {
            "format": fmt,
            "offset": offset,
            "out_size": len(out),
            "complete": bool(complete),
        }
    return None


def _verdict(profile: dict, probe: dict, magic: list[dict], hit: dict | None) -> tuple[str, list[str]]:
    """把证据压成一句中文结论 + 具体下一步（越靠前越该先做）。"""
    steps: list[str] = []
    block = probe.get("block_size")
    arm = next((item for item in magic if item["format"] == "arm-vector"), None)
    top = magic[0] if magic else None

    if profile["size"] == 0:
        return "空输入：没有可分析的字节", []
    if hit:
        verdict = (
            f"{hit['format']} 压缩流从偏移 {hit['offset']:#x} 开始，"
            f"能解出 {human_size(hit['out_size'])}"
        )
        steps.append(
            f"先解压偏移 {hit['offset']:#x} 的 {hit['format']} 流"
            f"（re blob 的 try_decompress 已定位；解出后重新跑一次分诊）"
        )
    elif block:
        verdict = (
            f"{block} 字节定长分块重复率 {probe['ratio']:.1%}："
            f"符合 ECB/固定分组密文，不像普通压缩"
        )
        steps.append(
            f"按 {block} 字节分组试 ECB 重复分析：统计各块出现次数，重复块多就把"
            f"各块异或找密钥/IV 结构"
        )
    elif arm:
        verdict = (
            f"像 Cortex-M 固件：偏移 {arm['offset']:#x} 的向量表候选 {arm.get('detail', '')}"
        )
        steps.append("用 re fw --vectors 检查向量表（初始 SP、Reset、中断入口）")
    elif profile["verdict"] == "text-like":
        verdict = f"文本内容（熵 {profile['overall']}）：直接可读，不是加密数据"
        steps.append("直接按文本读，或用 re scan 提取 URL/版本号/配置项")
    elif top and top["format"] in ("zip", "7z", "rar"):
        verdict = f"偏移 {top['offset']:#x} 命中 {top['name']}：按归档处理"
        steps.append(f"用 re unpack 或对应解包工具展开 {top['name']}")
    elif profile["verdict"] == "compressed":
        verdict = f"熵 {profile['overall']} 且分块均匀：疑似压缩/打包数据"
        steps.append("尝试 zlib/gzip 全偏移解压（re blob 的 try_decompress）：压缩流可能不在偏移 0")
    elif profile["verdict"] == "mixed":
        verdict = f"混合内容：{profile['reason']}"
    else:
        verdict = f"熵 {profile['overall']} 稳定且无重复块：疑似加密数据"

    if block:
        steps.append(
            "对照两份样本：相同长度的密文块若整体平移，多半是流模式（CBC/CTR）；"
            "块内容整体重排则更像 ECB"
        )
    elif profile["verdict"] in ("encrypted", "mixed"):
        steps.append(
            "找密钥/IV 线索：看文件头附近有没有与块长等长的固定 16/32 字节，"
            "或固件里的常量表"
        )
    if not hit and profile["verdict"] != "text-like":
        steps.append("尝试 zlib/gzip 全偏移解压（re blob 的 try_decompress）：压缩流可能不在偏移 0")
    if arm:
        steps.append("用 re fw --vectors 检查向量表（当固件处理）")
    if top and top["format"] in ("pe", "elf", "uimage", "gzip-uimage"):
        steps.append(f"按 {top['name']} 处理：re pe / re elf / re fw 看结构")
    steps.append("用 re scan 提取可打印字符串：协议字段、版本号、URL 常能暴露真实格式")

    unique: list[str] = []
    for step in steps:
        if step not in unique:
            unique.append(step)
    return verdict, unique[:6]


def triage(data: bytes, path=None) -> dict:
    """一次给出熵、分块、magic、解压命中和中文结论/下一步。

    空输入、几字节的短块、随机数据都不会抛异常；300 KB 输入在 2 秒内跑完。
    """
    profile = entropy_profile(data)
    probe = block_cipher_probe(data)
    magic = magic_hits(data)
    hit = try_decompress(data)
    verdict, steps = _verdict(profile, probe, magic, hit)
    return {
        "path": str(path) if path is not None else None,
        "size": len(data),
        "entropy": profile,
        "block_cipher": probe,
        "magic": magic,
        "decompress": hit,
        "verdict": verdict,
        "next_steps": steps,
    }
