"""PE 资源枚举/提取的回归测试。

夹具不是拍的：真实目标 RealTest.exe 的 .rsrc 占文件 99.6%，真正的 32 MB
LabVIEW 载荷藏在 RT_RCDATA #2 里。这里用真实 RCDATA 的前 4 KB 当载荷，
再用 make_fixture.build_pe 在运行时拼一个资源布局相同的最小 PE。
"""

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from pwre import peres  # noqa: E402
from pwre.detect import sniff  # noqa: E402
from pwre.errors import ReError  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "pe"


def _load_builder():
    spec = importlib.util.spec_from_file_location("pwre_fixture_pe", FIXTURES / "make_fixture.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


builder = _load_builder()
SAMPLE = (FIXTURES / "sample_rcdata.bin").read_bytes()
REAL_HEAD = (FIXTURES / "real_head.bin").read_bytes()

# 资源布局照搬真实目标：RCDATA #1 16 字节、RCDATA #2 是大载荷、MANIFEST 语言 1033
ENTRIES = [
    (10, 1, 0, builder.DEMO_VERSION),
    (10, 2, 0, SAMPLE),
    (24, 1, 1033, builder.DEMO_MANIFEST),
]


def sample_pe() -> bytes:
    return builder.build_pe(ENTRIES)


class FixtureTests(unittest.TestCase):
    """先确认夹具本身是真的：真实切片 + 能被 pefile 认的 PE。"""

    def test_sample_rcdata_is_real_labview_slice(self):
        self.assertEqual(len(SAMPLE), 4096)
        self.assertTrue(SAMPLE.startswith(b"RSRC\r\n\x00\x03LVARLBVW"), SAMPLE[:16])
        self.assertEqual(REAL_HEAD[:2], b"MZ")
        self.assertEqual(len(REAL_HEAD), 0x1000)

    def test_generated_pe_is_recognized_as_pe(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.exe"
            path.write_bytes(sample_pe())
            self.assertEqual(sniff(path).kind, "pe")

    def test_generated_pe_parsed_by_pefile_the_same_way(self):
        """自研解析器与 pefile 对同一份资源树给出同样的类型/名称/语言/大小。"""
        import pefile

        data = sample_pe()
        parsed = pefile.PE(data=data)
        expected = []
        for entry in parsed.DIRECTORY_ENTRY_RESOURCE.entries:
            for name in entry.directory.entries:
                for lang in name.directory.entries:
                    leaf = lang.data.struct
                    expected.append(
                        (
                            entry.id,
                            name.id,
                            lang.id,
                            leaf.Size,
                            parsed.get_offset_from_rva(leaf.OffsetToData),
                        )
                    )
        actual = [
            (row["type"], row["name"], row["lang"], row["size"], row["offset"])
            for row in peres.list_resources(data)
        ]
        self.assertEqual(actual, expected)


class ListResourcesTests(unittest.TestCase):
    def test_fields_and_resource_layout(self):
        data = sample_pe()
        rows = peres.list_resources(data)
        self.assertEqual(len(rows), 3)
        self.assertEqual([row["type"] for row in rows], [10, 10, 24])
        self.assertEqual([row["type_name"] for row in rows], ["RCDATA", "RCDATA", "MANIFEST"])
        self.assertEqual([row["name"] for row in rows], [1, 2, 1])
        self.assertEqual([row["lang"] for row in rows], [0, 0, 1033])
        for row in rows:
            self.assertGreaterEqual(row["entropy"], 0)
            self.assertLessEqual(row["entropy"], 8)
            self.assertEqual(row["entropy"], round(row["entropy"], 2))
            self.assertLessEqual(row["offset"] + row["size"], len(data))
            self.assertEqual(row["head"], data[row["offset"] : row["offset"] + 16].hex())

    def test_rcdata_payload_matches_sample(self):
        data = sample_pe()
        row = next(row for row in peres.list_resources(data) if row["name"] == 2)
        self.assertEqual(row["size"], len(SAMPLE))
        self.assertEqual(
            data[row["offset"] : row["offset"] + row["size"]],
            SAMPLE,
        )
        self.assertGreater(row["entropy"], 7.5)  # LabVIEW RSRC 容器开头就不是明文

    def test_named_string_resource(self):
        data = builder.build_pe([(10, "CONFIG", 0, b"named=1\n")])
        rows = peres.list_resources(data)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "CONFIG")
        self.assertEqual(rows[0]["type_name"], "RCDATA")

    def test_pe_without_resources_returns_empty(self):
        self.assertEqual(peres.list_resources(builder.build_pe([])), [])

    def test_truncated_real_head_does_not_crash(self):
        # 真实 exe 的 .rsrc 在 0xcc00，4 KB 头里根本读不到，只能安静地返回空
        self.assertEqual(peres.list_resources(REAL_HEAD), [])

    def test_non_pe_raises_with_hint(self):
        for data in (b"", b"hello world", b"RIFF\x00\x00\x00\x00WAVE", SAMPLE):
            with self.assertRaises(ReError) as caught:
                peres.list_resources(data)
            self.assertEqual(str(caught.exception), "不是 PE 文件")
            self.assertTrue(caught.exception.hint)


class ExtractResourceTests(unittest.TestCase):
    def test_by_type_name_case_insensitive(self):
        data = sample_pe()
        self.assertEqual(peres.extract_resource(data, "MANIFEST"), builder.DEMO_MANIFEST)
        self.assertEqual(peres.extract_resource(data, "manifest"), builder.DEMO_MANIFEST)

    def test_by_type_id_and_name(self):
        data = sample_pe()
        self.assertEqual(peres.extract_resource(data, 10, name=2), SAMPLE)
        self.assertEqual(peres.extract_resource(data, 10, name=1), builder.DEMO_VERSION)
        self.assertEqual(peres.extract_resource(data, "rcdata", name=2, lang=0), SAMPLE)

    def test_named_resource_by_name_case_insensitive(self):
        data = builder.build_pe([(10, "SetUp", 0, b"cfg")])
        self.assertEqual(peres.extract_resource(data, "RCDATA", name="setup"), b"cfg")

    def test_ambiguous_type_lists_candidates(self):
        with self.assertRaises(ReError) as caught:
            peres.extract_resource(sample_pe(), 10)
        message = str(caught.exception)
        self.assertIn("RCDATA", message)
        hint = caught.exception.hint
        self.assertIn("name=1", hint)
        self.assertIn("name=2", hint)
        self.assertIn("4,096", hint)

    def test_missing_resource_raises(self):
        with self.assertRaises(ReError) as caught:
            peres.extract_resource(sample_pe(), "VERSION")
        self.assertIn("VERSION", str(caught.exception))
        self.assertIn("现有资源", caught.exception.hint)

    def test_unknown_type_name_raises(self):
        with self.assertRaises(ReError) as caught:
            peres.extract_resource(sample_pe(), "NOT_A_TYPE")
        self.assertIn("未知的资源类型", str(caught.exception))
        self.assertIn("RCDATA", caught.exception.hint)

    def test_wrong_lang_raises(self):
        with self.assertRaises(ReError):
            peres.extract_resource(sample_pe(), "MANIFEST", name=1, lang=1041)

    def test_truncated_payload_raises(self):
        data = sample_pe()
        cut = data[: 0x2E0 + 100]  # 切在 RCDATA #2 载荷中间
        with self.assertRaises(ReError) as caught:
            peres.extract_resource(cut, 10, name=2)
        self.assertIn("文件只剩", str(caught.exception))
        self.assertIn("截断", caught.exception.hint)


class OverviewTests(unittest.TestCase):
    def test_totals_largest_and_warning(self):
        overview = peres.resource_overview(sample_pe())
        self.assertEqual(overview["entry_count"], 3)
        self.assertEqual(overview["total_bytes"], len(SAMPLE) + 16 + len(builder.DEMO_MANIFEST))
        self.assertEqual(overview["file_size"], 5120)
        rcdata = next(item for item in overview["types"] if item["type"] == 10)
        self.assertEqual(rcdata["count"], 2)
        self.assertEqual(rcdata["bytes"], len(SAMPLE) + 16)
        self.assertEqual(overview["largest"]["name"], 2)
        self.assertAlmostEqual(overview["largest_share"], 0.8, places=3)
        self.assertIsNotNone(overview["warning"])
        self.assertIn("80.0%", overview["warning"])
        self.assertIn("资源", overview["warning"])

    def test_empty_resource_tree(self):
        overview = peres.resource_overview(builder.build_pe([]))
        self.assertEqual(overview["entry_count"], 0)
        self.assertEqual(overview["total_bytes"], 0)
        self.assertIsNone(overview["largest"])
        self.assertIsNone(overview["warning"])


class CarveTests(unittest.TestCase):
    def test_embedded_pe_is_carved_with_size_and_machine(self):
        pe = sample_pe()
        carrier = b"JUNK" * 50 + pe + b"TAIL" * 50
        found = peres.carve_embedded_pe(carrier)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["offset"], 200)
        self.assertEqual(found[0]["size"], len(pe))
        self.assertEqual(found[0]["machine"], 0x014C)
        self.assertEqual(found[0]["arch"], "x86")
        self.assertFalse(found[0]["truncated"])

    def test_two_embedded_images_found_in_order(self):
        pe = builder.build_pe()
        carrier = pe + b"\x00" * 32 + pe
        found = peres.carve_embedded_pe(carrier)
        self.assertEqual([item["offset"] for item in found], [0, len(pe) + 32])

    def test_plain_mz_or_empty_data_has_no_hits(self):
        self.assertEqual(peres.carve_embedded_pe(b""), [])
        self.assertEqual(peres.carve_embedded_pe(b"MZ" + b"\x00" * 200), [])
        self.assertEqual(peres.carve_embedded_pe(SAMPLE), [])

    def test_truncated_embedded_pe_is_marked(self):
        pe = sample_pe()
        found = peres.carve_embedded_pe(pe[:-0x200])
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0]["truncated"])
        self.assertLess(found[0]["size"], len(pe))


if __name__ == "__main__":
    unittest.main()
