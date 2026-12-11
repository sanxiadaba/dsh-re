# PE 资源夹具

这些 fixture 来自真实目标，用来验证 `pwre.peres`（`re pe --resources` 的后端）。

## 来源

- 真实样本：`D:\test\test57\RealTest.exe`（32,887,296 字节，LabVIEW 程序）
- 它的 `.rsrc` 占 `0x1F50344` 字节，约文件的 **99.6%**；`.text` 只有 `0x7600` 字节。
- 真正的载荷是 **RT_RCDATA #2**：文件偏移 `0x1E598`，大小 `32,760,432` 字节，
  开头是 `52 53 52 43 0d 0a 00 03 4c 56 41 52 4c 42 56 57`（`"RSRC\r\n\0\x03LVARLBVW"`），
  即 LabVIEW 的 RSRC 容器。

真实 exe 不进仓库。这里只保留两段 4 KB 的切片：

| 文件 | 大小 | 内容 |
| --- | ---: | --- |
| `real_head.bin` | 4,096 | 真实 exe 的前 `0x1000` 字节（DOS 头 / PE 头 / 节表） |
| `sample_rcdata.bin` | 4,096 | RT_RCDATA #2 的前 4096 字节（LabVIEW RSRC 容器开头） |

真实目标的资源树（用于对照测试里生成的 PE；偏移是**文件偏移**，不是 RVA）：

| 类型 | 名称 | 语言 | 文件偏移 | 大小 |
| --- | ---: | ---: | ---: | ---: |
| RT_ICON (3) | 100 | 1033 | 0x0CF70 | 67,624 |
| RT_STRING (6) | 1 | 1033 | 0x1D798 | 676 |
| RT_STRING (6) | 7 | 1041 | 0x1DA3C | 502 |
| RT_STRING (6) | 13 | 1036 | 0x1DC34 | 810 |
| RT_STRING (6) | 19 | 1031 | 0x1DF60 | 614 |
| RT_STRING (6) | 20 | 1031 | 0x1E1C8 | 194 |
| RT_STRING (6) | 26 | 1042 | 0x1E28C | 460 |
| RT_STRING (6) | 32 | 2052 | 0x1E458 | 304 |
| RT_RCDATA (10) | 1 | 0 | 0x1E588 | 16 |
| RT_RCDATA (10) | 2 | 0 | **0x1E598** | **32,760,432** |
| RT_RCDATA (10) | 14567 | 0 | 0x1F5C808 | 36 |
| RT_RCDATA (10) | 55340 | 0 | 0x1F5C82C | 4 |
| RT_GROUP_ICON (14) | 1 | 1033 | 0x1F5C830 | 20 |
| RT_VERSION (16) | 1 | 1033 | 0x1F5C844 | 692 |
| RT_MANIFEST (24) | 1 | 1033 | 0x1F5CAF8 | 1,100 |

## 最小 PE 是运行时生成的

`tests/test_peres.py` 在测试里调用本目录的 `make_fixture.py::build_pe(entries)`，
用纯 stdlib（**不需要 pefile**）拼出一个合法 PE32：

- 0x200 字节头部（DOS 头 + PE 头 + 可选头 + 1 个节表项）；
- 一个 `.rsrc` 节，内含真正的三层资源目录（类型 → 名称 → 语言 → 数据项）；
- 测试用的资源布局照搬真实目标：`RCDATA #1`（16 字节）、`RCDATA #2`
  （用 `sample_rcdata.bin` 的 4096 字节）、`MANIFEST #1`（语言 1033）。

生成结果可以被 `pefile` 正常解析（测试里会交叉校验），所以它不是"只够自家解析器用"的假 PE。

## 重新生成

```powershell
# 从真实 exe 重裁两段 4 KB（需要真实样本；仓库已提交结果，平时不用跑）
python tests/fixtures/pe/make_fixture.py --real D:\test\test57\RealTest.exe

# 顺便落一个 minimal_pe.bin 手工检查用（测试不需要，也不提交）
python tests/fixtures/pe/make_fixture.py --pe
```

没有真实样本时，脚本会跳过裁剪，保留仓库里已有的 fixture；`build_pe` 本身不依赖任何外部文件。
