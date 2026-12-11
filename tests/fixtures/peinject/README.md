# peinject 测试样本

`make_min_pe.py` 现造两个最小 PE，不依赖本机任何文件：

| 文件 | 位宽 | 大小 | ImageBase | 入口 RVA | 导入 |
| --- | --- | --- | --- | --- | --- |
| `min_pe32.exe` | PE32 | 1536 B | `0x400000` | `0x1000` | `kernel32.dll!ExitProcess` |
| `min_pe64.exe` | PE32+ | 1536 B | `0x140000000` | `0x1000` | `kernel32.dll!ExitProcess` |

两个样本的布局一致：

```
FileAlignment=0x200  SectionAlignment=0x1000  SizeOfHeaders=0x200  SizeOfImage=0x3000
.text   RVA 0x1000  raw 0x200  vsize 6     代码 B8 2A 00 00 00 C3（mov eax,42; ret）
.rdata  RVA 0x2000  raw 0x400  vsize 0x70  导入描述符数组（1 条 + 全 0 终止符）
                                            ILT 0x2028 / IAT 0x2030(0x2038)
                                            "kernel32.dll" 0x2048 / hint+name 0x2060
```

故意不带 `.reloc`：用于覆盖 `add_import` 报告里 "ImageBase 不能移动" 的分支。
`DllCharacteristics=0x0140`（NX + DYNAMIC_BASE），用于验证
`install_entry_stub` 会清掉 ASLR 位。

测试在运行时直接 import `build_pe32()` / `build_pe32plus()` 取 bytes；重新生成磁盘
上的样本：

```powershell
.venv\Scripts\python.exe tests\fixtures\peinject\make_min_pe.py
```

`min_pe32.exe` / `min_pe64.exe` 不是可运行的完整程序（导入的 `ExitProcess` 不会被调用，
入口只有 `mov eax,42; ret`），只用来验证 PE 结构变换。
