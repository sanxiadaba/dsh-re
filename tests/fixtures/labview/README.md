# LabVIEW 夹具来源

这里的文件都是**真实样本的小切片**，只提交这几个小文件；32 MB 级的原始容器
（`rcdata2.bin`）和完整的 2038 条目解包结果（`app.zip`）不入库。

| 文件 | 大小 | 是什么 |
|---|---|---|
| `sample.vi` | 2,570 字节 | 真实 VI 文件，本身就是一个完整的 `LVIN` RSRC 容器 |
| `sample.llb` | 11,800 字节 | 用 `pwre.labview.pack_llb` 把下面 3 个真实文件重新打成的 `LVAR` 容器（zip + LabVIEW XOR 流） |

来源：`D:\test\test57\_work\app.zip`，它是某 LabVIEW 程序（RealTest.exe）内嵌
LLB 的 `LVzp` 段用 `pwre.labview.lvzp_decrypt` 解出来的标准 zip（2,038 个条目）。

`sample.llb` 的打包内容：

| 条目名 | 字节数 | app.zip 内原路径 |
|---|---|---|
| `Space Constant.vi` | 2,570 | `1abvi3w/vi.lib/dlg_ctls.llb/Space Constant.vi` |
| `Registry View.ctl` | 3,702 | `1abvi3w/vi.lib/registry/registry.llb/Registry View.ctl` |
| `Three Button Dialog.vi` | 5,039 | `1abvi3w/vi.lib/Utility/error.llb/Three Button Dialog.vi` |

`sample.vi` 就取自第一条（`Space Constant.vi`），所以测试里可以直接把
`sample.llb` 解出的 `Space Constant.vi` 与它逐字节对比。

重建方法（需要原始 `app.zip`，它不在仓库里）：

```python
import zipfile
from pwre import labview

z = zipfile.ZipFile(r"D:\test\test57\_work\app.zip")
picks = [
    "1abvi3w/vi.lib/dlg_ctls.llb/Space Constant.vi",
    "1abvi3w/vi.lib/registry/registry.llb/Registry View.ctl",
    "1abvi3w/vi.lib/Utility/error.llb/Three Button Dialog.vi",
]
entries = [(path.rsplit("/", 1)[-1], z.read(path)) for path in picks]
open("tests/fixtures/labview/sample.vi", "wb").write(entries[0][1])
open("tests/fixtures/labview/sample.llb", "wb").write(labview.pack_llb(entries))
```

`pack_llb` 的时间戳固定为 1980-01-01，同样输入会得到同样字节。
