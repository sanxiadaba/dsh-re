# 场景配方

每条都是"从拿到文件到能下结论"的最短路径。命令里的地址换成你实际看到的。不知道该走哪条？先 `re id`，再按下面 11 条对号。

## 1. 陌生固件（HEX / S-record / bin）

```powershell
re id firmware.hex          # 先确认是 Intel HEX 还是裸 BIN
re hex firmware.hex         # 段、范围、空洞、校验
re fw firmware.hex          # SP / Reset / 异常 / 中断表
re dis firmware.hex --at <Reset> -n 40
re funcs firmware.hex       # 按大小排，挑最大的几个看
re decompile firmware.hex --at <大函数地址>
re fwmap firmware.hex -o fwmap   # 一次出全量反汇编 + 函数地图 + 外设引用
```

判断依据：`re fw` 给出的 Reset 落在映像内且带 Thumb 位，说明是 Cortex-M；
`独立处理` 那一行列出的才是真正注册了的中断（其余多半是默认死循环）。
裸 BIN 必须给加载地址：`--base 0x08000000`；架构和向量种子会自动推，推不出才要 `--arch/--bits`。

## 2. 加壳的 PE

```powershell
re id app.exe               # "壳"那一行会给壳名：UPX / ASPack / VMProtect …
re unpack app.exe -o out    # UPX 直接脱，产出 out\<名字>.unpacked.exe
re id out\<脱壳后的文件>     # 节表恢复正常、入口回到 .text 就对了
re strings out\... -c 关键词   # 脱壳后中文串也能读（GBK）
```

`re id` 认不出具体壳时会说"疑似"并列出理由。不是 UPX 的壳（VMProtect/Themida/自定义）静态到这一步就停：
下一步是动态——把进程跑起来、从内存 dump（`re mem --pid`），再对 dump 出来的映像跑 `re id`。

## 3. 两个版本差在哪

```powershell
re diff old.exe new.exe
```

输出顺序：字节差异段 → 相同比例 → 节变化 → 导入新增/删除 → 导出增减 → 入口/时间戳。
先看"差异段"落在哪个节，再看导入增减，基本能判断是修 bug 还是加了功能。

## 4. 安装包

```powershell
re id setup.exe             # 可能是 MSI/CAB/PyInstaller，也可能是 NSIS/Inno 自解压
re unpack setup.exe -o out  # 支持的直接摊开
```

MSI 走管理安装（`msiexec /a`）；CAB 用 `expand`；7z/rar 需要 PATH 上有 `7z.exe`；
NSIS/Inno 不在 `re unpack` 支持内，装 7-Zip 用 `7z x`。

## 5. Electron / asar

```powershell
re id resources\app.asar
re unpack resources\app.asar -o app_unpacked   # 条目哈希会校验
re strings app_unpacked\main.js -k url
```

asar 里的 `.node` 是原生模块，回到第 2/3 条按 PE 处理。

## 6. APK

```powershell
re apk app.apk                  # 包名/版本/框架/壳/原生库/SDK 线索，一条命令
re unpack app.apk -o apk_raw    # 摊开 zip：dex、so、assets、resources.arsc
re strings apk_raw\classes.dex -e gbk -l 40
```

- Flutter 应用（`libflutter.so` + `libapp.so`）：逻辑在 Dart AOT 快照里，Java 层基本是壳；
  `re strings lib\arm64-v8a\libapp.so` 能看到 `package:xxx/...dart` 源码路径与类名。
- 有 `appComponentFactory` 自定义类 + 小 classes.dex + 高熵 assets：是加固壳，先确认壳类型再谈改包。
- 要看 Java 源码：`jadx`（`re doctor` 会显示装没装）指向 apk 或 dex 即可。

## 7. .NET

```powershell
re id app.exe               # 看导入里有没有 mscoree / 节名 .NET 特征
ilspycmd app.exe -o out     # 需要另装 ilspycmd
```

## 8. 协议字段

```powershell
re proto capture.bin --frame 16
```

恒定位连续的区间是协议头/固定参数，变化位才是载荷。再结合 `re dis` / `re decompile`
找到打包函数，就能把偏移和字段名对上。变长/带同步字的协议先自己切好再喂。

## 9. 运行时内存

```powershell
re mem --list --filter 目标进程
re mem --pid 1234 --modules
re mem --pid 1234 --addr 0x401000 --size 0x2000 -o dump.bin
re id dump.bin
```

dump 出来的段先 `re id` 认类型，再按前面几条走。`-o` 已存在要 `--force`。

## 10. 芯片里跑的是不是这一版（J-Link / SWD）

```powershell
re chip --info                          # CPUID、SP、Reset
re chip --compare firmware.hex          # 逐字节比对；"完全相同"才算同一版
re chip --dump chip.bin                 # 读回来当普通固件分析
re chip --flash firmware.hex --device PY32F030 --yes   # 擦+写+读回校验
```

`--compare` 报不同字节数并列出前几处差异地址——这是判断"这份 HEX 是不是芯片里那版"的唯一可靠办法。
烧写会擦整个 flash，务必先 `--compare` 确认目标。

## 11. 串口到底通不通（短接/接线/波特率）

```powershell
re serial --list                        # 端口名与驱动
re serial -p COM11 --loopback           # 发探针、校验回显：短接对不对一次说清
re serial -p COM11 --listen 3           # 听 3 秒，看芯片有没有主动吐数据
re serial -p COM11 --send "hex:01 03 00 00" --wait 1
```

回显一致 = TX/RX 短接正确、端口和波特率可用；`--listen` 收到 0 字节 = 芯片没在发（或不在这个口上）。

## 常用组合

- 认不出格式：`re id` → 看 magic 与"线索"里的字符串 → 再决定用哪条
- 想知道某个字符串谁在用：`re strings -c 关键词` 拿偏移 → `re dis --at` 附近 → `re xref --at`
- 想知道某地址在哪个函数：`re funcs` 找包含它的区间 → `re decompile --at` 该函数入口
- 静态看不出所以然：`re chip --compare` + `re serial --listen`，先确认硬件那一半

## 打一个跳板（改判定、改返回值）

```powershell
# 1) 先复制样本，别动原始文件
Copy-Item .\目标.exe .\目标.副本.exe

# 2) 写计划：在函数入口装 5 字节跳板，补丁代码 = mov eax,2; ret
#    plan.json 内容（file 用副本的绝对路径）：
#    {"file": "C:\\work\\目标.副本.exe",
#     "ops": [{"kind": "detour", "at": "0x475224", "section": ".pwre",
#              "code": "b802000000c3", "note": "判定恒返回 2"}]}

# 3) 先演算，再落地
re patch --plan .\plan.json --dry-run
re patch --plan .\plan.json          # 必须看到「自检 通过」

# 4) 复核：入口变成 jmp，洞里是补丁代码 + 被搬走的原指令
re dis .\目标.副本.exe --at 0x475224 -n 3
re dis .\目标.副本.exe --at 0x61b000 -n 4
re pe  .\目标.副本.exe --json | Select-String '\.pwre'
```

判据：`re dis` 看到 `jmp section..pwre`、洞里有你的代码与 `E9` 回跳、`自检 通过`，才算打对。

## 改过的 APK 重打包 + 重签

```powershell
# 1) 准备要替换的文件，相对路径与包内一致：替换目录\lib\arm64-v8a\libapp.so

re repack in.apk -o out.apk -r .\替换目录 --sign --gen-key .\my.jks --ks-pass pass:123456 --key-alias re

# 2) 必须看到「签名 v2,v3  校验=通过」
re apk out.apk            # 复核包结构
adb install -r -t out.apk # 上机
```

顺序不能反：先替换再签名；签完再替换等于没签。改过 `lib/*.so` 的包，v1/v2/v3 摘要全变，必须重签。

## 动手前先判：该不该改客户端

```powershell
re gate 目标.apk                                # 静态信号：壳/框架/本地校验/付费墙/支付
re gate 目标.apk --probe https://example.com/api/health   # 看接口是不是加密信封
```

- 判「客户端可改」→ 用 `re xref` 找到判定调用点，再 `re patch`。
- 判「疑似服务端权威」→ 改客户端只能改显示；先找服务端下发的那条链路，或同内容的另一条接口。
- 判「证据不足」→ 补抓包/运行时日志/调用栈，别硬改。



## 12. LabVIEW 打包的工业软件（LLB / VI / 资源里的 30 MB）

症状：exe 只有几 MB 的代码段，`.rsrc` 却几十 MB，熵接近 8；`re strings` 几乎没东西。

```bash
re res big.exe                      # 看资源占比，最大的那个 RCDATA 就是负载
re res big.exe --extract RCDATA --name 2 --out app.llb
re lv app.llb --extract vi_tree     # 解出 2000+ 个 VI/ctl
re lv vi_tree/Main.vi               # 单 VI 块表 + VICD 代码大小
re lv vi_tree/Main.vi --code --out main.bin
re dis main.bin --base 0 --arch x86 --bits 32 -n 40
```

判断"负载在资源里"的硬信号：`re res` 里最大一项 ≥ 文件一半，且 `head` 以 `RSRC\r\n` 开头。
VI 里的字符串（注册、提示、SQL、路径）用 `re strings vi_tree/` 批量捞，比反汇编快得多。

## 13. 给 PE 注入一个"先跑"的 DLL

```bash
re inject app.exe --dll Gate.dll --func GateEntry --dry-run   # 先算
re inject app.exe --dll Gate.dll --func GateEntry --smoke 3   # 真打 + 真跑
re pe app.exe                                                  # 复核导入与入口
```

自检会拦住三类事故：落盘字节不够（"不是有效的 Win32 应用程序"）、
IAT 用了 RVA（启动即 0xC0000005）、导入链断裂。
DLL 的 `DllMain` 会被加载器调用，入口桩还会再调一次导出函数——把门禁逻辑放在导出函数里，
DllMain 只做最小初始化，避免 loader lock 里做重活。

## 14. 点了 X 但进程不退 / 任务栏留个点不动的图标

先分清"进程还在"还是"进程没了但窗口幽灵还在"：

```bash
re win --all --title RealTest        # 有没有隐藏窗、有没有 hung
re win --state --pid <pid>           # responding / threads / windows_hung
re win --watch 5 --pid <pid>         # 看它是什么时候开始不响应的
```

三种常见成因与判据：

* **窗口被隐藏**（不是销毁）：`--all` 能看到 `visible:false` 的同一个 hwnd；进程还在，
  任务栏按钮点了没反应。
* **模态 VI 卡住**（LabVIEW 特有）：关掉它弹出的面板会让持有它的 VI 永远等下去；
  正确做法是 **隐藏面板** 而不是 `WM_CLOSE`，或干脆不让它出现。
* **DWM 幽灵窗**：`class=Ghost`、`pid` 是 dwm.exe；进程已死/已挂，窗口由 DWM 代管。

排查时要记住：**任何同步窗口 API 都会在目标挂死时把你自己一起卡死**。
用非阻塞调用（`IsWindow/IsWindowVisible/IsHungAppWindow/ShowWindowAsync`），
或者干脆交给 desk 的 `state/watch`。

## 15. 字符串是谁在用（string-xref）

```powershell
re strings app.exe -c "License"          # 拿文件内偏移，换算出 VA
re xref app.exe --at <VA>                # 谁引用；0 命中≠没有引用
```
Go/C++/ObjC 的字面量常在代码里拼接，`re strings` 未必捞到完整串，转 #19。

## 16. 这个调用点传了什么参数（callargs）

```powershell
re funcs app.exe --deep | Select-String 目标
re decompile app.exe --at <函数入口>      # C 签名与实参就在伪代码里
re dis app.exe --at <call 地址> -n 12     # 调用点寄存器/栈传参
```

## 17. 在反编译结果里搜（search-ins）

```powershell
re decompile-all app.exe -o all.c         # 一次导入拿全部函数（现成缓存）
Select-String all.c -Pattern 'strcmp|license|check'
re xref app.exe --at <命中函数入口>
```
反复看同一文件多个函数 → 一律 `re decompile-all -o all.c` 一次再 grep；不做按 (sha256,addr) 的结果缓存。

## 18. 批量分析并留痕（批量 + --case）

```powershell
re case init sample.exe --dir .dsh-work/cases
foreach ($f in Get-ChildItem *.exe) {
  re --case .dsh-work/cases/<case> id $f
  re --case .dsh-work/cases/<case> strings $f -k url
}
re case report --dir .dsh-work/cases/<case>   # 「未闭环」栏列出非「确认」项
```
判定后必须用 `re dis`/`re decompile`/`re chip --compare` 复核才升为「确认」；静态判定与推断留在「未闭环」。

## 19. Go/C++/ObjC 的字符串覆盖边界

```powershell
re strings app.exe -l 200                     # 默认 ASCII/UTF-16/GBK，拼接串可能不出现
re decompile-all app.exe -o all.c              # 交给 Ghidra，常量在 C 里更全
Select-String all.c -Pattern 'http|key|token'
```
