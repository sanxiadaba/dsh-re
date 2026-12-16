# 命令参考

只写参数与行为，套路在 `recipes.md`。文中 `re` 指 `re.cmd`（Windows）或 `re.sh`（Linux/macOS）；`--json` 放在子命令前后都行。

## 全局

| 参数 | 说明 |
|---|---|
| `--json` | 输出完整 JSON（默认是给人读的紧凑文本） |
| `--case DIR` | 把命令、耗时、退出码记进证据目录（`re case init` 建的） |
| `--version` | 版本 |

退出码：`0` 成功；`1` 一般错误（输入可处理但结果有问题，如校验/比对不一致，原因写进输出）；`2` 用法或输入错误（参数不对、文件类型不符）；`3` 依赖缺失或工具内部错误（引擎/JDK/模块未装给安装命令；未预期异常用 `RE_DEBUG=1` 看堆栈）。

静态分析覆盖有边界：`re xref` 0 命中、`re decompile-all` 失败清单、`re funcs`/`re strings` 的条数上限只反映本次引擎实际覆盖，不等于"没有引用 / 全部函数 / 全部字符串"；文本只给结论与计数，例外与全量进 `--json`。

## re id

```
re id 文件
```

识别格式（按内容，不看扩展名）、架构、位数、字节序、入口、编译器、**壳名**、版本信息（ProductName/FileVersion/CompanyName）、节、导入依赖、SHA256。
PE 会判断"原始数据为 0 的节 + 入口落在异常段 + 高熵"，并据此说出具体壳（UPX/ASPack/MPRESS/VMProtect/Themida…）和下一步命令。

## re strings

```
re strings 文件 [-n 4] [-m 0] [-k url] [-c 子串] [-r 正则] [-l 200] [--all] [-e gbk] [--no-utf16]
```

扫 ASCII、UTF-16LE/BE、**GBK**（中文 Windows 程序的主要编码），输出 `偏移 编码 文本`。
`-k` 的分类：url、path、email、ip、format、hex、pem。默认最多 200 条（`--all` 看全部），
`-e` 只扫指定编码。一条都没匹配时会说明本次扫了哪些编码，而不是干巴巴一句"没有"。

## re pe / re elf

```
re pe 文件
re elf 文件
```

PE：节表（rva、虚拟大小、文件大小、权限、熵）、按 DLL 分组的导入（纯序数显示成 `#12`）、导出、
资源类型（CURSOR/BITMAP/RCDATA/VERSION…）、VERSIONINFO、Authenticode 有无。
ELF：节表、DT_NEEDED、SONAME、RPATH/RUNPATH、动态符号数、NX/RELRO。

## re hex

```
re hex 文件 [--base 0x08000000] [--to bin --out x.bin] [--fill 0xFF] [--force]
```

Intel HEX / Motorola S-record：段表、范围、记录数、校验错误、空洞；可转成裸 BIN（空洞按 `--fill` 填，取值 0x00–0xFF）。
`起始` 是启动地址记录（HEX 类型 05 的线性地址，类型 03 按 CS:IP 计算），**不是**向量表里的 Reset。
映像有错误或为空时拒绝转 BIN；`--out` 已存在且没给 `--force` 也拒绝。
裸 BIN 需要 `--base`。

## re fw

```
re fw 文件 [--base 0x08000000] [--vectors]
```

Cortex-M 向量表：初始 SP、Reset、标准异常入口、IRQ 表。
判断规则只有三条：SP 在 SRAM 范围、Reset 带 Thumb 位、Reset 落在某个段里。
IRQ 枚举**不会**因为中间有 0 就停（PY32/STM32 常有保留槽）；输出会标出"多少个都指向同一个默认处理"，
以及真正独立的处理函数。`向量目标` 是向量指向的范围，不是代码总量。
`--vectors` 列出全部 Thumb 向量。

## re fwmap

```
re fwmap 文件 [-o 输出目录] [--base 0x08000000] [--force] [--partial]
```

一次产出：`image.bin`、`full.asm`（从第一个向量目标开始的线性反汇编，向量表标为头部）、
`functions.json`（rizin 函数表）、`analysis.json`（每函数指令数、调用图、外设地址命中）、`function-map.md`。

外设地址覆盖字面量池 `ldr rX,[pc,#imm]` 与 `movw/movt` 两种构造，结果带函数归属。
缺 rizin 时**直接失败**（不产出半成品）；确实只要线性反汇编就加 `--partial`，结果里 `degraded: true`。
输出目录非空要 `--force`。

## re funcs

```
re funcs 文件 [-l 40] [--arch arm] [--bits 16] [--deep] [--force] [--timeout 90] [--base ...]
```

- 固件：先用向量表当函数根（`af` 建在 `aa` 之前，否则会被整段函数吞掉），再 `aaaa` 深分析。
- 裸 BIN 加 `--base` 也能自己推架构、取向量种子，不必手填 `--arch/--bits`。
- PE/ELF：默认 `aa` 浅扫；`--deep` 才 `aaaa`。
- 文件疑似加壳时直接拒绝，`--force` 才硬跑。

## re dis

```
re dis 文件 [--at 0x08000114] [--sym 名字] [-n 20] [--arch arm] [--bits 16] [--base 0x08000000]
```

输出 `地址 字节 汇编`。不给 `--at`/`--sym` 时：固件从第一个向量目标开始，PE/ELF 从 rizin 认的入口开始。
`--sym` 会先在符号表里解析成地址再反汇编（符号名不拼进 rizin 命令）。

## re xref

```
re xref 文件 --at 0x0800161c [--deep] [--force] [--timeout 90]
```

谁引用了这个地址。

## re decompile

```
re decompile 文件 --at 0x08000114 [--sym 名字] [--base 0x08000000] [--timeout 300]
```

Ghidra headless 反编译一个函数。固件按向量表推处理器（Cortex-M → `ARM:LE:32:Cortex`）并用 BinaryLoader 按基址装载。
输入会先摊到干净路径再交给 Ghidra——路径里有空格/括号/中文也能跑（`analyzeHeadless.bat` 过 cmd 解析时会碎）。
第一次跑要导入+分析，慢；超时用 `--timeout` 调，超时会连孙进程一起杀掉。

## re decompile-all

```
re decompile-all 文件 -o all.c [--base ...] [--timeout 900]
```

一次导入分析，把所有函数反编译到一个 `.c`。结果先写到临时目录再复制到 `-o`，路径不干净也不影响 Ghidra。

## re diff

```
re diff A B
```

先按 4 KB 块给字节差异段与相同比例（块边界按两文件共同长度截断，追加的尾巴单独算），
再按格式给结构差异（PE：节的虚拟/文件大小与熵、导入新增/删除、导出增减、入口、时间戳）。

## re unpack

```
re unpack 文件 [-o 目录] [--force]
```

支持：zip/jar/apk/ooxml、tar、gzip/xz/bz2/zstd、asar（校验条目哈希）、cab（expand）、msi（msiexec 管理安装）、7z/rar（需要 7z.exe）、PyInstaller CArchive、**UPX 壳的 PE**（调 `upx.exe -d`）。
目标目录非空且没给 `--force` 会拒绝，避免覆盖。
NSIS/Inno 这类自解压 PE 不在支持内：装 7-Zip 后用 `7z x`。

## re apk

```
re apk 文件
re apk 文件 --java  [-o 目录] [--no-res]   # jadx 反编译
re apk 文件 --smali [-o 目录]              # apktool 解包
```

`--java` 调 jadx、`--smali` 调 apktool（从 `%LOCALAPPDATA%\dsh-re\tools` 找，缺了给安装提示）。
应用名优先用 `resources.arsc` 解析真实字符串，解析不了才回落 `0x…` 资源 ID。

不用 apktool 也能回答第一眼要看的：包名/版本/minSdk/targetSdk、应用名、权限、组件数量、
**框架**（Flutter / React Native / Unity / Cocos / Xamarin / Cordova / Capacitor）、
**加固特征**（appComponentFactory 自定义壳、或 libjiagu/libshell/libDexHelper 等已知壳）、
dex 数量与大小（判断逻辑是不是在 Java 层）、原生库清单、高熵可疑资产、第三方 SDK 线索（OAID/AdMob/穿山甲/优量汇/MMKV/ffmpeg…）。

## re chip

```
re chip --info   [--device PY32F030] [--speed 4000]
re chip --dump out.bin [--base 0x08000000] [--size 0x8000]
re chip --compare firmware.hex
re chip --flash firmware.hex --device PY32F030 --yes
```

J-Link + SWD 真硬件：

- `--info`：读 CPUID 与 flash 头 64 字节，打印 SP / Reset（不指定 `--device` 时按 Cortex-M0 连）。
- `--dump`：把 flash 读回成 bin。
- `--compare`：芯片 flash 与固件文件逐字节比对，给出不同字节数与前几处差异（退出码 1 表示不一致）。
- `--flash`：擦除 + 烧写 + 读回校验；会先擦整个 flash，必须 `--yes` 确认，且必须给 `--device`
  （J-Link 靠器件名选 flash 算法）。

没有 JLink.exe 时明确报错，不假装能跑。

## re serial

```
re serial --list
re serial -p COM11 -b 115200 --listen 3
re serial -p COM11 --loopback
re serial -p COM11 --send "text:hello" [--wait 1]
re serial -p COM11 --send "hex:01 03 00 00"
```

串口（需要 pyserial）：列端口、监听 N 秒、环回自检（发探针并校验回显，用来验证 PA2/PA3 这类短接和接线）、
按文本或十六进制发送并收回。

## re mem

```
re mem --list [--filter 名字]
re mem --pid 1234 --modules
re mem --pid 1234 --addr 0x401000 --size 0x1000 [-o dump.bin] [--force]
```

Windows（ReadProcessMemory）。用 `PROCESS_QUERY_LIMITED_INFORMATION` 读进程名，受保护进程也能列出来，
打不开的个数会单独报。dump 默认只显示前 512 字节，要全量用 `-o`；目标已存在要 `--force`。

## re proto

```
re proto 抓包.bin --frame 16 [--max 8]
```

按固定帧长切分，统计每个偏移的取值集合：恒定位压成区间、变化位压成区间，并打印前几帧的十六进制。
尾部不足一帧的字节会明说被忽略。目前只支持定长分帧（变长/带同步字的协议先自己切好）。

## re doctor / re setup

```
re doctor
re setup --rizin --ghidra     # 可以一次给多个；--all = java + rizin + ghidra
```

引擎装到 `%LOCALAPPDATA%\dsh-re\engines`（可用 `DSH_RE_DATA` 改），可选工具装到 `...\tools`（upx / apktool / jadx），
都不进仓库、不进 PATH。
`doctor` 会核对 JDK 版本与 Ghidra 要求（`application.java.min`），版本不够也计入"缺"。
`re doctor --domain apk` 只查 APK 链：SDK/adb/emulator/API35 x86_64 镜像/AVD/accel/frida/mitmproxy/jadx/apktool/build-tools。
`setup` 的下载支持断点续传与重试，慢网/断流会保留 `.part` 下次接着下。

## re patch

```
re patch --plan 补丁.json [--dry-run] [--json]
```

计划文件把改动写成数据，可 diff、可重放：

```json
{"file": "副本.exe",
 "ops": [
   {"kind": "patch", "va": "0x43f766", "bytes": "ba 6a 57 00 00", "note": "改立即数（VA 不是文件偏移）"},
   {"kind": "patch", "va": "0x14001ebe0", "bytes": "b801000000c3", "note": "按 VA 改"},
   {"kind": "add_section", "name": ".pwre", "file": "cave.bin", "characteristics": "0x60000020"},
   {"kind": "detour", "at": "0x475224", "section": ".pwre", "code": "b802000000c3", "note": "判定恒返回 2"}
 ]}
```

- 支持 PE / PE32+（add_section/detour）与 ELF（只支持 patch，按 offset/va 改字节，Android 的 .so 就走这条）。`offset` 与 `va` 二选一（都给按 offset），`va` 是**绝对地址**（ImageBase+RVA）。
- `add_section` 追加到文件尾，同步 `NumberOfSections` / `SizeOfImage` / 节表项；头部放不下第 n+1 个节表项会直接报错。
- `detour` 在 `at` 写 `E9 rel32`，把被覆盖的完整指令（用 capstone 找到 ≥5 字节边界）搬进洞，
  洞布局是 `code → 原始指令 → E9 回跳 at+N`，`at+5..at+N` 填 NOP。
- 全部改动先落内存、一次原子写回，然后重读逐条自检；`自检 通过` 才算完。
- `--dry-run` 只演算不落盘，`changes` 与真实执行逐条一致。
- 不支持：ARM64 跳板、RIP 相对指令的重定位、CheckSum/AuthentiCode（改了签名必然失效）。

## re repack

```
re repack in.apk -o out.apk [-r 替换目录] [--no-align] [--sign \
    --keystore x.jks --ks-pass pass:… --key-alias … [--key-pass …] | --gen-key x.jks …] [--json]
```

- `-r/--replace 目录`：按相对路径替换包内同名条目（`替换目录/lib/arm64-v8a/libapp.so` → `lib/arm64-v8a/libapp.so`）；
  没命中的替换文件会列出来，不静默丢弃。重名条目只写第一份。
- 对齐：有 `zipalign` 用 `zipalign -f -p 4`，没有就内置把未压缩条目按 4 字节对齐（不保证 `.so` 页对齐）。
- `--sign`：`apksigner` 探测顺序 engines/buildtools → `ANDROID_HOME`/`ANDROID_SDK_ROOT` 的 build-tools（取最高版本）→ `PATH`；
  找不到会直接报错并给安装命令（`re setup --buildtools`）。`--gen-key` 用 keytool 现场生成（不覆盖已有 keystore）。
- 口令里有 `"`、`%`、`&` 时，有 `lib/apksigner.jar` + java 会直接走 `java -jar`，绕过 `.bat` 的 cmd 转义。
- 重打包必然让 v1/v2/v3 摘要失效，所以"改包 + 不重签"没有意义。

## re gate

```
re gate 文件 [--probe https://…] [--timeout 8] [--json]
```

输出判定（`客户端可改` / `疑似服务端权威` / `证据不足`）、置信度、逐条信号（带权重与证据）、下一步建议。
静态信号来自壳/框架/本地校验/付费墙模型/支付串/明文主机；`--probe` 只发一次 GET，看响应是不是加密信封
（`"hash": true`、长 base64、`items` 明文列表、401/403），失败不抛异常。
判定树与实战对照见 `references/gate.md`。

### patch 的实现细节与边界（踩过的坑）

- **落点判定**：先用 rizin 深分析（`aaa`）拿函数区间，再在每个函数内部用 capstone 线性解码，
  得到"指令起始 VA 集合"；`at` 不在集合里就拒绝。整节盲扫会在数据岛处失步（curl.exe 的 `.text`
  就是这种），所以只作兜底。
- **人工确认逃生门**：自动判定不认、但你用 `re dis --at` 确认过是边界的，加 `"verified_boundary": true`；
  确实要打在指令中间才用 `"allow_unaligned": true`（会写进 warnings，产物可能崩）。
- **重定位**：`call/jmp rel32` 重算位移；`jcc/jmp rel8` 放宽成 `0F 8x` / `E9`；RIP 相对内存操作数
  重算 disp32；`loop/jrcxz` 没有宽编码，直接拒绝。
- **已知限制**：超过 8MB 的二进制只用 `aa`（函数覆盖少，拒绝率会升高）；ELF 不支持 detour；
  不更新 CheckSum / Authenticode（改过签名必然失效）。

## re dev

```
re dev list
re dev create NAME [--api 35] [--abi x86_64] [--tag google_apis] [--ram 4096] [--force]
re dev start NAME [--wait 180] [--headless]
re dev stop NAME
re dev status NAME
re dev snapshot save|load NAME TAG
re dev root NAME
re dev install NAME APK
re dev proxy NAME HOST:PORT | --off
re dev ca NAME PEM
re dev doctor
```

AVD 生命周期。默认镜像 `system-images;android-35;google_apis;x86_64`；建 AVD 时把
`hw.ramSize=4096`、`hw.gpu.enabled=yes`、`hw.gpu.mode=host`、`disk.dataPartition.size=8G` 写进 `config.ini`。
`start` 等到 `sys.boot_completed=1`；`snapshot save` 之后冷启动约 28s、快照启动约 3s。
`root` 走 `adb root`（google_apis 是 userdebug）。`proxy` 设 `settings global http_proxy`，`--off` 清掉。
`ca` 是尽力而为：把 PEM 推到 `/data/local/tmp` 并打印手工步骤；系统 CA 需要 `-writable-system` 启动。
`doctor` 检查 SDK/adb/emulator/镜像/AVD/`emulator -accel-check`/frida/mitmproxy/jadx/apktool/build-tools。

## re dyn

```
re dyn scripts
re dyn ps NAME
re dyn spawn NAME PKG --script SCRIPT [--arg k=v] [--stay 0]
re dyn attach NAME PID|PKG --script SCRIPT [--stay 0]
re dyn rpc NAME PKG --script SCRIPT --method M [--args JSON]
```

frida 插桩。脚本在 `src/pwre/frida_scripts/`：`ssl_unpinning.js`、`root_bypass.js`、`emulator_bypass.js`、
`trace_methods.js`、`rpc_template.js`。
**版本约束**：host 与 frida-server 必须完全一致，当前 pin 在 **frida 16.7.19 / frida-tools 13.7.1**。
frida 17 把 Java/ObjC bridge 拆成 npm 包，plain `.js` 里 `Java` 未定义，所以 `ensure_frida` 检测到 ≥17 直接拒绝（code=3），不会静默失效。
server 放 `%LOCALAPPDATA%\dsh-re\tools\frida-server\<版本>\frida-server-<版本>-android-<abi>`；`deploy` 负责 root、push、chmod、后台启动、`forward 27042`。

## re net

```
re net capture start [--port 8080] [--out DIR]
re net capture stop  [--out DIR]
re net capture status [--out DIR]
re net flows [--out DIR]
re net show ID [--out DIR] [--body-limit 8192]
re net export ID --format har|json [--out DIR]
```

mitmproxy 抓包。`start` 起 `mitmdump -p PORT -w flows.mitm`，并生成 flush 插件（Windows 上 mitmdump
的文件缓冲不 flush，`flows` 会一直是 0 B）；`stop` 在 Windows 用 `taskkill /T /F`。
**`--out` 要一致**：status/flows/show 查的是 `--out` 目录里的状态与 flow 文件，换目录就查不到。
设备侧用 `re dev proxy NAME 10.0.2.2:PORT`（模拟器）设全局代理；不认全局代理的 app 需要下一轮的透明重定向。
CA 在 `<out>/.mitm/mitmproxy-ca-cert.pem`；`re dev ca` 是手工兜底，frida `ssl_unpinning.js` 可直接让 app 接受 mitmproxy 证书。

## re case

```
re case init SAMPLE [--dir DIR]
re case report [--dir DIR]
re case list [--dir DIR]
```

证据目录：`cases/<stem>-<sha256[:8]>/`，只记样本路径与哈希，**不复制样本**；`meta.json`、`findings.json`、
`log/commands.jsonl`、`artifacts/`。
`init` 只建目录与 meta，`report` 才渲染 `report.md`（样本信息/工具版本/命令时间线/findings/未闭环）。
任何命令加 `--case DIR` 会把命令、耗时、退出码追加进 `log/commands.jsonl`（失败命令的退出码也记）。
findings 只有经过实际验证（`re dis`/`re decompile` 复核、`re chip --compare` 等）才可升为「确认」；静态判定与推断留在 report 的「未闭环」栏。


## re res（PE 资源）

```
re res 文件
re res 文件 --extract RCDATA [--name 2] [--lang 1033] [--out x.bin]
re res 文件 --carve
```

资源树手工解析，不依赖 pefile；每项给 `type/type_name/name/lang/rva/offset/size/entropy/head`。
`resource_overview` 会算"最大一项占文件比例"，超过一半就报警——这条信号专门对付
"exe 只有一个 30 MB 的 RCDATA、真正的程序在里面"这类打包。
`--carve` 扫全文件找内嵌 PE（MZ + 合法 e_lfanew），给 offset/size/machine。
抽取不给 `--out` 时只报大小与前 16 字节，避免把 30 MB 打到终端。

## re lv（LabVIEW 产物）

```
re lv 文件.llb                 # 容器 + 块表 + 条目表
re lv 文件.llb --extract 目录   # 解出整棵 VI 树
re lv 文件.vi                  # 单 VI：块表 + VICD 摘要
re lv 文件.vi --code --out x.bin
re lv RealTest.exe            # PE 里自动找 RSRC 资源当容器
```

只做实证过的自研最小集：

* RSRC 容器：头部 32 字节全大端，`info_offset` 指向第二份头 + BlockInfoList + BlockHeader；
  block/section 计数都是 `count+1`。
* LLB 的 `LVzp`：ZIP + LabVIEW 的 XOR 流（`key=0xEDB88320`，`plain=(key^c)&0xff`，
  `key=plain^rol32(key,1)`）。纯 Python 约 1 MB/s，32 MB 容器要十几二十秒，超出 8 MB 会先提示。
* VICD（LV13/i386）：段内是 `u32 明文长度 + zlib`；解压后 44 字节头，`code=raw[44:pTabOffset]`，
  之后是补丁表，尾部 `"CODE"` + 24 字节 footer。符号表可能不存在（这批 VI 全都没有）。
* 不重建块图/前面板；要改 VI 内容走 pylabview 那条外部路线。

`--code` 出来的是裸 x86，反汇编要显式给架构：
`re dis x.bin --base 0 --arch x86 --bits 32 -n 40`（代码起点通常是文件头里 initProcOffset）。

## re blob（未知 blob 分诊）

```
re blob 文件 [--chunks 16]
```

一次给：熵剖面（整体/分段/结论 text-like|compressed|encrypted|mixed）、
分组探测（4/8/16/32，报重复率最高且显著的那个块长，并给成立的对齐偏移）、
magic 命中（zip/gzip/zlib/xz/bz2/zstd/lz4/ELF/MZ/PDF/SQLite/PNG/U-Boot/ARM 向量）、
全偏移解压命中（0..4096，输出上限 4 MB）、以及中文结论 + 下一步。
只做客观测量，不猜算法、不试密钥。

## re inject（给 PE 注入 DLL）

```
re inject 文件 --dll Gate.dll --func GateEntry
re inject 文件 --dll Gate.dll --func GateEntry --out 新文件
re inject 文件 --dll Gate.dll --func GateEntry --smoke 3
```

做两件事：把 `dll!func` 追加成导入描述符（原描述符整表复制后追加，再补终止符），
把 `AddressOfEntryPoint` 指向 13 字节跳板 `pushad; call [iat]; popad; jmp OEP`
（PE32+ 用 41 字节等价形式）。打完立刻 `verify`：节/目录/入口/导入链逐项查，
**自检不过不落盘**。

两条血泪约束写死在实现里：

* 跳板里的 IAT 地址是 **VA**（`ImageBase+RVA`）。传 RVA 会直接报错，不会"猜一下"——
  按 RVA 寻址的后果是进程一启动就 `0xC0000005`，faulting address 不在任何模块里。
* 落盘字节必须真的够 `PointerToRawData + SizeOfRawData`，否则装载器只给一句
  "不是有效的 Win32 应用程序"，看不出差在哪。

`--smoke 秒` 才真跑；判定只看 NTSTATUS（≥0xC0000000 才算崩溃），快速正常退出不算崩溃。
`--out` 省略时原地改，先留一份 `.orig`。

## re patch 的注入 op

计划里可以直接写两步（顺序固定，先注入后其它）：

```json
{"file": "a.exe", "ops": [
  {"kind": "add_import", "dll": "Gate.dll", "func": "GateEntry", "section": ".licgate"},
  {"kind": "entry_stub"},
  {"kind": "patch", "offset": "0x1234", "bytes": "90"}
]}
```

这两类 op 只追加节、改入口点，**不移动已有字节**，所以计划里其它 `offset` 语义不变。
`entry_stub` 不给 `iat_va` 时用上一条 `add_import` 报告里的值（VA）。

## re win（运行时窗口）

```
re win                      # 可见窗口
re win --all                # 连隐藏窗
re win --pid 1234
re win --watch 5            # 采 5 秒，只输出变化事件（出现/消失/标题变/显示隐藏/卡死）
re win --state --pid 1234   # 响应性、线程数、窗口数、挂死
```

窗口层**不在 re 里重写**：全部走 `desk.exe` 的 JSON 契约（`windows/watch/state`），
找不到 desk 直接报错（硬依赖，不降级）。这条边界是刻意的：desk 负责窗口/UI，
re 负责二进制与进程内证据，两边都不重复造轮子。
**读窗口时只用非阻塞调用**——`SetWindowPos/ShowWindow/BringWindowToTop` 这类同步 API
在目标挂死时会把调用线程一起卡死，这是排查"点了 X 但进程不退、任务栏留幽灵"时踩出来的。
