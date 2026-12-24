# Pakt（`.pakt`）格式项目规划与技术规格

> 文档版本：v0.7（草案 · 技术决策与可行性收敛版） · 2026-12-21
> 阶段：立项规划 + 规格骨架，供评审与迭代，**未冻结**
> 状态说明（2026-12-23）：本文件保留为历史设计基线，其中路线图和 M3 候选清单不代表当前批准范围。当前执行范围、阶段状态和预览版退出条件以[现行路线图](路线图与预览版退出条件-v1.md)与[实施计划](开发节奏与实施计划-v2.md)为准；M3 首批范围以 `docs/M3范围冻结-v1.md` 为准。旧路线图中的 Android、Shamir、去重等项目须重新立项后才进入当前承诺。
> 命名说明：项目统一使用名称「**Pakt**」、后缀「`.pakt`」、规范代号「**PAKT-1**」，不设中文名（2026-12-22 定稿）。Pakt 为项目拟定名，公开发布前仍需完成扩展名、包名与商标查重

> **v0.7 说明（技术选型与未决问题收敛，目标：可行性优先、平衡效果与开发时间）**：本版基于《Pakt 技术选型与未决问题评估 v1》的决定，做 7 处收敛，**不改密码原语与压缩层以外的主体架构**：
> ① **超块镜像（Q9）**：文件末尾固定 1024 B = `[主 Superblock 512 B][镜像 Superblock 512 B]`，两份逐字节相同；文件尾偏移由 `file_len−512` 改为 `file_len−1024`；追加世代起点由 `prev_superblock + 512` 改为 `prev_superblock + 1024`；M0 最小归档 **8863 B → 9375 B**（按 M0 字节表实算：砖0 4128 + 砖1 4128 + 目录 32 + KeySlot 63 + 主超块 512 = 8863，加镜像 512 = 9375；v0.2/v0.3 文档写的 8864 B 与 83 B 清单系手算误差，实际清单 85 B，砖 1 仍填充到 4096 B，故文件总长为 8863；M0 v0.4 已修正）。
> ② **0x11 升为必选解码并写死为 `XZ-PASSTHRU`（Q11/H1）**：载荷 = 单流 XZ 容器（仅 LZMA2 filter，禁多流串联/非 LZMA2 filter），`codec_params` 为空；1.0 必选解码集 = {STORE, PaktLZ, PaktLZ-HC, ZSTD-PASSTHRU, XZ-PASSTHRU}；BALANCED 1.0 默认先用 XZ-PASSTHRU，PaktLZ-HC 编码器为可选，仅在实测同时胜出体积与吞吐后切换默认。
> ③ **`--isolate` 隔离三禁（Q12/H3）**：不同信任域不进同一固实组、不共享归档内字典、不做跨域去重；`--isolate` 与 `--dedupe` 同用报 `E_ARG`。
> ④ **`name_policy=0` 收紧（Q17）**：解码器必须支持；官方打包默认 `name_policy=1`，仅显式 `--loose-names` 才产出 0。
> ⑤ **收件人公钥为 1.0 一级路径（Q8/H2）**：补 `pakt keygen`、`PAKTKEY1` 私钥文件格式与 bech32（HRP `pakt`，标准 bech32 校验和）规则；实现排在 **M2**，不压 M0/M1 的关键路径。
> ⑥ **默认策略**：去重默认关（M3 起 `--dedupe` 显式）；归档内字典默认关（`--dict auto` 显式，M2）；suite 2 可选且官方 CLI 默认不得产出（需 `--suite aes` 显式）；Argon2id 参数先保持现状，M1 用目标机实测后标定；许可定为规范文本 CC-BY-4.0 + 参考实现 MIT OR Apache-2.0（Q6）。
> ⑦ **里程碑不膨胀**：Windows ARM64 纳入 1.0 必发构建（交叉编译 + 冒烟）；M2 吸收 keygen/收件人槽，同时 PaktLZ-HC 编码器降为可选，工作量相抵；PaktCM、多卷、目录加密、Authenticode/商店上架不阻塞 1.0。

> **v0.6 说明（品牌重命名，不改技术方案）**：全文由 HiveArchive 更名为**Pakt**，仅涉及与品牌绑定的名称与常量，字节布局、算法、参数与验收口径与 v0.5 一致：
> ① 文档/品牌：HiveArchive → **Pakt**；规范代号 HVA-1 → **PAKT-1**；文件后缀 `.hva` → **`.pakt`**；CLI/二进制 `hva` → **`pakt`**；crate 前缀 `hva-*` → **`pakt-*`**；环境变量 `HVA_PASS` → **`PAKT_PASS`**；bech32 公钥前缀 `hva1…` → **`pakt1…`**；临时文件 `~hva_*.tmp` / `*.hva-part` → `~pakt_*.tmp` / `*.pakt-part`；压缩器名 HiveLZ / HiveLZ-HC / HiveCM → **PaktLZ / PaktLZ-HC / PaktCM**。
> ② 格式常量（均为定长 8 B，不改变任何偏移/长度）：文件 magic `HVARCHIV` → **`PAKTARCH`**；超块尾 magic `HVASB001` → **`PAKTSB01`**。
> ③ 域分离标签前缀 `hva/` → `pakt/`（ASCII 长度 +1 B，仅参与 KDF/AAD 字节串，不写入归档；各标签新长度：`pakt/brick/v1` 13、`pakt/keyslot/v1` 15、`pakt/kek/v1` 11、`pakt/keyfile/v1` 15、`pakt/recipient-kek/v1` 21、`pakt/chunk-id/v1` 16、`pakt/file-hash/v1` 17、`pakt/sb-mac/v1` 14、`pakt/fec/v1` 11 B）。**由此派生的密钥、AAD、`sb_mac` 与黄金向量必须按新标签重算**（M0 v0.3 已同步长度表；V0.03–V0.10 期望值以生成器重生成结果为准，旧向量不得沿用）。
> ④ 历史章节（附录 A–D）中的旧品牌标识符已同步替换为新名，技术结论与修订编号不变；独立审查报告 v1 仍沿用旧名，属历史文档。

> **v0.5 说明**：本版对 v0.4 做了一次全文一致性审查，修正 10 处自相矛盾/悬空引用并补 6 项规范缺口（详见**附录 D** 与独立文档《整体技术方案审查报告 v1》（审查对象为 v0.5，技术结论对 v0.6 仍适用））。要点：签名消息范围由 `[0,240)` 改为 `[0,272)` 以真正覆盖 `sb_mac`；`pad_unit` 从加密清单移入超块（填补原 `reserved0`），消除"解清单砖前不知道填充单位"的循环依赖；明确每种 `slot_kind` 的合法 `kdf_id/salt/wrap_id`（原"kdf_id=0 时 salt 必须全 0"与密钥文件槽用盐相矛盾）；明确 `flags` 位与偏移字段的等价关系并取消明文 `bit2`（去重状态只留加密 META）；重写追加式布局/目录校验规则以兼容增量快照；补全 SOLID/CHUNKS/DICTS/XATTR 字节布局与"帧→字典"引用；写死 FEC 的 GF(2^8) 多项式与 RS 评估点定义（带小测试向量）；必选解码集补入 PaktLZ-HC(0x02) 并定义必选过滤器集；新增规范性一致性校验清单、错误码表（含 `0x15 E_LOCAL_BUDGET`）与实现优化建议。

> **v0.4 说明**：**PAKT-1 明确不支持任何 32 位环境**（含 32 位 x86/ARM 系统、Android `armeabi-v7a`、32 位浏览器 WASM、MCU/RTOS）。规范要求合规实现必须具备 64 位偏移与 ≥ 4 GiB 平坦地址空间；官方不提供 32 位构建、不开展 32 位兼容性测试，第三方 32 位移植视为**不合规实现**。

> **v0.3 说明**：本版按"**优先照顾 Windows、Linux、Android**"重审技术方案并修订：确立 T1/T2/T3 平台分级与 L0–L4 能力分级；核心 I/O 改为位置读（`read_at`）以支持三平台并发与 Android JNI；新增 `name_policy`（可移植名称档）与三平台元数据映射表；新增 Android SAF 落盘提交策略与 KDF 移动档；路线图与验收矩阵只对 T1 三平台承诺。v0.1→v0.2 的 24 条修订见附录 A，v0.2→v0.3 的修订见附录 B。

---

## 0. 一页纸摘要

**一句话定位**：一个"默认安全、资源可控、可长期演进"的下一代压缩归档格式——容器层与压缩层解耦，把"加密归档"从"压缩包上加一把锁"升级为**零信任保险库**。

**平台定位（v0.4 修订）**：**仅 64 位**。**Windows 10+（x64 / ARM64）、Linux（x86_64 / aarch64，含统信/麒麟等国产发行版）、Android 8+（arm64-v8a）为 T1 优先平台**——所有设计取舍、验收矩阵、路线图预算首先服务这三者；macOS 11+（arm64/x64）、iOS 14+（arm64）、其他 64 位 Linux 架构（riscv64/loongarch64）、FreeBSD 为 T2（保持可移植、不占 1.0 预算）；鸿蒙 64 位目标为 T3（仅评估）。**所有 32 位环境不支持**——32 位 x86/ARM 系统、Android `armeabi-v7a`、32 位浏览器 WASM（wasm32）、MCU/RTOS 一律不在支持范围（§3.4）。跨平台原则是"**一套 Rust 核心 + 薄绑定**"，核心与平台解耦（见 §3.4、§10）。

五个核心卖点：

| # | 卖点 | 一句话说明 |
|---|------|-----------|
| 1 | 高压缩率 | 分档设计；默认档对标 7z `-mx9` 的 1.0–1.1 倍体积，极限档（上下文混合）目标反超 5–15% |
| 2 | 低解压占用 | 帧级独立：解码内存与归档总大小无关；**超块明文声明解码资源上限**（资源契约），低配设备可先看后解 |
| 3 | 强加密 | Argon2id 抗 GPU/ASIC + 每砖独立子密钥（nonce 永不重用）+ 全元数据加密 + 抗降级/抗重排/抗确认攻击 + 后量子混合密钥封装 |
| 4 | 防破解与防投毒 | 超块与索引受密钥化 MAC 保护；统一错误不泄露预言机；密钥轮换不重写数据；无需密钥也能修复损坏（FEC 校验砖）；可选双算法签名 |
| 5 | 大胆但可实现 | 不自研任何密码原语、不发明新数学；所有特性都由成熟构件组合而成（详见 §8 可行性论证） |

首个可运行里程碑（MVP，8 人周）只做**容器与安全**，压缩直接借力 zstd / XZ 透传（codec 0x10 / 0x11）；自研压缩器放在第二阶段。风险被隔离在压缩算法这一条支线上。

---

## 1. 问题定义：现有归档格式的六个缺口

| 缺口 | 现状 | Pakt 的回应 |
|------|------|-----------|
| ① 压缩率与随机访问不可兼得 | 7z/rar 的固实（solid）模式体积小，但解压单文件要解开大段数据、内存随字典增大 | 帧级独立 + 固实组按帧切分 + 解码内存封顶 |
| ② 密码学陈旧 | zip 的 ZipCrypto 可被已知明文攻击；7z 的 AES 密钥派生是 SHA-256 迭代 2^19 次，几乎没有内存成本，GPU/ASIC 并行友好 | Argon2id（内存硬）+ 每砖子密钥 + AEAD + AAD 绑定全部参数 |
| ③ 元数据泄露 | zip 无法隐藏文件名；7z/rar 可开"头加密"但默认关闭（7z 需 `-mhe=on`） | 清单（文件名/目录/属性）默认加密，砖填充，可选迷雾砖 |
| ④ 无防篡改/无抗降级 | 多数格式不认证密文与头部，攻击者可改参数、调换块 | 每砖 AEAD（AAD 含砖号与长度）；超块由 DEK 派生的 MAC 覆盖；全局 Merkle 根入超块；可选签名 |
| ⑤ 解压端易被恶意归档攻击 | zip slip 路径穿越、符号链接、解压炸弹屡见不鲜 | 解析即校验 + 默认拒绝危险条目 + 两阶段落盘 + 膨胀配额 + KDF 参数上限 |
| ⑥ 资源占用不可预知 | 用户无法在解压前知道要花多少内存 | **资源契约**：超块明示解码峰值内存上界、最大帧尺寸、档位策略 |

---

## 2. 设计原则（不可妥协项）

1. **安全默认**：新建归档默认加密；不提供加密时必须显式 `--plaintext`。明文模式仍带 AEAD 与 MAC，但密钥公开，只能防意外损坏（§5.4 已写明）。
2. **解码端最小化**：解码一帧只需要"一帧 + 声明的窗口/字典/模型"，内存上界不随归档变大。
3. **容器与算法解耦**：容器先定，压缩/加密算法以 ID 注册，可平滑升级与淘汰。
4. **抗降级**：任何算法 ID、参数、标志位只要参与安全决策，就必须被认证覆盖（AEAD AAD、超块 MAC 或签名）；未知的关键字段一律拒绝。
5. **规范化编码**：同一语义只有唯一字节表示（varint 最短形式、表项有序、保留位清零），消除解析歧义。
6. **长期可读**：核心规范小而稳；附黄金测试向量与独立第二实现验证；规范文本与参考代码分离。
7. **不自研原语**：对称/非对称/哈希/KDF 全部使用经过审阅的成熟库（RustCrypto、libcrux 等）。
8. **诚实边界**：写清楚"不防什么"，不把"提高破解成本"宣传成"不可破解"。
9. **三平台优先（v0.3）**：任何新增特性、格式字段、验收项，先问"Windows / Linux / Android 上是否可实现、可验证、可负担"；T2/T3 平台不得反向绑架格式设计。
10. **核心与平台解耦（v0.3）**：`pakt-core` 不依赖 `std::fs` 与线程池——输入是 `read_at(offset, buf)` 的位置读源，输出是字节汇（sink）回调；路径解析、原子改名、权限映射全部留在平台绑定层。这样同一份核心同时服务于 Windows/Linux 文件系统、Android JNI/SAF 与将来的其他宿主。
11. **仅 64 位（v0.4）**：规范要求实现具备 64 位文件偏移与 ≥ 4 GiB 平坦可寻址空间，不定义任何 32 位环境下的兼容行为；官方不发布 32 位构建，不接受 32 位平台移植为"符合 PAKT-1"。理由：单帧解码峰值可达 64–512 MiB（MAX 档声明）、大归档偏移与长度全为 u64、Argon2id 单次 64 MiB–4 GiB 连续内存——32 位地址空间（≤ 4 GiB，实际可用常 ≤ 2 GiB）无法稳定承载这些已冻结参数；与其出一个处处受限的 32 位版本，不如明确不支持。由此**浏览器 WASM（wasm32）亦不支持**。

---

## 3. 总体架构

### 3.1 四层模型

```
┌─────────────────────────── 逻辑层 ────────────────────────────┐
│  文件树 / 元数据 / 数据流(extents) / 去重块表 / 字典 / 签名     │
├─────────────────────────── 压缩层 ────────────────────────────┤
│  过滤器链(DELTA·SHUFFLE·BCJ) → 编解码器(STORE·PaktLZ·CM·兼容)   │
├─────────────────────────── 加密层 ────────────────────────────┤
│  帧明文 → 每砖子密钥 AEAD(XChaCha20-Poly1305) + AAD(砖头 16B)  │
├─────────────────────────── 物理层 ────────────────────────────┤
│  Brick 流 + BrickDirectory + FEC 表/校验砖 + KeySlot 区         │
│  + 签名块 + Superblock + SuperblockMirror（末尾 1024 B）        │
└────────────────────────────────────────────────────────────────┘
```

### 3.2 文件物理布局

```
偏移 0
┌────────────────────────────────────────────────────────────────┐
│ 砖区：Brick 0 … Brick N-1（数据砖 / 清单砖 / 迷雾砖，顺序即砖号）│
│ BrickDirectory（16 B × total_bricks，明文，可 O(1) 定点寻址）   │
│ FEC 表（可选，明文结构表）                                      │
│ KeySlot 0 │ KeySlot 1 │ …（变长记录，各自带长度与认证）         │
│ SignatureBlock（可选）                                          │
│ Superblock（主 512 B）│ SuperblockMirror（512 B，逐字节相同）   │
└────────────────────────────────────────────────────────────────┘
增量快照（append-only，旧各段保持不动）：
… 旧超块对(留在文件中间) │ 新砖 │ 新 BrickDirectory │ … │ 新主超块 │ 新镜像超块 │
```

- **只追加、尾置超块**：编码器单遍顺序写出，超块最后落盘，支持写入不可寻址的管道；读取当前版本只需一次 seek 读最后 1024 B（主超块 512 B + 镜像超块 512 B）。
- **增量快照**：新版本 = 追加新砖（砖号从旧 `total_bricks` 续编）+ 新目录 + 新清单 + 新槽区 + 新超块（`prev_superblock` 指向上一个 + `generation` 递增）。每版清单都是**该版本的完整视图**（可引用旧砖）。
- **追加起点（v0.5 明确）**：第 g≥1 代的新砖紧接上一代超块对（主+镜像，共 1024 B）之后开始（起始偏移 = `prev_superblock + 1024`），其后依次是本代的新目录、新 FEC 表（如有）、**新槽区**、新签名块（如有）与位于文件末尾的新主超块+镜像超块（共 1024 B）；旧世代的目录/槽区/超块等元数据留在文件中间成为"**历史区**"——编码器不得让任何砖占用历史区，解码器按 §4.10 只校验本版各结构区互不重叠（历史区被引用由砖 AEAD + Merkle 兜底）。**v0.5 修订**：原"新槽区可复用旧偏移"与"段序固定、无空隙"的规范布局冲突，现规定槽区**内容**可逐字节复用上一代（不必重跑 KDF），但必须写到本代新偏移，使每代版式统一。
- **砖是变长的**，砖号 ↔ 文件偏移不是算术关系，必须靠 BrickDirectory 定位（§4.3）。

### 3.3 术语

| 术语 | 定义 |
|------|------|
| 砖 Brick | 最小加密认证单元 = 16 B 明文砖头 + 密文（一个压缩帧）+ 16 B 标签（PARITY 砖除外，见 §4.7） |
| 帧 Frame | 最小压缩单元；原始大小 ≤ `max_frame_raw`；过滤器与编解码器作用于帧；**帧与砖 1:1** |
| 清单 Manifest | 加密存放的目录/索引结构（逻辑层一切元数据），可占多块砖 |
| 超块 Superblock | 文件末尾 1024 B 中的主/镜像两份 512 B 明文定长结构：主份在前、镜像在后且逐字节相同；全局入口 + 资源契约 + `sb_mac` |
| 密钥槽 KeySlot | 一条"如何解出 DEK"的记录：口令 / 口令+密钥文件 / 密钥文件 / 收件人公钥 各占一条 |
| 固实组 Solid group | 多个小文件按序拼成逻辑流并按帧切分的组，组内帧共享同一归档内字典；单文件抽取最多解 1 帧 |
| 子密钥 Brick key | `HKDF-Expand(DEK, "pakt/brick/v1" ‖ u64_le(brick_index), 32)`，每砖唯一、只用一次 |

### 3.4 平台优先级、能力分级与支持矩阵（v0.4：仅 64 位）

**平台分级**：

| 级别 | 平台（全部为 64 位目标） | 承诺强度 |
|------|--------------------------|----------|
| **T1（优先）** | Windows 10/11 x64、Windows 11 ARM64；Linux x86_64 / aarch64（glibc 与静态 musl 各一份 CLI；覆盖统信 UOS、麒麟、欧拉等国产发行版）；Android 8.0+（API 26+）arm64-v8a（x86_64 仅模拟器测试） | 1.0 验收矩阵**必须全绿**；每个版本都要发构建；L4（桌面）/ L2（Android） |
| T2（保持可移植，不占 1.0 预算） | macOS 11+（arm64 / x64）、iOS 14+（arm64）、其他 64 位 Linux 架构（riscv64 / loongarch64）、FreeBSD（x86_64 / aarch64） | 代码保持可编译；不写入 1.0 退出标准 |
| T3（仅评估） | OpenHarmony 64 位目标（aarch64 / x86_64） | 仅评估，不承诺 |
| **明确不支持（v0.4 硬性）** | **一切 32 位环境**：Windows x86、Linux i686 / armv7、Android `armeabi-v7a`、32 位浏览器 WASM（wasm32）、MCU / RTOS | **官方不提供构建、不开展兼容性测试；第三方 32 位移植不视为符合 PAKT-1 的实现** |
| 明确排除（其它） | Windows 7/8.1、Android < 8、macOS < 11、iOS < 14 | 不承诺（Rust 1.78 起 Tier 1 Windows 目标最低要求 Win10） |

**能力分级**（写进规范附录与 README，每平台声明支持到哪级）：

| 级别 | 含义 | T1 平台落点 |
|------|------|-------------|
| L0 | 无密钥 `inspect`：超块、资源契约、KeySlot 的 KDF 参数（m/t/p 可读） | 三平台 CLI / App 都有 |
| L1 | 只读解包（单线程、全档位、内存受契约约束） | Android 核心层、受限环境 |
| L2 | 完整解包（多线程、写文件系统、权限/时间戳映射） | **Android**（JNI/AAR）、桌面基础 |
| L3 | 创建/写入（加密、FEC 编码、签名、密钥管理） | Windows / Linux CLI+库、Android 库 |
| L4 | 维护（`repair`、`rekey`、GC、增量快照） | **Windows / Linux** CLI+库 |

**Android 目标基线**：`minSdkVersion 26`（Android 8.0）；**唯一面向真机分发的 ABI 为 `arm64-v8a`**（不支持 `armeabi-v7a` / `x86`）；`x86_64` 仅用于模拟器测试且需 64 位镜像；**`.so` 必须按 16 KB 页对齐构建**（NDK r28+ 默认 16 KB 对齐；r27 及更早加 `-Wl,-z,max-page-size=16384`）——Android 15 起设备可用 16 KB 页，Google Play 对面向 API 35+ 的应用要求支持 16 KB 页（更新截止 2027-02-01）。
**Windows 目标基线**：Windows 10 1809+（x64 / ARM64，含长路径 API）；不提供 32 位（x86）构建；不承诺 Win7/8.1。
**Linux 目标基线**：内核 ≥ 4.19；x86_64 与 aarch64；CLI 提供 `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` 静态构建（兼容各代 glibc）；动态 glibc 构建以参考平台为准；不提供 i686 / armv7 构建。
**规范符合性（64 位）**：PAKT-1 合规实现必须使用 64 位文件偏移与长度、具备 ≥ 4 GiB 平坦可寻址空间；不得以"32 位裁剪版""32 位兼容层"名义自称合规。构建时对 32 位 target（`*-i686-*`、`*-armv7-*`、`wasm32-*` 等）直接拒绝编译（`compile_error!` 守卫）。

---

## 4. 容器层（物理格式）

> 全部多字节整数为小端序；varint 为无符号 LEB128 且必须最短编码；未提及的字节必须为 0，解码器发现非 0 拒绝；所有 AAD/签名消息拼接时带 §5.2 的域分离前缀。

### 4.1 文件总体布局

见 §3.2。各段的起点/长度都由超块字段给出；文件最后 1024 字节固定为 `[Superblock 主份 512 B][SuperblockMirror 镜像 512 B]`，两份逐字节相同（v0.7）。

**砖区布局（v0.5 修订，解决"砖区连续无空隙"与追加式快照的冲突）**：

- 首版（`generation=1`、`prev_superblock=0`）：砖 0 从偏移 0 开始，砖按砖号连续排列、砖与砖之间无空隙，直至 `brick_dir_offset`。
- 追加世代（`generation≥2`）：本代新砖从上一代超块对之后（`prev_superblock + 1024`）开始并连续排列，直至本代 `brick_dir_offset`；此前所有世代的内容构成**历史区**（其中旧超块、旧目录、旧槽区不是砖，不得被目录条目引用）。
- 本代的目录（`brick_dir_offset` 起，`total_bricks × 16` 字节）、FEC 表（如有）、KeySlot 区、SignatureBlock（如有）、Superblock 主份、SuperblockMirror 镜像依次位于其后直至文件末尾，**互不重叠、顺序固定**（校验规则见 §4.10）。
- 旧砖（砖号 < 上一代 `total_bricks`）在文件中的偏移保持不变；本代目录必须为全部砖（含旧砖）各提供一条 16 B 条目。

### 4.2 Superblock（主 512 B + 镜像 512 B，文件末尾）

**副本规则（v0.7）**：文件末尾固定 1024 B。主份位于 `[file_len−1024, file_len−512)`，镜像份位于 `[file_len−512, file_len)`；两者必须**逐字节相同**（同一 512 B 结构的两个物理副本，镜像不单独定义字段、CRC、MAC 或签名域）。读取时一次读入 1024 B，对两份分别校验 trailer magic `PAKTSB01` 与 `sb_crc32c`：
- 仅一份通过 → 采用通过的那份（容忍单份随机损坏）；
- 两份都通过且字节相同 → 采用主份；
- 两份都通过但字节不同 → `E_FORMAT`；
- 两份都无效 → 按失败原因返回 `E_MAGIC`（magic/trailer 不符）或 `E_FORMAT`（CRC 不符）。
编码器写完主超块后必须原样写出镜像；镜像与主份由同一 `sb_mac` 与签名覆盖，不另算。

| 偏移 | 长度 | 字段 | 说明 |
|-----|-----|------|------|
| 0 | 8 | magic | ASCII `PAKTARCH` |
| 8 | 2 | format_version | 当前 = 1（v0.2 草案修订，同一主版本内不跳号） |
| 10 | 2 | suite_id | 密码套件：1 = XChaCha20-Poly1305 系，2 = AES-256-GCM 系 |
| 12 | 4 | flags | bit0 已签名——**必须等于** `signature_offset != 0`；bit1 含 FEC 表——**必须等于** `fec_table_offset != 0`；**bit2 自 v0.5 起取消语义，必须为 0**（去重开关只放在加密的 META `dedupe_id`，不再向无钥者泄露）；bit3 **未加密（明文模式）**；bits4–31 必须 0，未知置位 → 拒绝（`E_FLAG_UNKNOWN` / `E_FORMAT`）。**不设"迷雾砖"标志**（见 §4.5 说明） |
| 16 | 8 | total_bricks | 砖总数 N（含全部类型），防截断第一道检查 |
| 24 | 8 | manifest_brick | 清单**起始砖号** |
| 32 | 4 | manifest_brick_count | 清单占用砖数 ≥ 1（清单可跨多砖，解出后拼接为完整清单字节流） |
| 36 | 4 | pad_unit | **（v0.5：原 reserved0）** 砖明文填充单位（字节）：合法值 = 1024–65536 之间的 2 的幂（1024/2048/4096/8192/16384/32768/65536），默认 4096。写入超块使解码器在解任何砖**之前**就知道填充单位，消除原"pad_unit 只在加密 META 里"的循环依赖；META 中的 `pad_unit` 降级为**复核值**（必须相等） |
| 40 | 8 | prev_superblock | 上一版**主超块**的绝对文件偏移，0 = 首版；该版主+镜像共占 `[prev, prev+1024)` |
| 48 | 8 | generation | 单调递增版本号 |
| 56 | 32 | merkle_root | 全部 N 块砖的 Merkle 根（定义见 §4.9） |
| 88 | 8 | brick_dir_offset | BrickDirectory 起始偏移 |
| 96 | 8 | key_slots_offset | KeySlot 区起始偏移 |
| 104 | 2 | key_slot_count | ≥ 1 |
| 106 | 2 | reserved1 | 0 |
| 108 | 4 | max_decoder_mem_kib | **资源契约**：解码任意单个非 PARITY 砖的峰值工作内存上界（KiB，定义见 §6.5；不含解锁 KDF 内存与清单解析） |
| 112 | 4 | max_frame_raw | 最大帧原始字节数（≤ 16 MiB，规范硬上限） |
| 116 | 8 | fec_table_offset | FEC 表偏移，0 = 无 |
| 124 | 4 | fec_table_len | FEC 表字节数，无则 0 |
| 128 | 8 | signature_offset | 0 = 无签名 |
| 136 | 4 | signature_len | |
| 140 | 4 | sb_crc32c | 覆盖字节 0..140（即本字段之前全部）的 CRC32C，仅传输损坏初筛，**不承担安全认证** |
| 144 | 32 | brick_dir_hash | `BLAKE3(BrickDirectory 全部字节)` |
| 176 | 32 | fec_table_hash | `BLAKE3(FEC 表字节)`，无 FEC 时全 0 |
| 208 | 32 | key_slots_hash | `BLAKE3(KeySlot 区全部字节)` |
| 240 | 32 | sb_mac | **`BLAKE3_keyed(K_sbmac, 字节 0..240)`**，`K_sbmac = HKDF-Expand(DEK, "pakt/sb-mac/v1", 32)`；解锁后验证，把超块 [0,240) 的全部字段（含 `pad_unit`、`max_decoder_mem_kib`、CRC、三个结构 hash 与 `merkle_root`）绑进密钥认证；**不含** 240..272 自身、272..504 保留区与尾 magic（保留区强制全 0，尾 magic 独立校验） |
| 272 | 232 | reserved | 全 0；**不得在此区定义安全相关字段**（该区不在 `sb_mac` 与签名覆盖内）——若未来必须定义字段，需升 `format_version` 并同步扩展 `sb_mac` 与签名覆盖范围 |
| 504 | 8 | trailer_magic | ASCII `PAKTSB01` |

**认证链**（谁保护谁）：

1. 解锁前：只能靠每个 KeySlot 自己的 AEAD 标签保护该槽（防篡改参数）。
2. 解锁后：验证 `sb_mac` → 信任超块 `[0,240)` 全部字段（`pad_unit`、`max_decoder_mem_kib`、`merkle_root`、`generation`、边界字段、`brick_dir_hash`、`fec_table_hash`、`key_slots_hash`；`272..504` 保留区另行校验全 0）→ 三个 hash 保护目录 / FEC 表 / 槽区字节 → 每砖 AEAD 保护砖内容 → Merkle 根提供整档摘要（供外部锚/签名用）。
3. 签名（若存在）：对 `superblock 字节 [0,272)` 签名（**v0.5 修订**：原 `[0,240)` 不含位于 240..272 的 `sb_mac`，与"签名覆盖 sb_mac"的表述自相矛盾）；覆盖 `[0,240)` 全部字段、CRC32C、三个结构哈希与 `sb_mac`；验签不需要密钥（只需超块字节与签名块内公钥）。

**注意**：`pad_unit`、`max_decoder_mem_kib` 等契约字段在解锁前读到的是**未认证提示**（可用于本地预算预检，超限报 `E_LOCAL_BUDGET`）；解锁并通过 `sb_mac` 后，必须复核加密 META 中的对应复核值等于超块同名字段，不一致立即终止（`E_FORMAT`；超块被改则先被 `sb_mac` 拦截）。见 §6.5、§4.10 第 11 条。

### 4.3 BrickDirectory

变长砖要能随机访问，必须有显式偏移表。BrickDirectory 是**定长条目数组**，条目 `i` 对应砖号 `i`：

| 偏移 | 长度 | 字段 | 说明 |
|-----|-----|------|------|
| 0 | 8 | brick_offset | 该砖砖头在文件中的绝对偏移 |
| 8 | 4 | stored_len | 必须等于砖头 `stored_len`（读取时交叉校验） |
| 12 | 2 | flags | 必须等于砖头 `flags` |
| 14 | 2 | reserved | 0 |

- 目录长度 = `total_bricks × 16`（不单独存）。**读第 i 砖 = `read_at(brick_dir_offset + 16i)` 读 16 B 条目 → `read_at` 读砖头并核对 → `read_at` 读 payload**（v0.3：位置读而非共享游标 seek，多线程安全），O(1)、与砖数无关。
- 目录为明文（只含偏移/长度/类别，与砖头明文同级）；其完整性由超块 `brick_dir_hash` 保护。
- **目录条目校验（v0.5 改写，兼容追加式快照）**：`brick_offset < brick_dir_offset`；砖区间 `[brick_offset, brick_offset + 16 + stored_len)` 不得越过 `brick_dir_offset`；任意两条目的区间不得重叠；不得与本版任何结构区（本版目录、FEC 表、KeySlot 区、签名块、本版超块）重叠。历史区（旧世代元数据）允许落在砖区之中，但不得被引用（编码器保证新增砖不占用历史区；恶意目录若指向历史区，砖头交叉校验与 AEAD 必失败）。完整清单见 §4.10。

### 4.4 KeySlot（变长记录，区大小 ≤ 64 KiB）

```
u16 slot_len            整条记录长度（≤ 2048 B，超限拒绝）
u8  slot_kind   0=明文槽  1=口令  2=口令+密钥文件  3=密钥文件  4=收件人混合公钥
                5..15 预留（M3 起用于硬件密钥组合）；16..255 私有实验
u8  kdf_id      0=无  1=Argon2id
u8  wrap_id     0=明文  1=XChaCha20-Poly1305  2=AES-256-GCM  3=KEM-HYBRID+AEAD
u8  kdf_flags   bit0 口令弱强度告警；bit1 建议硬件绑定；bits2–7 必须 0
u32 argon2_m_kib, u32 argon2_t, u8 argon2_p, u8 pad[7]=0   （kdf_id=0 时必须全 0）
u8  salt[32]                                               （按 slot_kind 取值，见下表）
u16 label_len, u8 label[label_len]        ≤64 B UTF-8，仅展示用（参与 AAD）
u16 payload_len, u8 payload[payload_len]
    slot_kind=0（明文槽）: payload_len = 0
    slot_kind=1/2/3      : wrapped_dek[32] ‖ tag[16]
    slot_kind=4（收件人） : eph_x25519_pk[32] ‖ mlkem768_ct[1088] ‖ wrapped_dek[32] ‖ tag[16]
```

**每类槽的合法字段（v0.5 新增，解决原"kdf_id=0 时 salt 必须全 0"与密钥文件槽用盐的矛盾）**：

| slot_kind | kdf_id | wrap_id | m / t / p | salt[32] | payload_len |
|-----------|--------|---------|-----------|----------|-------------|
| 0 明文 | 0 | 0 | 全 0 | `0³²` | 0 |
| 1 口令 | 1 | 1 或 2 | m∈[65536,4194304] KiB，t∈[2,16]，p∈[1,16] | 任意 32 B（编码器必须使用 CSPRNG；规范接受任意值） | 48 |
| 2 口令+密钥文件 | 1 | 1 或 2 | 同 kind 1 | 任意 32 B（CSPRNG） | 48 |
| 3 密钥文件 | 0 | 1 或 2 | 全 0 | **任意 32 B（CSPRNG）——HKDF 的盐，合法非零** | 48 |
| 4 收件人 | 0 | 3 | 全 0 | `0³²` | 1168 |
| 5–15 | 预留（M3 起） | — | — | — | — |
| 16–255 | 私有实验；默认拒绝，仅在显式 `--allow-private` 下尝试 | — | — | — | — |

- 表中未列出的组合（如 kind 0 带 `wrap_id=1`、kind 4 带 `kdf_id=1`、`payload_len` 不符）一律 `E_FORMAT` 拒绝。`kdf_flags`：kind 0/3/4 必须为 0；kind 1/2 允许 bit0/bit1（弱口令告警、建议硬件绑定），bits2–7 必须 0。
- **AAD = `"pakt/keyslot/v1"` ‖ 记录从 `slot_len` 起、`payload` 之前的全部字节**。改 `argon2_m_kib`、`salt`、`label` 中任何一位，解包标签必然失败；口令错与槽被篡改返回**同一条错误** `E_UNLOCK_FAILED`。
- **明文模式（等价条件，v0.5 写死）**：`flags.bit3=1` ⇔ `key_slot_count==1` ∧ 唯一槽 `slot_kind=0` ∧ `wrap_id=0` ∧ `salt=0³²` ∧ `m=t=p=0`；DEK 约定为 `32×0x00`，不提供任何机密性（§5.4 明示）。`flags.bit3=0` 时若出现任何 `slot_kind=0` 槽，一律 `E_FORMAT` 拒绝。
- **双因素的正确姿势**：必须是**同一个槽内的组合因子**（`slot_kind=2`：口令+密钥文件；后续 `slot_kind=5`：口令+硬件密钥），而不是两个各自能单独解开 DEK 的槽。硬件密钥在 M3 前只预留编号。
- **槽的 AEAD 固定 nonce = 0**：包装密钥 `KEK` 由该槽独占的盐/参数/临时密钥材料派生、只对一条消息使用，因此每条消息密钥唯一（与砖同构）。`wrap_id` 与套件 `suite_id` **相互独立**，解码器按槽的 `wrap_id` 选算法。
- **槽区完整性**：`key_slots_hash` 进超块（受 `sb_mac` 与签名保护）；Slot 索引固定在区内顺序。**注意**：rekey 只会新增槽区与新超块，旧槽仍留在旧版本段中，回滚到旧超块即可用旧口令解锁；`pakt rekey --shred-old-slot` 可覆盖旧槽字节（会破坏旧版可解锁性，默认关闭并给出警告）。

### 4.5 Brick 与 FrameHeader

```
BrickHeader (16 B 明文，同时进入 AAD)
  0..8   brick_index  u64   砖号（= BrickDirectory 下标）
  8..12  stored_len   u32   ≤ 20 MiB。非 PARITY 砖：payload 总长（密文+16B 标签，含帧填充）；
                            PARITY 砖：= L，裸奇偶数据长度（无标签，§4.7）
  12..14 flags        u16   bit0 PARITY（校验砖）；bits1–15 必须 0
  14..16 reserved     u16   = 0

非 PARITY 砖 payload (stored_len 字节)
  = AEAD_Encrypt(key = HKDF-Expand(DEK, "pakt/brick/v1"‖u64_le(brick_index), 32),
                 nonce = 0x00 × 24 (suite 1) / × 12 (suite 2),
                 AAD = "pakt/brick/v1" ‖ BrickHeader(16 B),
                 plaintext = FrameHeader ‖ body ‖ 0x00 填充至 pad_unit 整数倍)
  ‖ 16 B 标签
```

**FrameHeader（位于密文内部，不泄露内容类型与参数）**：

```
u8  codec_id            编解码器 ID（§6.3）
u8  frame_flags         当前全部为 0，必须为 0（保留；去掉 v0.1 无存在标志的"可选哈希"）
u8  filter_count        ≤ 8
(u8 filter_id, u8 filter_param)[filter_count]   每过滤器 1 字节参数（如 stride 对数），NONE=0
varint param_count
varint codec_params[param_count]
varint raw_len          本帧解压后原始字节数（解码器硬约束：产出必须**恰好** raw_len，多或少都报错）
varint body_len         压缩后字节数（= 密文解密后长度 − 帧头长 − 填充）
```

- **nonce 恒零为什么安全**：每砖用唯一派生密钥且只加密一条消息（密钥唯一 ⇒ nonce 无需随机）。由此得到一条**安全不变量（§4.9）**：同一 DEK 下砖号绝对不能重复使用——重写砖必须分配新砖号，重打包必须生成新 DEK（按 FEC 原样恢复原字节的修复除外，见 §4.9 不变量 1）。
- **防重排/防拼接**：`brick_index` 与 `stored_len` 在 AAD 内，两砖互换或跨档剪切，标签立即失败。
- **填充**：帧明文末尾补 0 到 `pad_unit`（默认 4 KiB）整数倍，使密文长度只落在 4 KiB 网格上，削弱按砖大小推断内容类型。
- **迷雾砖（cover bricks）**：与普通砖**完全同构**（同样的子密钥派生、AEAD、随机明文、正常填充与标签），**不使用任何可见标志位**，位置与数量由编码器随机决定，清单不引用它们即可。它们只会以"多出来一些普通砖"的形式存在，无钥匙者无法区分。
- **`pad_unit` 位置（v0.5 修订）**：`pad_unit` 位于**超块偏移 36**（明文可读，属资源契约一部分；砖长度本来就是 pad_unit 的倍数，无额外泄露）；迷雾比例等隐私相关参数才写入加密 META。META 中的 `pad_unit` 为**复核值**，解锁后必须与超块相等，否则终止（`E_FORMAT`）。
- **字典引用（v0.5 新增）**：使用归档内字典的编解码器（PaktLZ 0x01/0x02、ZSTD-PASSTHRU 0x10）以 `codec_params[0]` 表示 `dict_ref`（varint：0 = 无字典；n ≥ 1 引用 DICTS 节第 n−1 项）；`param_count = 0` 等价于无字典。STORE 不使用字典（`codec_params[0]` 不得出现非零值）。

### 4.6 Manifest（清单，占 `manifest_brick_count` 块连续砖）

清单原始字节流按 `max_frame_raw` 切片，每片进一块普通砖（各自有 FrameHeader、AEAD）。解出后拼接为清单字节流，按**节框架**解析：`u8 section_id ‖ varint section_len ‖ body[section_len]`，节按 ID 升序、各至多一次（重复/乱序 `E_CANON`）；未知节按长度跳过。各节语义与布局如下：

| 节 | 内容 |
|----|------|
| META | 归档 UUID(16 B)、创建时间、生成器版本、档位名、`pad_unit` **复核值（v0.5：必须等于超块偏移 36 的 `pad_unit`）**、迷雾策略、去重参数（`dedupe_id`——去重开关的唯一权威来源）、`max_decoder_mem_kib` 复核值、**`name_policy` u8（0 = 宽松 UTF-8；1 = 可移植档，默认）**——v0.3 新增，紧接 `dedupe_id` 之后；完整字节序列见 M0 文档 §2.6 |
| FILES | 条目表：路径、类型（文件/目录）、mode(u16)、mtime(i64 ns UTC，超出 1677–2262 范围按 0 处理)、原始大小 u64、属性位、可选 keyed BLAKE3 内容哈希。**按路径字节升序、不得重复**；路径不带前导 `/` 也不带尾随 `/`；目录与文件不得同名；**单段 ≤ 255 B、总长 ≤ 4096 B、深度 ≤ 256**；总条目数硬上限（默认 2^32−1，工具可设更小配额）。`name_policy=1` 的打包端强制规则与三平台解码端行为见 §7.1 |
| EXTENTS | `(条目序号, 砖号, 帧内原始偏移, 长度)`；偏移以"该砖解压并逆过滤后的逻辑字节流"为坐标，须落在 `[0, raw_len)` 且 `raw_offset + length ≤ raw_len`；段长 ≥ 1；按条目聚簇、段内升序不重叠；文件内容 = 各段按顺序拼接；空文件无段 |
| SOLID | 固实组表：组内文件顺序 + 所占砖（帧）列表。**不使用帧内重启点**——单文件抽取最多解 1 帧（§6.4）。字节布局见本节末 v0.5 补全 |
| CHUNKS | 去重块表（可选）：`chunk_id(32 B) → (砖号, 原始偏移, 长度)`；**块不得跨帧边界**（一帧可含多块；帧切分落在块边界上，§6.4）。字节布局见本节末 v0.5 补全 |
| DICTS | 每份字典的砖号与 codec_id（字典本身是普通加密砖）；帧通过 `codec_params[0]=dict_ref` 引用（§4.5）。字节布局见本节末 v0.5 补全 |
| XATTR | 可选扩展属性，key/value 字节串，有总数与单条长度上限（无递归嵌套）。字节布局见本节末 v0.5 补全 |

解析规则：任何长度字段先与剩余字节数比对再分配；路径 ≤ 4096 B、深度 ≤ 256 等硬上限；所有表先校验有序性再使用；节长度之和不得超过清单原始长度。

**各节字节布局补全（v0.5 新增——v0.4 只给语义未给线格式，属规范缺口）**：

- 通用：计数与下标为最短形式 varint；越界、重复、未按序即 `E_FORMAT`；未知节 ID 按长度前缀跳过并忽略；关键节（META/FILES/EXTENTS）缺失 → `E_FORMAT`。
- **SOLID**：`varint group_count`；每组：`varint member_count`（≥1）、`member_count × varint file_entry_index`（升序、互异）、`varint first_brick`、`varint brick_count`（≥1；组占用连续砖号 `[first_brick, first_brick + brick_count)`）。
- **CHUNKS**：`varint chunk_count`；每条：`chunk_id[32] ‖ varint brick_index ‖ varint raw_offset ‖ varint length`；按 `chunk_id` 字节升序、互异；`length ≥ 1`。
- **DICTS**：`varint dict_count`；每条：`u8 codec_id ‖ varint brick_index`；`dict_ref = 序号 + 1`。
- **XATTR**：`varint record_count`；每条：`varint file_entry_index ‖ varint key_len ‖ key ‖ varint value_len ‖ value`；按 `(file_entry_index, key 字节)` 升序；`key_len ≤ 255`、`value_len ≤ 65536`；整节 ≤ 16 MiB、记录数 ≤ 2^20。

### 4.7 FEC 表与条带（可选）

**目标**：介质位翻转/丢块时，**即使没有口令**也能把密文砖修回来（修完再走正常 AEAD 验证）。因此 FEC 的结构信息必须放在**明文区**，且不依赖正文解密。

**条带（stripe）定义**：
- `k` 个**连续砖号的数据砖**（非 PARITY），`k ∈ [4, 64]`；`r` 个连续 PARITY 砖，`r ∈ [1, 8]`；`k + r ≤ 255`。
- 取每块数据砖的 payload（`密文‖标签`，长 `stored_len_i`），各自尾部补 0 到统一长度 `L = max_i stored_len_i`（L ≤ 20 MiB）。
- 在 GF(2^8) 上做系统 Reed-Solomon `RS(k+r, k)` 编码（**v0.5 写死，替代原"本原多项式与生成矩阵在规范附录给出"的悬空引用**）：本原多项式 **0x11D**（\(x^8+x^4+x^3+x^2+1\)），本原元 α=2；评估点 \(x_i=\alpha^i\)（i=0..k+r−1，k+r≤255 保证互异）。对每个字节位置 t：把 \((D_0[t],\dots,D_{k-1}[t])\) 视为多项式 f（\(\deg f<k\)）在 \(x_0..x_{k-1}\) 处的取值，插值解出 f 后在 \(x_k..x_{k+r-1}\) 求值即得 r 个校验字节；整块校验块 = 对全部 t 独立计算并拼接。**测试向量（k=4, r=2, 单字节向量）**：数据 `(0x01, 0x02, 0x03, 0x04)` → 校验 `(0xD6, 0x36)`；数据 `(0xFF, 0x00, 0xAA, 0x55)` → 校验 `(0x58, 0xBD)`。**修复**：已知丢失位置的擦除译码——取任一 k 个幸存块（含校验块）的位置与值解 Vandermonde 线性系统还原 f，再在缺失位置求值；每字节位置独立，实现可按块内偏移分片并行。r 块校验结果依次写入 r 块 PARITY 砖的 payload（**不加密、不加 AEAD 标签**；`BrickHeader.flags=0x0001`、`stored_len=L`）。
- 条带边界不跨固实组，也不与清单砖混编；同一砖号只能出现在一个条带的 data 或 parity 区间内；`stripe_id` 严格升序且互异；`block_len`（即 \(L\)）∈ [16, 20 MiB]；每条带的 `[data_start_brick, data_start_brick+k)` 与 `[parity_start_brick, parity_start_brick+r)` 均须在 `total_bricks` 内且互不重叠；PARITY 砖的 `BrickHeader.flags` 必须为 `0x0001` 且与目录条目的 flags 一致。

**FEC 表（明文）**：`u32 entry_count` + 每条目 64 B：

| 偏移 | 长度 | 字段 |
|-----|-----|------|
| 0 | 4 | stripe_id |
| 4 | 2 | data_count（k） |
| 6 | 2 | parity_count（r） |
| 8 | 8 | data_start_brick（数据砖号连续） |
| 16 | 8 | parity_start_brick（PARITY 砖号连续） |
| 24 | 4 | block_len（L） |
| 28 | 4 | reserved = 0 |
| 32 | 32 | parity_mac = `BLAKE3_keyed(HKDF-Expand(DEK, "pakt/fec/v1"‖u32_le(stripe_id), 32), 全部 r 块 parity 字节连接)` |

- **parity 数据的完整性**：有密钥者用 `parity_mac` 验证；无密钥修复者不验 MAC，修复结果由重建后数据砖的 AEAD 标签兜底（修错会立刻被检出）。
- **无密钥修复的信任边界（v0.5 明确）**：无密钥修复只对抗随机介质损坏，**不提供真实性**——无钥者无法验证 `parity_mac`，且 FEC 表/目录的完整性只由超块里的 `fec_table_hash`/`brick_dir_hash` 保护，攻击者可同时改表、改超块并重算这两个 hash（没有 `sb_mac` 密钥拦不住）；此类篡改只能在解锁后由 `sb_mac` 与逐砖 AEAD 发现。文档与界面不得表述为"无口令也能验证归档完好"。
- **修复流程（无密钥）**：读超块 → 读目录、FEC 表（并用超块里的 hash 校验两者）→ 对每缺块数 ≤ r 的条带：从目录取现存砖 payload、补零到 L → 列删除 RS 解码 → 恢复缺失 payload 并按目录里的 `stored_len` 截断 → 用目录条目（下标=brick_index、stored_len、flags）重建 16 B 砖头 → 写回。**砖号必须唯一**：原地可写则原地修复；目标位置不可写时，只能在文件末尾追加新砖（分配**新砖号**）+ 生成新的目录/清单/超块形成新版本，不能冒用旧砖号。RS 按字节列独立，可流式分段解码，内存 O(段长 × k)。
- 默认不开启；建议 `k=16, r=2`（+12.5% 体积）。`fec_table_hash` 见 §4.2；FEC 表改一行，超块层就会查出。

### 4.8 SignatureBlock（可选）

```
u16 alg_count (= 2)
u16 reserved  (= 0)
重复 alg_count 次（固定按 alg_id 升序，1.0 必须恰好为 Ed25519 与 ML-DSA-65）：
  u16 alg_id     1 = Ed25519      2 = ML-DSA-65
  u16 pk_len;  u8 pk[pk_len]      32 B / 1952 B
  u16 sig_len; u8 sig[sig_len]    64 B / 3309 B
u8 key_fingerprint[32] = BLAKE3(pk_ed25519 ‖ pk_mldsa65)
```

- **签名消息 = 选定超块的 `superblock[0..272)`**（**v0.5 修订**：原 `[0,240)` 并不包含位于 240..272 的 `sb_mac`，却声称覆盖它；现覆盖 `[0,240)` 全部字段 + `sb_mac`：`pad_unit`、`max_decoder_mem_kib`、`merkle_root`、`generation`、`brick_dir_hash`、`fec_table_hash`、`key_slots_hash` 等；v0.7：主/镜像逐字节相同时任一份均等价）。原 v0.1 表述"对 superblock(0..116)‖merkle_root‖generation"既重复又漏字段，已废。
- 签名者需能解锁归档以先算出 `sb_mac`（签名消息含它）；验签者不需要密钥。`pakt verify` 默认只检查签名自洽并打印 `key_fingerprint`；只有 `--trust <fingerprint>` 指定的公钥才被视为受信。整个签名块固定 **5405 B（约 5.3 KiB**；Ed25519 条目 102 B + ML-DSA-65 条目 5267 B + 头 4 B + 指纹 32 B；原写"约 5.6 KiB"为笔误）。
- 签名只能证明"这是某个合法历史版本"，**防不了整档回滚到更早的已签版本**——防回滚需要外部单调记录（用户保存的最新 `merkle_root` / `generation`）。

### 4.9 编码规则、硬上限与安全不变量

**硬上限**：非 PARITY 砖 `stored_len ∈ [pad_unit + 16, 20 MiB]`；`max_frame_raw ∈ [1, 16 MiB]`；`raw_len ∈ [1, max_frame_raw]`；`slot_len ≤ 2048 B`；`pad_unit` 为 1024–65536 的 2 的幂；varint 最长 10 字节且最短形式；清单条目数、路径、XATTR 见 §4.6。

**Merkle 树**（规范写死，避免多实现分歧）：
- 叶子（按砖号顺序）：`leaf_i = BLAKE3(0x00 ‖ BrickHeader(16 B) ‖ payload(stored_len B))`（PARITY 砖的 payload 为裸奇偶数据）。
- 内部节点：`node = BLAKE3(0x01 ‖ left ‖ right)`；若某层节点数为奇数，最后一节点做 `BLAKE3(0x02 ‖ node)` 提升后参与上一层。`merkle_root` 为最终根（N ≥ 1）。

**安全不变量（编码器必须维持、测试必须覆盖）**：
1. **同一 DEK 下砖号永不重复使用**：任何**新明文**都必须用新砖号（重打包 → 新 DEK）。唯一例外（v0.5 澄清，解决与"原地 FEC 修复"的字面冲突）：按 FEC 原样恢复被损坏的砖字节——砖号、明文、密文、标签与原来完全一致，属于修复而非重新加密，不违反本不变量。
2. 每砖子密钥唯一且只加密一条消息（nonce 恒零的前提）。
3. 主超块与镜像超块始终占据文件最后 1024 B（主份在前、镜像在后且逐字节相同）；`SB[0,240)` 受 `sb_mac` 覆盖，`SB[0,272)` 受签名覆盖（v0.5 修订；镜像为同一份字节）；`SB[272,504)` 保留区强制全 0、不参与 MAC/签名、不得定义安全相关字段；尾 magic 独立校验。
4. 任何参与安全决策的字段（算法 ID、参数、flags、长度、偏移、索引）必须出现在 AEAD AAD、`sb_mac` 或签名覆盖范围内。
5. 解码输出必须恰好等于 `raw_len`，多出或不足立刻失败。
6. 未知关键字段/位/ID 必须拒绝，绝不"尽力而为"。
7. 规范编码唯一：最短 varint、保留字节为 0、表项有序无重复。

### 4.10 跨字段一致性校验清单（v0.5 新增，规范性）

解码器在分配大块内存、读取任何砖之前，**按序**完成以下静态校验；任一失败即按对应错误码拒绝，不得继续：

1. **文件与超块副本（v0.7）**：文件长 ≥ 1024；读末尾 1024 B 得主份 `SB` 与镜像 `SB_mirror`。对两份**各自独立**做同一套结构校验：trailer magic 为 `PAKTSB01`（主份位于 `file_len−520..file_len−512`，镜像位于 `file_len−8..file_len`）且 `sb_crc32c == CRC32C(SB[0..140])`。选择规则：① 仅一份通过 → 采用通过的一份（容忍单份随机损坏）；② 两份都通过且逐字节相同 → 采用主份；③ 两份都通过但字节不同 → `E_FORMAT`；④ 两份都无效 → trailer/magic 不符报 `E_MAGIC`、否则 CRC 不符报 `E_FORMAT`。采用后校验 `format_version == 1`（否则 `E_VERSION`）。此后所有 `file_len` 约束均以选出的 512 B `SB` 为准。
2. **字段范围**：`pad_unit` 为 1024–65536 的 2 的幂；`1 ≤ max_frame_raw ≤ 16777216`；`max_decoder_mem_kib ≥ 1`；`total_bricks ≥ 1`；`manifest_brick_count ≥ 1`；`key_slot_count ≥ 1`；`generation ≥ 1`；`fec_table_len` 为 64 的整数倍（bit1=1 时 ≥ 64）；`SB[272,504)` 必须全 0（否则 `E_FLAG_UNKNOWN`）。
3. **段序固定且无空隙**（v0.5 取消跨代复用偏移）：
   - `brick_dir_offset + 16×total_bricks == (bit1 ? fec_table_offset : key_slots_offset)`
   - bit1=1 ⇒ `fec_table_offset + fec_table_len == key_slots_offset`
   - `key_slots_offset + Σ slot_len == (bit0 ? signature_offset : file_len − 1024)`（Σ 按 §4.4 逐槽 `slot_len` 顺序累加）
   - bit0=1 ⇒ `signature_offset + signature_len == file_len − 1024`
   - 主超块起于 `file_len − 1024`、镜像起于 `file_len − 512`，两者与前一段首尾相接
4. **flags 等价关系**：bit0 == (`signature_offset != 0`)；bit1 == (`fec_table_offset != 0`)；bit2 == 0；bits4–31 == 0；`flags.bit3=1` ⇔ 唯一槽为 kind 0 且 `wrap_id=0`、`salt=0³²`、`m=t=p=0`；`flags.bit3=0` 时任何 kind 0 槽 → 拒绝。
5. **清单砖范围**：`manifest_brick + manifest_brick_count ≤ total_bricks`；清单砖连续、非 PARITY、不被任何 FEC 条带引用。
6. **KeySlot 区**：逐槽按 §4.4 布局解析，`slot_len == 58 + label_len + payload_len`（严格等式，禁止尾随未认证字节）、≤ 2048、总长 ≤ 65536；每槽按 §4.4"每类槽的合法字段"表校验；`label` 为 ≤ 64 B 合法 UTF-8；kind 5–15 拒绝，kind 16–255 仅 `--allow-private` 下尝试。
7. **目录与砖头**（需读目录 16×total_bricks B，先验 `brick_dir_hash`）：条目偏移与区间满足 §4.3 规则；读每块 16 B 砖头校验 `brick_index`/`stored_len`/`flags`/`reserved==0` 与目录一致；非 PARITY 砖 `(stored_len − 16) % pad_unit == 0` 且 `stored_len ≥ pad_unit + 16`；PARITY 砖 `stored_len == block_len ∈ [16, 20 MiB]`。
8. **FEC 表**：`entry_count == fec_table_len / 64`；`stripe_id` 严格升序互异；`k∈[4,64]`、`r∈[1,8]`、`k+r≤255`；所有 data/parity 区间在 `total_bricks` 内、互不重叠、且不覆盖清单砖；`fec_table_hash` 与超块相符。
9. **Merkle**：按 §4.9 计算根，必须等于 `merkle_root`（`pakt verify` 阶段完成；单文件抽取可只算到该文件路径，但全量校验必须做）。
10. **世代链（v0.7）**：`generation == 1` ⇔ `prev_superblock == 0`；`generation > 1` ⇒ `prev_superblock + 1024 ≤ brick_dir_offset`，且 `prev_superblock` 处为上一代主超块：其 trailer magic 为 `PAKTSB01`、`format_version == 1`、`generation == 当前 generation − 1`，其镜像位于 `prev_superblock + 512`（不要求重验旧镜像 CRC，但旧主超块尾 magic 缺失归 `E_MAGIC`、其余不符归 `E_FORMAT`）。
11. **解锁后复核**：`sb_mac` 验证通过（`E_SB_MAC`）；签名块若存在必须验证（`--trust` 只影响身份信任，不影响完整性检查）；META 的 `pad_unit`、`max_decoder_mem_kib` 复核值必须等于超块同名字段；`pad_unit` 被篡改会在 `sb_mac` 处暴露。

### 4.11 错误码（v0.5 升为规范正文；`E_LOCAL_BUDGET` 为新增）

| 码 | 名称 | 含义 |
|----|------|------|
| 0x01 | `E_FORMAT` | 结构非法 / 长度不符 / 越界 / 跨字段校验失败 |
| 0x02 | `E_TRUNCATED` | 文件过短 |
| 0x03 | `E_MAGIC` | magic 或 trailer_magic 不符 |
| 0x04 | `E_VERSION` | format_version 不支持 |
| 0x05 | `E_FLAG_UNKNOWN` | 未知关键 flag 或保留位非 0 |
| 0x06 | `E_CANON` | 非规范编码（overlong varint、表无序、节重复） |
| 0x07 | `E_SUITE_UNSUPPORTED` | suite 未实现 |
| 0x08 | `E_KDF_RANGE` | 槽 KDF 参数越界（< 下限或 > 上限） |
| 0x09 | `E_UNLOCK_FAILED` | 口令错 / 槽被篡改 / 无可用槽（统一） |
| 0x0A | `E_HASH_MISMATCH` | 目录 / FEC 表 / 槽区 hash 与超块不符 |
| 0x0B | `E_SB_MAC` | `sb_mac` 校验失败 |
| 0x0C | `E_BRICK_HEADER` | 砖头与目录不符：偏移越界、index/stored_len/flags/保留位异常 |
| 0x0D | `E_BRICK_AUTH` | 砖 AEAD 标签失败 |
| 0x0E | `E_CODEC` | 未知或未实现 codec |
| 0x0F | `E_FRAME` | FrameHeader 非法（flags/filter、字段不一致） |
| 0x10 | `E_RAW_LEN` | 解码产出 ≠ `raw_len`（或 padding 非 0） |
| 0x11 | `E_QUOTA` | 超尺寸/膨胀配额、条目数上限 |
| 0x12 | `E_MERKLE` | Merkle 根不符 |
| 0x13 | `E_PATH` | 路径非法 / 名称冲突 |
| 0x14 | `E_ARG` | CLI 参数错误 / 互斥选项同用（如 `--isolate` + `--dedupe`） |
| 0x15 | `E_LOCAL_BUDGET` | **（v0.5 新增）** 本地资源预算不足：KDF 内存超过设备/调用方预算、归档声明的 `max_decoder_mem_kib` 超过调用方上限、内存令牌获取失败等；**不是归档格式错误**，归档本身仍可能完全合法 |
| 0x16 | `E_SIGNATURE` | **（v0.5 新增）** 签名块结构合法但任一算法验签失败，或签名块与 `[0,272)` 不匹配 |

CLI 退出码：成功 0；`E_ARG`=2；其余按码值退出（1–22）。新增错误码必须先在本表登记（规范冻结后只能追加）。

---

## 5. 加密与防破解

### 5.1 密钥体系

```
口令 ──────Argon2id(salt,m,t,p)───┐
密钥文件 ──BLAKE3 derive_key──────┴─ HKDF-SHA-256(salt, ikm, "pakt/kek/v1") ─▶ KEK
                                                                              │ AEAD(nonce=0)
收件人公钥(pakt1…) ─ eph X25519 + ML-KEM-768 ─▶ ss ─HKDF─▶ wrap key ─▶ wrapped DEK ─▶ DEK(256 bit 随机)
                                                                              │
DEK ── HKDF-Expand(DEK, label, 32)：                                          │
   "pakt/brick/v1"      ‖ u64_le(brick_index) → 砖子密钥（唯一、只用一次） ◀──┘
   "pakt/chunk-id/v1"                        → 去重 ID 密钥
   "pakt/file-hash/v1"                       → 文件内容哈希密钥
   "pakt/sb-mac/v1"                          → 超块 MAC 密钥
   "pakt/fec/v1"        ‖ u32_le(stripe_id)  → parity MAC 密钥
```

- **DEK 随机**，与口令无关；口令只是"包装 DEK 的外壳"——这是密钥轮换不重写数据的原因。
- 每个用途一个 HKDF `info` 标签，域分离严格。
- **因子组合规则**（修正 v0.1 的"口令‖密钥文件直接拼接"）：
  - `slot_kind=1`：`kek = HKDF-SHA-256(salt=slot.salt, ikm = Argon2id(pass, salt, m, t, p, 32 B), info="pakt/kek/v1")`
  - `slot_kind=2`：`kf = BLAKE3_derive_key("pakt/keyfile/v1", 密钥文件全部字节)`（流式，任意大小）；`kek = HKDF(salt, ikm = argon_out ‖ kf, info="pakt/kek/v1")`——口令与密钥文件**缺一不可**
  - `slot_kind=3`：`kek = HKDF(slot.salt, ikm = kf, info="pakt/kek/v1")`
  - `slot_kind=4`：`ss = X25519(eph_sk, pk_x) ‖ ML-KEM-768.Decaps(dk, mlkem_ct)`；`kek = HKDF-SHA-256(salt=0^32, ikm=ss, info="pakt/recipient-kek/v1" ‖ eph_pk ‖ mlkem_ct)`
  - 包装：`wrapped_dek ‖ tag = AEAD.Seal(kek, nonce=0, AAD=该槽规范字节(除 payload), DEK)`，算法由 `wrap_id` 选。
- 收件人公钥编码为 **bech32** 字符串 `pakt1…`（**不是** age 格式）：HRP 固定小写 `pakt`，按 BIP-173 **bech32**（校验和常数 1，非 bech32m）对混合公钥做 8→5 bit 转换（pad=true）后拼接 6 字符校验和；不设 90 字符上限；只接受全小写，混合大小写拒绝。混合公钥 = X25519 公钥 32 B ‖ ML-KEM-768 公钥 1184 B（1216 B）。
- **收件人私钥文件 `PAKTKEY1`（v0.7 新增；M2 实现）**：固定 2448 B 小端布局：`magic[8] = "PAKTKEY1"` ‖ `version u16 = 1` ‖ `kind u16 = 1`（X25519 + ML-KEM-768） ‖ `reserved u32 = 0` ‖ `x25519_sk[32]` ‖ `ml_kem_768_dk[2400]`（合计 8+2+2+4+32+2400 = 2448 B）。`pakt keygen --secret-out FILE [--public-out FILE]` 写私钥文件时 POSIX 权限必须为 `0600`、不覆盖已存在文件、拒绝符号链接；1.0 不提供口令加密私钥文件，文档提示用户放入系统受保护目录。`ml_kem_768_dk[2400]` 必须是 FIPS 203 的完整展开的解封装密钥；若所用库只暴露 64 B 种子（d‖z），`keygen` 必须按 FIPS 203 展开后再落盘，T32 用独立实现交叉验证。
- **Shamir 恢复**（可选）：把 DEK 做 N-of-M 门限拆分（GF(256)），每份以预留 `slot_kind` 或文本份额导出，M3 细化。

### 5.2 Suite 与默认算法

| 用途 | 算法 | 备注 |
|------|------|------|
| 域分离前缀 | AAD 前缀 `pakt/brick/v1`、`pakt/keyslot/v1`；HKDF info 标签见 §5.1 | 对照表写死字节串 |
| 口令 KDF | Argon2id（RFC 9106，v=0x13） | **平台档位（v0.3）**：桌面档（Windows / Linux，打包默认）m = 128 MiB, t = 3, p = 2（标定目标：基准机 0.5–1.0 s）；**Android 档（手机 APP 打包默认）m = 64 MiB, t = 3, p = 2**；paranoid：m = 1 GiB, t = 4, p = 4；规范下限档：m = 64 MiB, t = 2, p = 1（仅测试向量）。**强制范围**：m ∈ [64 MiB, 4 GiB]、t ∈ [2, 16]、p ∈ [1, 16]，越界槽视为无效（防降级也防 DoS）。**Android 特别约定**：解锁前先读槽参数，与 `ActivityManager.getMemoryClass()` 比较，不够则直接报 **`E_LOCAL_BUDGET`（0x15；v0.5 由含糊的"E_KDF_RANGE/本地预算错误"改为专码）**，**不得**触发 LMK 杀进程；打包界面在建槽时须显示"该归档需要约 m 的内存才能打开"。**v0.7：参数暂保持，M1 增加 `pakt bench kdf` 目标机实测后标定；不达标时先降参数，不得低于规范下限** |
| 子密钥派生 | HKDF-SHA-256（RFC 5869） | 以均匀随机 DEK 作为 PRK 直接 Expand（规范写明，免实现分歧） |
| Suite 1：砖/槽加密 | XChaCha20-Poly1305（24 B nonce 全零） | 每砖/每槽唯一子密钥；**1.0 默认套件（`suite_id=1`；v0.5 明确此前未写默认值）**；无 AES 硬件加速时首选 |
| Suite 2：砖/槽加密 | **AES-256-GCM（NIST SP 800-38D，12 B nonce 全零）** | 固定为 GCM，不再写"或 GCM-SIV"；有 AES-NI / ARMv8-CE 的设备可由用户显式选择（`suite_id=2`，可选实现）。**v0.7：官方 CLI 默认不得产出 suite 2，仅 `--suite aes` 显式开启并提示兼容性风险** |
| 内容哈希 / 去重 ID | BLAKE3（keyed / derive_key 模式） | 去重 ID 用 DEK 派生密钥 → **抗确认攻击**（攻击者无法验证"某文件是否在档里"） |
| 收件人封装 | X25519（RFC 7748）+ ML-KEM-768（FIPS 203） | 临时 X25519 公钥 32 B + ML-KEM 密文 1088 B；两路共享密钥拼接后 HKDF 合并 |
| 签名 | Ed25519（RFC 8032，64 B）+ ML-DSA-65（FIPS 204，3309 B） | 双签均通过才有效；签名块含公钥与指纹 |
| 硬件密钥 | FIDO2 hmac-secret / TPM 2.0 密封 | M3 前只预留 `slot_kind=5`，作为口令的**同槽附加因子**并入 HKDF ikm |

### 5.3 威胁模型与对策

| # | 攻击场景 | 对策 | 残余风险（如实说明） |
|---|----------|------|---------------------|
| 1 | 离线口令字典/暴力（GPU/ASIC） | Argon2id 内存硬（128 MiB 默认）；32 B 随机盐；可叠加密钥文件/硬件密钥 | 弱口令仍可被磨；量化：128 MiB 让 24 GB 显存 GPU 同时只能跑约 180 路，而 7z 的 2^19 次 SHA-256 几乎零内存、可开数万到百万路——代价被拉开约 3 个数量级以上，但不是无穷大 |
| 2 | 确认攻击（猜某文件是否在档内） | 去重/文件哈希均为 keyed 哈希；全部元数据加密；不暴露明文哈希 | 归档总大小、砖数、砖长度分布可被观察（分桶填充 + 迷雾砖只能削弱） |
| 3 | 头/参数篡改、降级 | 槽参数进 AAD；超块 `[0,240)` 进 `sb_mac`、`[0,272)` 进签名（v0.5，含 `sb_mac` 与 `pad_unit`）；KDF 取值范围强制；未知关键位拒绝 | 密码学层面无 |
| 4 | 砖重排/替换/跨档拼接 | `brick_index`、`stored_len` 入 AAD；`sb_mac` 覆盖超块与三个结构哈希 | 密码学层面无 |
| 5 | 截断、尾部剥离、回滚旧版 | `total_bricks` + `merkle_root` + `generation` + 结构 hash | **整档回滚到旧版（含旧签名/旧口令槽）归档自身无法察觉**，须靠外部单调记录（`verify --expect-root`）；rekey 不撤回旧口令，除非 `--shred-old-slot` 或重写归档 |
| 6 | 元数据泄露（文件名/目录/大小） | 清单整体加密；砖 4 KiB 填充；迷雾砖 | 外层修改时间、物理大小仍可见 |
| 7 | 侧信道 / 实现漏洞 | 只用常量时间成熟库；错误统一；解析器常驻 fuzz；业务代码禁 unsafe | 0day 可能；需外部审计与赏金 |
| 8 | 恶意归档攻击解压端 | §7（路径规范、默认拒绝、两阶段落盘、膨胀配额、KDF 参数上限） | 用户显式 `--allow-*` 绕过属用户责任 |
| 9 | 供应链（假 CLI/后门构建） | 开源、可复现构建、发布物签名；规范与实现分离 | 用户从非官方渠道下载 |
| 10 | 量子对手（先存后解） | 收件人层混合 ML-KEM-768；对称层 256 位留余量 | 口令 KDF 的量子影响有限（Grover 对对称层） |
| 11 | 内存/端点取证 | `zeroize` 及时清零 DEK；可选 `mlock`；可选 TPM/FIDO2 | **端点被控（键盘记录/内存读取）不在防护范围** |
| 12 | 授权用户泄露明文 | 无对策，**不做 DRM** | 非目标 |
| 13 | 位翻转、介质老化 | AEAD 检出 + §4.7 FEC 在无密钥下把密文砖修回；v0.7 起超块另有 512 B 镜像 | 超过 r 块损毁不可恢复；超块主/镜像两份同时损坏仍会整档失效（单份随机损坏可由镜像恢复；恶意重写/回滚靠签名与外部锚定）；**无密钥修复只对抗随机损坏，不提供真实性**（篡改只能解锁后发现） |
| 14 | 恶意归档用超大 KDF 参数拖垮受害者（内存 DoS） | 槽参数硬上限（m ≤ 4 GiB, t ≤ 16, p ≤ 16）；解码器本地预算门槛默认 ≤ 1 GiB（可调），超限报 `E_LOCAL_BUDGET` | 用户自行调高门槛 |
| 15 | 无密钥 FEC 修复被当作"完整性校验"而信任被改写的归档 | 规范与界面明确"FEC 修复 ≠ 验证"；解锁后由 `sb_mac`/逐砖 AEAD 最终定真伪（§4.7 信任边界） | 不持有密钥时无法发现定向篡改 |

### 5.4 非目标 / 明确不防什么

- 不做 DRM：不阻止有密钥的人复制、转发、打印明文。
- **不支持任何 32 位环境（v0.4）**：不提供 32 位构建，不保证 32 位解码器能正确工作；不针对 32 位地址空间做内存裁剪，第三方 32 位移植不合规。
- 不防端点失陷：键盘记录器、屏幕截取、进程内存读取。
- 不承诺"不可检测的隐藏卷"：多槽可实现"不同钥匙看到不同清单"，但取证层容量异常可被发现，**不作为安全承诺**。
- 不宣称"不可破解"：统一口径为"相对于通行格式显著提高离线破解成本"。
- **明文模式不保密也不防恶意篡改**：DEK 为公开常量，`sb_mac` 与砖 AEAD 谁都能重算，只能检出意外损坏。
- 压缩先于加密，在"攻击者可影响归档内容并观察密文长度"的在线预言机场景（CRIME 类）存在长度泄露；本地归档工具风险低。提供 `--isolate` 作为缓解选项（v0.7 隔离三禁）：不同信任域文件单独成帧、不进同一固实组、不共享归档内字典、不做跨域去重；`--isolate` 与 `--dedupe` 同用报 `E_ARG`（避免共享 `chunk_id` 暴露跨域内容相等性）。
- 合规提示：仅使用公开标准算法、不设后门、不自研原语。用于商用密码产品、关键信息基础设施或涉进出口场景时，按《商用密码管理条例》等要求评估，必要时改用经认证的密码模块。

---

## 6. 压缩架构：高压缩率 × 低解压占用

### 6.1 档位与资源契约

| 档位 | 目标场景 | 编解码器 | 默认帧原始大小 | 解码窗口/状态 | 解码峰值内存声明上界 | 单核解码目标 | 体积目标（7z `-mx9` = 1.00） |
|------|----------|----------|----------------|----------------|----------------------|--------------|------------------------------|
| STORE | 已压缩数据、热数据 | 0x00 STORE | 8 MiB | 无 | ≤ 24 MiB | > 2 GB/s | — |
| FAST | 移动端、日常备份 | 0x01 PaktLZ | 4 MiB | 8 MiB 窗口 | ≤ 24 MiB | 500–1000 MB/s | 1.15–1.30 |
| BALANCED（1.0 默认） | 通用归档 | 0x11 XZ-PASSTHRU（1.0 默认；PaktLZ-HC 实测胜出后可替换为 0x02） | 8 MiB | ≤ 32 MiB 字典 | ≤ 64 MiB | 60–120 MB/s | 1.02–1.08 |
| MAX | 冷归档、长期保存 | 0x20 PaktCM（研究档，不进 1.0） | 8–16 MiB | 模型表 64–448 MiB | ≤ 512 MiB | 3–20 MB/s | 0.85–0.98（目标） |

> v0.7：BALANCED 1.0 默认使用 0x11 XZ-PASSTHRU（32 MiB 字典）；若实测达不到 1.02–1.08×7z，则如实记录并微调目标/参数，不阻塞 M1；PaktLZ-HC 编码器可选，实测同时胜出体积与吞吐后再切换默认。**内存预算可行性**：32 MiB 字典 + 8 MiB 帧输出 + 密文输入（XZ 对不可压帧约 8–9 MiB）+ 解码工作集能否压进 64 MiB 必须在 M1 实测；若实测超出，则把默认 XZ 字典降到 16 MiB 或按实测值调整 BALANCED 声明上界（只调档位参数与声明值，不改字节格式）。

> 速度/体积是**待实测校准的瞄准值**，不是实测结论。所有档位都满足规范硬上限 `max_frame_raw ≤ 16 MiB`、非 PARITY 砖 `stored_len ≤ 20 MiB`（16 MiB 原始 + 帧头 + 4 KiB 取整 + 16 B 标签 < 20 MiB，自洽）。解码峰值内存写入超块 `max_decoder_mem_kib`，合规实现不得超。

### 6.2 过滤器（按内容自动检测、写入帧头、可逆）

| ID | 名称 | 参数（filter_param） | 用途 |
|----|------|----------------------|------|
| 0x00 | NONE | 0 | 无 |
| 0x01 | DELTA | log2(stride) ∈ {0,1,2,3} → stride 1/2/4/8 | 步长差分：PCM/传感器/数值表 |
| 0x02 | SHUFFLE | log2(width) ∈ {1,2,3,4} → 2/4/8/16 字节 | 按元素宽拆字节平面：数值数组、浮点 |
| 0x10 | BCJ-X86 | 0 | x86 相对地址重写 |
| 0x11 | BCJ-ARM64 | 0 | ARM64 分支地址重写 |
| 0x12 | BCJ-RISCV | 0 | RISC-V（可选） |
| 0xE0–0xFE | 实验/私有 | — | 不得用于长期归档 |

过滤器链长度 ≤ 8，按序应用、解码逆序还原；参数随帧头显式存储；规范为每个过滤器附伪代码与测试向量（M2 交付）。**必选过滤器集（v0.5 新增，此前完全未定义）** = {NONE, DELTA, SHUFFLE, BCJ-X86, BCJ-ARM64}，凡合规解码器必须实现；BCJ-RISCV 可选；遇到未实现且不在必选集的过滤器 → `E_FRAME`。

### 6.3 编解码器注册表

| ID | 名称 | 状态 | 说明 |
|----|------|------|------|
| 0x00 | STORE | **必选解码** | 原样存放 |
| 0x01 | PaktLZ | **必选解码**（M2 交付） | LZ77 + rANS 熵编码（阶 0/1），解码状态小、可 SIMD 化 |
| 0x02 | PaktLZ-HC | **必选解码**（解码同 0x01；编码器可选，不作为 1.0 默认）——v0.5 补入必选解码集；v0.7 起 BALANCED 1.0 默认改为 0x11 XZ-PASSTHRU，本 codec 仅实测双胜后才允许替换默认 | 更大搜索深度/更优解析（编码慢、解码同 0x01） |
| 0x10 | ZSTD-PASSTHRU | **必选解码**（1.0 起；MVP 即可用） | zstd 帧（RFC 8878）字节作为不透明载荷 |
| 0x11 | XZ-PASSTHRU | **必选解码**（1.0 起；M1 即可用） | 单流 XZ 容器（仅 LZMA2 filter；禁多流串联/非 LZMA2 filter）作为不透明载荷；`codec_params` 必须为空 |
| 0x20 | PaktCM | 研究档（M5） | 上下文混合：多阶上下文模型 + 匹配模型 + logistic 混合器 + 算术编码 |
| 0xE0–0xFE | 实验/私有 | 非公开 | 工具默认拒绝解压，不建议长期归档 |
| 0xFF | 保留 | — | — |

**0x11 XZ-PASSTHRU 的字节级定义（v0.7 冻结）**：`body` 必须是一个完整的**单流 XZ 容器**（XZ Header + 恰好 1 个 Block + XZ Index + XZ Footer；仅允许 LZMA2 filter；禁止多流串联、禁止非 LZMA2 过滤器；`body_len` 必须恰好等于该容器字节数，XZ Footer 之后不得有尾部填充或多余字节；`raw_len` 必须等于解压输出字节数）。`codec_params` 为空（`param_count=0`），不得引用归档内字典。XZ check 类型按 XZ 规范标准值处理（官方编码器默认 CRC64，即 `check_id=0x04`；完整性最终由外层 AEAD 保证）。解码器在分配内存前必须解析 XZ Block Header 的 LZMA2 filter properties 得到字典大小（字典大小不在 Stream Header 里；Stream Header 仅魔数/流标志/CRC32）并校验 `dict_size + 解码工作集 ≤ max_decoder_mem_kib` 与本地预算，超限报 `E_LOCAL_BUDGET`；非单流/非 LZMA2/截断/校验失败报 `E_CODEC`，输出长度不等于 `raw_len` 或尾部多余填充报 `E_RAW_LEN`。

**注册表的意义**：格式先落地，算法持续比赛。**1.0 必选解码集（v0.7 修订）= {STORE(0x00), PaktLZ(0x01), PaktLZ-HC(0x02，解码器与 0x01 同一实现), ZSTD-PASSTHRU(0x10), XZ-PASSTHRU(0x11)}**；其余（0x20 PaktCM、0xE0–0xFE）为可选/研究档。**BALANCED 1.0 默认用 0x11 XZ-PASSTHRU**（M1 起即可用）；PaktLZ-HC（0x02）仍为必选解码，但编码器可选：只有在固定语料上实测体积与解码吞吐均优于 XZ 后才允许切换 BALANCED 默认并记录在 META 策略（复核）。编码器默认只允许在必选集内做竞争编码；要写可选/实验 codec 必须显式开关（如 `--allow-codec 0x20`）并把实际使用的 codec 集合记录进 META 策略（复核）。

### 6.4 提升压缩率的组合拳

1. **帧级竞争编码**：编码器在档位允许的候选编解码器里对每帧试压（小帧全试，大帧按样本预估后复验），选体积最小者写入帧头。成本只在编码端。**确定性规则（v0.5 补）**：候选体积相同取 `codec_id` 较小者、再取过滤器链字典序较小者，保证同一输入在给定档位参数下产出字节可复现（可回归测试）。
2. **归档内字典（v0.7：1.0 默认关，显式开启）**：针对小文件训练一份字典（zstd 字典思路），作为加密砖存一次、各帧引用。**默认不训练**；仅 `--dict auto` 显式开启且输入可 seek 时生效。触发条件：≥ 64 个小文件（单个 ≤ 1 MiB）、这些小文件总原始大小 ≥ 1 MiB、且占清单条目 ≥ 30%；不满足静默回退无字典并输出一行说明。管道/流式输入禁用（或使用调用方提供的现成字典）。编码器内部字典上限建议 ≤ 512 KiB（规范硬上限仍是单砖 ≤ 16 MiB）。**`--isolate` 时禁用共享归档内字典。**
3. **固实组（按帧切分，无帧内重启点）**：多个小文件按路径排序拼成逻辑流，**按帧边界（≤ `max_frame_raw`）切帧**，组内各帧共享同一个归档内字典。体积收益与 7z 固实接近；随机访问代价被锁定为"最多解 1 帧"。v0.1 的"帧内每 1 MiB 重启点"要求编解码器支持帧中断点，实际做不到，已删除。
4. **内容定义去重（v0.7：1.0 默认关，显式开启）**：原始流先 **FastCDC 分块（min 8 KiB / avg 32 KiB / max 128 KiB），块不跨帧**，相同块只存一份，块 ID = `BLAKE3_keyed(HKDF(DEK,"pakt/chunk-id/v1"), 块明文)`；只在单归档内去重（跨归档不做）。1.0 默认关闭，仅显式 `--dedupe`（M3）开启；启用去重时建议关闭固实组；**`--isolate` 与 `--dedupe` 不得同用（报 `E_ARG`）**。
5. **流式预变换**：DELTA/SHUFFLE/BCJ 在压缩之前执行，等于喂给熵编码器更干净的数据（二进制/数值数据常见 5–30% 收益）。

### 6.5 "低解压占用"的三个机制

- **有界**：解码一帧的状态 = 窗口/字典/模型表（帧头与清单声明）+ 帧输入/输出缓冲（≤ 20 MiB / ≤ 16 MiB），与归档是 1 GB 还是 1 TB 无关。
- **可预知（资源契约精确定义）**：`max_decoder_mem_kib` = 实现解码**任意单个非 PARITY 砖**所需峰值工作内存上界，包含：密文输入缓冲、帧输出缓冲、窗口/字典/模型表与工作集；**不含**解锁 KDF 内存（由 KeySlot 的 `m/t/p` 单独给出，解锁前即可读）与清单解析（另定预算：≤ 清单原始字节 + 48 B × 条目数）与落盘缓冲。嵌入端可先按此值拒绝（超限 → `E_LOCAL_BUDGET`）。**解锁前读到的是未认证提示**；解锁并通过 `sb_mac` 后必须复核清单 META 中的复核值（`pad_unit`、`max_decoder_mem_kib`）等于超块同名字段，不一致立即终止（`E_FORMAT`）。
- **可并行且可控**：砖彼此独立，N 个线程各持一帧；并发队列长度 = 内存预算 ÷ 单帧峰值，而不是无脑开满线程。**并发读（v0.3）**：源文件一律用**位置读** `read_at(offset, buf)`（Unix `pread`、Windows `seek_read`/OVERLAPPED、Android 对 `ParcelFileDescriptor` 的 fd 用 `pread`），不使用共享 seek 游标——这是多线程随机访问砖而不加全局锁的前提，也是"核心 I/O 无关"的接口基础（§10）。

### 6.6 并行与流式

- **编码**：单遍，文件流 → 攒帧 → 压缩 → 加密 → 追加砖区 → 目录 → FEC 表 → 槽区 → 签名 → 超块；超块最后写，支持不可寻址输出（管道）。
- **解码**：随机访问读取器按 `EXTENTS` 得砖号 → `BrickDirectory[砖号]` 一次位置读（`read_at`，v0.3）得偏移 → 只读该砖；并行预取相邻砖（线程与队列由宿主注入，核心只按内存预算发令牌）；`pakt extract` 默认流式带背压。
- **"边下边解"/前导超块**：留作 1.x 扩展议题（§15），v1 只定义尾置超块。

---

## 7. 解压端安全（对恶意归档的防御）

**原则：解析即验证，任何字段先校验边界再分配；默认拒绝一切越权条目。**

1. **结构校验**：magic/尾 magic/版本/套件；未知关键 flag、未知安全相关 codec、非规范编码（非最短 varint、保留字节非 0、表项重复/无序）→ 拒绝并给出明确错误码。
2. **KDF 参数门槛**：执行 KDF 前检查槽参数在规范范围（m ∈ [64 MiB, 4 GiB]、t ∈ [2,16]、p ∈ [1,16]）且不超本地内存预算（默认 ≤ 1 GiB，可调）——同时防"降级成弱 KDF"和"用 4 GiB 参数把受害者拖垮"。
3. **路径规范化（v0.5 改写）**：解码端在任何 `name_policy` 下都拒绝绝对路径、`..`、空段、NUL、反斜杠、盘符（`C:`）、NTFS 备用数据流冒号、Windows 保留设备名、结尾空格与点、控制字符、非法 UTF-8；路径 ≤ 4096 B、单段 ≤ 255 B、深度 ≤ 256。**大小写/Unicode 归一化冲突不再"一律拒绝"**：`name_policy=1`（默认，可移植档）在打包端即禁止，归档中出现即 `E_PATH`；`name_policy=0`（宽松档）由解码端按目标文件系统是否大小写敏感决定（规则见 §7.1 分工）。**`name_policy=1` 的归档在 Windows/Linux/Android 解码器原样落盘、无需改名**；`name_policy=0` 在 Windows 默认拒绝（`E_PATH`），可选 `--on-unsafe-name=skip|rename`。**v0.7 官方打包器默认只产出 `name_policy=1`；`name_policy=0` 仅显式 `--loose-names` 时启用，帮助文案标注"不承诺跨平台、Windows 默认拒绝解压"；解码器仍必须支持 0。**完整规则见 §7.1。
4. **类型白名单**：只允许普通文件与目录；符号链接、硬链接、设备、FIFO 默认拒绝；`--allow-links` 时目标仍须留在解压目录内。
5. **权限掩码**：丢弃 setuid/setgid/sticky 位；权限位按 umask 与平台策略收敛。
6. **膨胀配额（反解压炸弹）**：每帧输出必须恰好 `raw_len`；总解压大小、单文件大小、总条目数、最大膨胀比（默认 > 200:1 且 > 256 MiB 时暂停并要求确认）四重开关。
7. **两阶段落盘（v0.3 按平台分工）**：核心只负责"把验证通过的字节交给 Sink"，提交动作由平台绑定层按 §7.3 执行：Windows / Linux = 同目录随机名临时文件 → 整砖 AEAD 验证通过 → 原子改名到目标名；Android = 应用私有缓存暂存并验证 → 复制到 SAF / MediaStore 目标（详见 §7.3），失败自动清理。
8. **内存安全**：核心解析/解码 crate 业务代码 `#![forbid(unsafe_code)]`；checked 算术；长度先与剩余字节比对；无递归嵌套；表项总数硬上限。
9. **秘密生命周期**：DEK 用 `zeroize` 在关闭时清零；支持 `mlock`；不写日志/不进 core dump（可选 `prctl PR_SET_DUMPABLE=0`）。
10. **不自动执行**：CLI 永不执行归档内文件；无任何自动执行或预览脚本路径（v0.4 起不支持浏览器 WASM 预览）。

### 7.1 名称策略 `name_policy`（v0.3 新增，三平台可移植档）

`name_policy=1`（可移植档，**打包默认**）在编码端强制以下规则，不满足则 `pack` 直接报错（`E_PATH`，列出违规条目），不"自动改名"：

- 编码：路径为合法 UTF-8；**拒绝非 UTF-8 文件名与 Windows 未配对代理项**（Linux 文件名是任意字节，遇到非 UTF-8 必须在打包时报错，不允许替换字符）。
- 组件长度：1..=255 B；不得为 `.` / `..`；不得以空格或 `.` 结尾。
- 字符集：禁止控制字符（U+0000–U+001F、U+007F）与 Windows 非法字符 `< > : " / \ | ? *`（`/` 仅作分隔符，段内不得出现）。
- Windows 保留设备名：`CON` `PRN` `AUX` `NUL` `COM1`–`COM9` `LPT1`–`LPT9`（不区分大小写；带扩展名同禁，如 `CON.txt`；亦含 `CONIN$` `CONOUT$` 与上标数字变体 `COM¹²³`/`LPT¹²³`）。
- 归一化：每个组件做 **NFC**；整棵目录树按 **NFC 后的 Unicode 大小写折叠**去重——任何两条路径碰撞（如 `A.txt` 与 `a.txt`、目录 `Dir` 与文件 `dir`、文件与目录同名冲突）拒绝打包。
- 全路径 ≤ 4096 B、深度 ≤ 256。

**解码端行为**：`name_policy=1` 的归档在 Windows / Linux / Android 上原样解出、无需改名（三平台兼容的规范保证）；`name_policy=0`（宽松档）的归档在 Linux/Android 内部存储可解（可含仅大小写差别的并存名），在 Windows 解码器默认拒绝（`E_PATH`），可选 `--on-unsafe-name=skip|rename`（rename 使用确定性后缀 `~<n>`）——宽松档不承诺跨平台。

**运行时路径安全检查与 `name_policy` 的分工（v0.5 改写，解决"任何 name_policy 下都拒绝大小写/归一化冲突"与"宽松档在 Linux 可解"的矛盾）**：

- **所有平台、所有 `name_policy` 一律拒绝**（`E_PATH`）：绝对路径、`..` 组件、空组件、NUL、`\`、盘符（如 `C:`）、ADS 冒号、Windows 保留设备名、组件尾随空格或点、控制字符、非法 UTF-8。
- **`name_policy=1`**：归档中出现大小写折叠/NFC 碰撞或任何违反 §7.1 规则的路径 → 作为**格式错误** `E_PATH` 拒绝（打包端本不应产出）。
- **`name_policy=0`**：不因"大小写/归一化碰撞"本身拒绝，而按**目标文件系统语义**判断——大小写敏感的 Linux 内部存储允许并存；大小写不敏感或不确定的目标（Windows、FAT/exFAT、SAF provider 保守按不敏感处理）检测到碰撞才 `E_PATH` 拒绝，或用 `--on-unsafe-name=skip|rename` 处理。

### 7.2 三平台元数据映射表（v0.3 新增）

| 元数据 | Windows | Linux | Android |
|--------|---------|-------|---------|
| `mode` | 只映射只读位（无 `0o200` → 只读属性），其余忽略 | `mode & 0o777` 再 `& ~umask`；强制清 setuid/setgid/sticky | 应用私有目录 best-effort `chmod`；外置存储 / SAF 目标权限位无效，忽略不报错 |
| `mtime` | NTFS/ReFS 100 ns；FAT32 2 s；exFAT 10 ms | ext4/xfs/btrfs 1 ns；FAT 外接盘按 FS 精度 | 内部存储 ns；外置 SD 卡（FAT32 2 s / exFAT 10 ms）按 FS 精度；SAF 交给 provider |
| 缺省值 | 无 mode 字段的条目：文件 `0o644`、目录 `0o755` | 同左 | 同左（仅内部存储生效） |
| 长路径 | 一律经 `\\?\`（verbatim）路径提交，支持 >260 字符；前提是路径已通过 §7.1 规范化（verbatim 路径不做 `.`/`..` 归一化） | 无额外限制（4096 B 上限内） | 由 SAF provider 决定（单段 ≤255 B 已挡住绝大多数问题） |
| 大小写 | NTFS 默认不敏感（可按目录启用敏感标志） | ext4/xfs 敏感；casefold 目录不敏感 | 内部存储敏感；外置卡 / FUSE 层常不敏感 |
| 目录时间戳 | 解压结束后回设（自底向上） | 同左 | 同左 |
| 符号链接 / 硬链接 / 设备 | 默认拒绝；`--allow-links` 仅 Linux 支持 | 同左 | 不支持（拒绝） |
| 属主 / ACL / xattr | 属主与 ACL 不存、不映射；xattr 默认不存（仅当打包启用可选 XATTR 节时才存，且不保证跨平台映射） | 属主与 ACL 不存、不映射；xattr 同左（可选 XATTR 节，默认关） | 同左 |

**一致性口径**：同一归档在三平台解出的**文件内容字节必须完全一致**；元数据按上表映射后逐项断言。白名单之外的任何差异都算 bug。mtime / mode 设置失败（如 FAT32 精度截断、SAF 目标拒绝）为**非致命告警**。

### 7.3 落盘提交策略（v0.3 新增）

核心库不碰路径，只把验证通过的字节交给平台绑定的 `Sink`；提交动作由绑定层执行：

| 平台 | 目标 | 提交方式 | 说明 / 回退 |
|------|------|----------|-------------|
| Windows | 任意可写路径 | 同目录随机名临时文件（`~pakt_<rand>.tmp`）→ 整砖 AEAD 验证通过 → `MoveFileExW(REPLACE_EXISTING)` 原子替换（`std::fs::rename` 已具替换语义） | 目标为已有只读文件时按普通错误返回；路径统一加 `\\?\` verbatim 前缀（路径已过 §7.1 规范化，不含 `.`/`..`）即可超过 260 字符；若进程/系统禁用长路径且长度 ≤ 260 则退回普通路径（v0.5 改写原"不含 `\\?\` 的长路径自动退化为普通路径"的费解表述） |
| Linux | 任意可写路径 | 同目录临时文件（或 `O_TMPFILE`）→ 验证 → `rename(2)` 原子替换 | 跨文件系统不适用（临时文件必须在目标同目录） |
| Android·私有目录 | `getFilesDir()` / `getExternalFilesDir()` | 同 Linux 语义 | 最直接路径 |
| Android·SAF 树 | `DocumentFile` 树 / `ContentResolver` | ① 先写应用缓存临时文件（`getCacheDir()`）并完成全量 AEAD 验证 ② 通过 `openOutputStream` 复制到目标文档 ③ 若 provider 支持则先写 `*.pakt-part` 文档再 `DocumentsContract.renameDocument` 原子改名；不支持则直接覆盖写并在失败时删除半成品 | SAF 无跨文档原子替换保证；复制中断会留下半截文件 → 重试前清理 |
| Android·源不可寻址 | `ContentProvider` 流不支持 `lseek` | 绑定层把整个 `.pakt` 复制到 cache 文件后再交核心；需预留 ≈ 归档大小的缓存并提示用户 | 可寻址判定：`openFileDescriptor` 的 fd 上 `lseek(fd, 0, SEEK_END)` 成功即用 `pread`；否则走缓存复制 |

**"边下边解"的说明**：尾置超块决定了随机访问需要先拿到文件尾部；对于不可寻址的下载流，Android 绑定同样先落缓存再解（1.0 不做流式前导超块）。

---

## 8. 创新点清单：大胆，但每一个都有成熟构件托底

| 创新点 | 做法 | 依赖的成熟构件 | 难度 | 风险与降级方案 |
|--------|------|----------------|------|----------------|
| 资源契约头 | 超块声明解码内存/最大帧/填充单位（受 `sb_mac` 保护） | 纯字段设计 | 低 | 复用超块固定字段（偏移 36/108/112/116 等），零额外块，不占保留区 |
| 每砖唯一子密钥（nonce 恒零） | HKDF 按砖号派生子密钥 + 不变量"砖号不复用" | HKDF、XChaCha20-Poly1305 | 低 | 标准做法（per-message key 派生） |
| 换密不重写 | DEK 随机 + KeySlot 重包裹 | 信封加密（age/VeraCrypt 同思路） | 低 | 旧槽滞留文件中，回滚可复用旧口令 → `--shred-old-slot` 或重写归档 |
| 抗确认去重 | keyed BLAKE3 作块 ID | FastCDC、BLAKE3 keyed | 中 | 失去跨档去重（取舍，非缺陷） |
| 帧级竞争编码 | 编码端试压选最小 | 已有编解码器 | 中 | 编码慢 1.5–2 倍，解码 0 开销 |
| 无密钥可修损 | FEC 条带对密文做 RS；结构表放明文区 | RS(GF(256))（PAR2 思路） | 中 | 冗余 5–15% 体积，可关；只对抗随机损坏、**不提供真实性**（无钥者不能验 `parity_mac`，§4.7） |
| 追加式快照 | 超块链 + 旧砖引用 + 同砖号不可复用 | 日志结构/Parquet 尾元数据思路 | 中 | 文件只增不减，需 GC 工具 |
| 混合后量子收件人 | 临时 X25519 + ML-KEM-768 双路合并 | FIPS 203、RustCrypto/libcrux | 中 | 每槽密文 +约 1.1 KiB，无关紧要 |
| 迷雾砖 / 分桶填充 | 与普通砖同构的随机内容砖 + 4 KiB 填充 | 无 | 低 | 体积膨胀可选（0–20%） |
| 双算法签名 | Ed25519 + ML-DSA-65 均验 | FIPS 204、RFC 8032 | 低 | 签名块 5405 B（约 5.3 KiB） |
| 诚实错误接口 | 口令错/槽被篡改统一错误码 | 无 | 低 | 排障略差（debug 模式另行提示） |
| 可移植名称档 `name_policy=1`（v0.3） | 打包端强制 NFC、Windows 非法字符/保留名、大小写碰撞检查 | Unicode NFC、大小写折叠 | 低 | 极端文件名需打包端改名，属取舍 |
| 三平台一套核心（v0.3） | `pakt-core` 位置读 + Sink，Windows/Linux/Android 共用 | Rust 交叉编译、JNI | 中 | Android SAF 走缓存提交（§7.3） |
| 仅 64 位硬约束（v0.4） | 32 位 target 编译期拒绝；规范要求 64 位偏移与 ≥ 4 GiB 地址空间 | Rust `compile_error!` / `cfg(target_pointer_width)` 守卫 | 低 | 无 32 位版本；不支持 wasm32 |

**为什么"一定能够实现"**：没有任何一项需要新密码学、新数学或未经验证的理论；全部是成熟组件在新容器格式里的重新组合。真正的新研发只有两件事：PaktLZ（标准的 LZ77 + rANS 实现）和 PaktCM（可选、可砍）。这也是把路线图分成"容器优先、算法其次"的原因。

---

## 9. 性能与容量目标（KPI）

**基准语料**（公开、可复现、固定版本号记录）：

- Silesia 语料库（约 202 MiB / 212 MB，混合类型，压缩领域事实标准）
- Canterbury 语料库（小规模综合）
- enwik8（100 MB 维基文本，测试 CM/大字典收益）
- 自建 dev 语料：①源码树（Rust + node_modules）②Linux 可执行文件集合 ③10 万个小文件（平均 4 KiB）④已压缩文件（jpg/mp4，验证 STORE 判定）⑤SQLite 数据库快照（多版本，测去重）

| 指标 | 目标 | 测量方法 |
|------|------|----------|
| 压缩体积（分档、分语料） | 见 §6.1 表 | 对比 `7z -mx9`、`zstd -19 --long`、`xz -9e` |
| 单核解码吞吐 | 见 §6.1 表 | criterion。**三平台基准机（v0.3）**：① Linux x86-64（i5-10400 级 / 8 GiB / Linux 6.x，基准主平台）② Windows 11 同硬件 ③ Android 中端机（arm64-v8a，如骁龙 7 系 / 8 GiB）——T1 指标以 Linux 为准，Windows 偏差 >10% 视为问题，Android 只记录不设门禁 |
| Android 解锁耗时 | Android 档（64 MiB / t=3 / p=2）中端机 ≤ 2 s；桌面档（128 MiB）在中端机 ≤ 4 s | instrumented benchmark，记录 P50/P95 |
| Windows 长路径 / 保留名回归 | 0 失败 | 自动化用例：>260 字符路径、`NUL`/`CON.txt`、结尾点/空格、ADS 冒号、大小写碰撞均在 pack 端拒绝（§7.1） |
| 解码峰值内存 | ≤ 超块声明值 | `/usr/bin/time -v` 最大 RSS + heaptrack 交叉验证 |
| 随机读延迟 | 10 GiB 归档解出单文件 P50 < 100 ms（FAST/BALANCED） | 计时 `pakt extract one` 到落盘 |
| 清单解析 | 100 万条目 < 1 s、内存 < 200 MiB（不计入 `max_decoder_mem_kib`） | 合成大清单 |
| CI 门禁 | 体积回归 > 3% 或吞吐回归 > 5% 报警 | 每次 PR 跑基准子集 |

---

## 10. 参考实现架构（Rust）

```
workspace/
├─ crates/pakt-spec         # no_std：常量、varint、超块/目录/FEC 表/密钥槽/砖头/帧头 规范编解码与校验
├─ crates/pakt-crypto       # Argon2id、HKDF、XChaCha20-Poly1305、AES-GCM、BLAKE3、
│                          #   X25519+ML-KEM 封装、Ed25519+ML-DSA 签名、zeroize 封装
├─ crates/pakt-filters      # NONE / DELTA / SHUFFLE / BCJ-*
├─ crates/pakt-codec        # Codec trait + STORE + PaktLZ(-HC) + PaktCM + zstd/lzma2 透传
├─ crates/pakt-core         # Encoder / Decoder / Verify / Repair —— **I/O 无关**（v0.3）：
│                          #   输入 trait BrickSource { read_at(u64, &mut [u8]) }；输出 trait Sink；
│                          #   并发调度、内存预算、配额、FEC 条带编解码；不依赖 std::fs / 线程池
├─ crates/pakt-host         # 平台宿主胶水：posix / windows 子模块——文件位置读、临时文件 + 原子改名（§7.3）
├─ crates/pakt-cli          # clap：pack / extract / list / inspect / verify / repair / rekey / keygen / bench（std）
├─ crates/pakt-capi         # C ABI，供 .NET / Python / Go / 桌面 GUI 集成
├─ crates/pakt-jni          # (1.0 必做) Android JNI 薄层 → AAR；SAF 流判定与缓存回退、fd pread、Sink
├─ （不设 pakt-wasm：v0.4 起不支持 wasm32 —— 32 位地址空间不在支持范围）
├─ crates/pakt-fuse         # (可选) Linux 只读挂载，按需解压
├─ crates/pakt-conformance  # 黄金向量、跨实现测试集、规范附录样本
└─ crates/pakt-fuzz         # cargo-fuzz：超块/目录/密钥槽/清单/FEC 表解析器 + 完整解压管线
```

**核心 trait 草图**：

```rust
pub trait Codec {
    fn id() -> u8;
    fn compress(&self, raw: &[u8], params: &mut Vec<u64>) -> Result<Vec<u8>>;
    /// 解码必须恰好产出 raw_len 字节；不得超过内存预算
    fn decompress(&self, body: &[u8], raw_len: usize, params: &[u64],
                  budget: &mut MemoryBudget) -> Result<Vec<u8>>;
}
pub trait Filter {
    fn id() -> u8;
    fn apply(&self, buf: &mut Vec<u8>, param: u8) -> Result<()>;
    fn undo(&self, buf: &mut Vec<u8>, param: u8) -> Result<()>;
}
/// v0.3：核心的 I/O 抽象——位置读必须线程安全（&self），不做共享游标
pub trait BrickSource: Sync {
    fn len(&self) -> u64;
    /// 任意偏移、任意长度的并发安全读；Unix pread / Windows seek_read / Android fd pread
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;
}
/// v0.3：输出落点由平台绑定实现（Windows/Linux 临时文件 + 原子改名；Android 缓存暂存 + SAF 复制）
pub trait Sink {
    fn write(&mut self, buf: &[u8]) -> Result<()>;
    fn commit(self: Box<Self>) -> Result<()>;   // 验证通过后才会调用
    fn abort(self: Box<Self>);                  // 任一砖失败时清理临时文件
}
```

**三平台绑定形态（v0.3）**：`pakt-cli`（Windows/Linux，std 文件 + §7.3 提交）→ 同目录临时文件 + 原子改名；`pakt-capi` 给桌面 GUI/脚本；`pakt-jni`（Android，1.0 必做）→ Kotlin/Java AAR：接收 `ParcelFileDescriptor`（`lseek` 探测是否可寻址，否则先拷到 `getCacheDir()`）→ `BrickSource` 实现用 fd `pread`；解压输出走 `Sink` 两实现：私有目录直接写、SAF 走缓存暂存后复制。macOS/iOS/鸿蒙绑定不列入 1.0，但 `pakt-core` 的抽象保证其可以后加。

**CLI 形态（拟定，v0.2 修订）**：

```
pakt pack    -o backup.pakt --tier balanced --password-env PAKT_PASS ./dir
pakt pack    -o dist.pakt   --recipient pakt1...          # 混合公钥收件人（bech32），可多个
pakt pack    -o plain.pakt  --plaintext ./dir            # 必须显式；无机密性（§5.4）
pakt extract backup.pakt -C ./out --threads 4
pakt list    backup.pakt [--generation N] --json         # list 需要密钥
pakt inspect backup.pakt --header                        # 无需密钥：超块/资源契约（未认证提示）
pakt verify  backup.pakt [--expect-root <hex>]           # sb_mac + 结构 hash + Merkle + 每砖 AEAD
pakt repair  backup.pakt [--fec k=16,r=2]                # FEC 无密钥修复；有密钥时修完再验 AEAD
pakt rekey   backup.pakt --add-slot ... [--shred-old-slot]
pakt keygen  --secret-out recipient.key [--public-out recipient.pub]  # PAKTKEY1 私钥 + pakt1… 公钥（M2）
pakt pack    -o out.pakt [--isolate] [--dict auto] [--dedupe] [--loose-names] [--suite aes] ...
```

- `--isolate` 与 `--dedupe` 互斥（`E_ARG`）；`--loose-names` 默认关；`--suite aes` 默认关；`--dict auto` 与 `--dedupe` 默认关（见 §6.4）。
- `pakt keygen` 与收件人槽 kind=4 的完整解封路径排在 **M2**（v0.7），不进入 M0/M1 关键路径。

**密码学依赖**：`argon2`、`chacha20poly1305`、`aes-gcm`、`hkdf`、`blake3`、`x25519-dalek`、`ml-kem`、`ed25519-dalek`、`ml-dsa`、`zeroize`（或 libcrux / aws-lc-rs 等已审计实现）。**不写一行自研密码代码。**

**压缩依赖（v0.7）**：ZSTD-PASSTHRU 用 `zstd`（C 绑定）并精确 pin 版本；XZ-PASSTHRU 优先用活跃维护的纯 Rust `lzma-rust2`（若其单流 XZ 容器接口满足本规范），否则先用 liblzma 绑定并通过统一 `Codec` trait 隔离，后续可替换。所有依赖版本写入 `Cargo.lock`，CI 跑 `cargo-deny` 与 `cargo-audit`。

**工程质量门禁**：
- 业务代码 `#![forbid(unsafe_code)]`；`cargo-deny` 许可证与漏洞检查。
- 每个解析器入口有 fuzz target；合并前 10^7 次变异无崩溃/无 panic/无超配。
- proptest：`decode(encode(x)) == x`、篡改任意 1 字节必被检出、§4.9 不变量逐条有测试（尤其"砖号不复用"）。
- 黄金向量（超块含 `sb_mac`、目录、FEC 表、密钥槽、砖、清单）由规范附录固化；改任何字节语义必须升 `format_version`。
- **三平台 CI 矩阵（v0.3）**：`ubuntu-latest`（x86_64 + musl 静态构建）与 `windows-latest` 跑全套向量与验收测试（§13）；Android 用 `cargo-ndk` / NDK r28+ 构建 `arm64-v8a`，以 instrumented test 在 API 26 与 API 35（16 KB 页镜像）模拟器上跑私有目录与 SAF 两条路径；CI 校验 `.so` 的 ELF `LOAD` 段 `p_align = 0x4000`（16 KB）。
- **发布物与分发（v0.3，v0.7 调整）**：Linux 发布 musl 静态 x86_64/aarch64 二进制；Windows 发布 x64 与 **ARM64**（交叉编译 + 冒烟）构建，附 SHA-256；Authenticode 证书就绪时再加签名，不阻塞 1.0；Android 发布 AAR + 示例 App（调试签名；Google Play/国内商店上架延后到 1.0 后）；发布物附 SHA-256 与 GPG 签名（如可用）。

**许可与供应链（v0.7 定案）**：规范文本（`docs/spec-pakt-1.md` 与本规划文档）采用 **CC-BY-4.0**；参考实现代码（`crates/`、`tools/`）采用 **MIT OR Apache-2.0** 双许可。仓库根目录放 `LICENSE-CC-BY-4.0`、`LICENSE-MIT`、`LICENSE-APACHE`、`NOTICE`；CI 固定跑 `cargo-deny`（许可证/公告）与 `cargo-audit`（RUSTSEC）；测试语料只用公开许可或自建，不引入来源不明语料。

---

## 11. 路线图与里程碑（单位：人周，单人）

| 里程碑 | 周期 | 交付内容 | 退出标准 |
|--------|------|----------|----------|
| **M0 规格骨架 + 密码层** | 3 | §4–§5 草案冻结（含 `name_policy`、目录、`sb_mac`、超块主/镜像、FEC 表结构、签名块）；`pakt-spec`（含 `name_policy` 校验纯函数、超块双副本解析）、`pakt-crypto`；单砖 STORE 读写 CLI；黄金向量 v0（含镜像超块与名称策略向量 V0.13） | 往返测试、篡改检测与镜像恢复（T30）全绿；向量能被独立 Python 小脚本复现 |
| **M1 可用归档 MVP** | 5 | 清单/索引（多砖清单）、BrickDirectory 随机访问、多帧、单遍编码、`pack/extract/list/verify/inspect`、**ZSTD-PASSTHRU(0x10) 与 XZ-PASSTHRU(0x11) 单流校验/字典上限**、`--loose-names`、`pakt bench kdf`、**`BrickSource::read_at` 位置读 + `pakt-host`（posix/windows）**、§7.1 可移植名称档默认开启、§7.2 映射、Windows 长路径/保留名/大小写回归、fuzz 骨架、基准脚本、**Windows + Linux CI 矩阵** | 安全归档 10 GiB 混合语料；§13 T1–T10、T16、T19、T31 全拦截；随机读 <100 ms（经目录 O(1) 定位）；Windows 与 Linux 提取一致性断言通过；XZ 单流与超限拒绝已验证 |
| **M2 压缩竞争力 + 收件人路径** | 6 | PaktLZ(0x01) + 过滤器 + 帧级竞争编码 + 归档内字典（`--dict auto`）+ 固实组(按帧切分) + 多线程（基于 `read_at`，无全局锁）；**`pakt keygen`（`PAKTKEY1`）+ slot_kind=4 收件人槽解封与黄金向量（T32）**；PaktLZ-HC 编码器可选 | 达成 §6.1 FAST 目标；BALANCED 默认 XZ 不退化（仅当 PaktLZ-HC 实测双胜才切换）；收件人往返与错误私钥拒绝通过；内存不超声明 |
| **M3 安全与高级特性** | 6 | FEC 修复（默认关，k=16/r=2）、双算法签名、rekey（含 `--shred-old-slot`）、Shamir、增量快照+去重（默认关，`--dedupe` 显式；`--isolate` 下禁用）、迷雾砖、硬件密钥槽(kind=5)；**Android `pakt-jni` 原型（可寻址 fd + 私有目录，双落点验证后定默认 UI）** | §13 全矩阵（含 T29）通过；自查清单无高危开放项 |
| **α 公开评审** | — | α 版 + 规范公开 + 第二实现验证；**Android AAR（私有目录 + SAF 两条路径）** | 独立 Python reader 能读 α 归档，发现歧义即修规范；Android 模拟器两条路径通过 |
| **M5 PaktCM（并行可选）** | 8 | CM 编解码器 crate + 基准 | Silesia/enwik8 上 ≤ 0.95×LZMA2 且内存 ≤ 声明；**不达标不进 1.0** |
| **M6 1.0 与生态** | 6 | C ABI、`pakt-jni` 完成 + AAR、Windows/Linux CLI 发布（musl 静态；**Windows x64 + ARM64 交叉编译与冒烟纳入必发**）；Authenticode 与 Android 商店上架延后到 1.0 后（不阻塞格式冻结）；FUSE 只读挂载、zip/7z/tar 转换器、一致性套件、外部审计、格式冻结 | **T1 三平台验收矩阵（§13 含 T16–T21）全绿**；16 KB 页对齐校验通过；Windows ARM64 冒烟通过；冻结评审通过；承诺 1.x 向后兼容 |

合计（v0.7 复核）：**MVP ≈ 8 人周**（M0 3 + M1 5，M0 仅增加镜像副本与向量重生成）；M2 吸收 keygen/收件人槽的同时 PaktLZ-HC 编码器降为可选，工作量相抵，α ≈ 20 人周、1.0 ≈ **35–40 人周**不变（M6 含 Android AAR、三平台发布与 Windows ARM64 构建；iOS/macOS 不计入；无 32 位构建）。业余每周 8–10 小时：MVP 约 2 个月、α 约 5–6 个月、1.0 约 9–11 个月。
**进度缓冲（v0.7）**：M2 的 PaktLZ 是全计划最大研发不确定性。若 PaktLZ 未在 6 周内达到 FAST 门禁：优先独立验收 `pakt keygen` + 收件人槽（不依赖压缩器）；FAST 档临时使用 `0x10 ZSTD-PASSTHRU`，PaktLZ 顺延（预留 1–2 人周缓冲，保持 0x01/0x02 必选解码在 1.0 冻结前补齐）；不得以降低测试/安全门禁换进度。
**不做进 1.0 预算**：macOS/iOS/鸿蒙绑定、Windows GUI（可后置）——核心抽象（§10）已为它们留好接口；**32 位平台永久不支持**（不预留任何接口或裁剪目标）。

---

## 12. 风险登记表

| 编号 | 风险 | 概率 | 影响 | 缓解 / 降级 |
|------|------|------|------|-------------|
| R1 | PaktCM 上下文混合开发量超预期 | 中 | 中 | 只是 MAX 可选项，放 M5；不达标不进 1.0 |
| R2 | 自研 PaktLZ 打不过 zstd/XZ | 中 | 中 | zstd/XZ 透传永远兜底；PaktLZ 只需"同档不差于 zstd 且解码更省内存"；PaktLZ-HC 编码器可选，BALANCED 默认先用 XZ |
| R3 | 密码学误用 | 低 | 高 | 不自研原语；只调成熟库；AAD 规范化有测试向量；统一错误；第三方审计 |
| R4 | 解析器漏洞（内存安全/越界） | 中 | 高 | 禁 unsafe、checked 运算、先验长度后分配、常驻 fuzz、赏金、审计 |
| R5 | 规范含糊导致多实现分歧 | 中 | 中 | 规范编码规则写死 + 黄金向量 + 独立 Python 第二实现交叉验证 |
| R6 | 性能/体积目标达不到 | 中 | 中 | 目标先标定后写入门禁；只调档位参数与默认值，不改格式 |
| R7 | 生态冷启动、没人用 | 高 | 中 | 转换器 + FUSE + C ABI；定位"7z 体积相近、安全与资源可控全面更强的替代" |
| R8 | 格式早期错误锁死 | 中 | 中 | 核心最小化 + 预留区/私有 codec 区；1.x 冻结后不改语义 |
| R9 | 合规（商密/出口） | 低 | 中 | 只用公开标准算法；文档明示；商用场景提示认证密码模块 |
| R10 | 学业/时间冲突烂尾 | 中 | 中 | 里程碑粒度小、各自可独立使用；M5/M6 可无限期延后 |
| R11 | 宣传过度被安全研究员打脸 | 中 | 中 | 统一口径"提高成本"；威胁模型与残余风险随文档公开 |
| R12 | 安全默认伤害体验（慢、忘密码） | 中 | 中 | 参数档位 + 标定 0.5–1 s；支持密钥文件/硬件密钥/恢复分片；丢失密钥不可恢复警告前置 |
| R13 | 砖号复用事故（重写砖导致 AEAD 密钥重用） | 低 | 高 | §4.9 不变量 1 写入规范 + 编码器结构上只能分配新砖号 + 不变量测试 + 审计 checklist |
| R14（v0.3） | Android：SAF 无法原子改名、部分 ContentProvider 流不可寻址 | 高 | 中 | 绑定层"缓存暂存 → 验证 → 复制"策略（§7.3）；不可寻址源先拷 cache；`*.pakt-part` + rename 尽力而为；失败清理半成品 |
| R15（v0.3） | Windows 路径语义踩坑（`\\?\` 不做归一化、保留名带扩展名、上标数字设备名、大小写碰撞） | 中 | 高 | §7.1 可移植档打包端强制 + §7.2 映射表 + T16/T19 自动化回归；verbatim 路径只在规范化后使用 |
| R16（v0.3） | Android 16 KB 页 / NDK ABI 兼容（Android 15+ 设备，Play 对 API 35+ 更新要求 16 KB 对齐） | 中 | 高 | 用 NDK r28+（默认 16 KB 对齐）或加 `-Wl,-z,max-page-size=16384`；CI 检查 `.so` 的 ELF `LOAD` 段 `p_align=0x4000`；16 KB 页模拟器镜像跑 instrumented test |
| R17（v0.3） | Linux 各代发行版 glibc 版本差异导致动态链接失败 | 中 | 中 | CLI 提供 musl 静态构建；glibc 动态构建只对参考平台承诺 |
| R18（v0.3） | 三平台行为漂移（Windows/Linux/Android 解出结果不一致） | 中 | 中 | 同一核心库 + 两套 CI runner + 一致性断言（文件内容哈希 + §7.2 元数据断言）；平台差异只能出现在白名单 |
| R19（v0.3） | Android 低内存设备被 Argon2id 拖垮（LMK 杀进程） | 中 | 中 | 解锁前读 KeySlot 参数与 `MemoryClass` 比较，不够直接拒绝；默认 Android 档 64 MiB；打包界面提示"打开所需内存" |
| R20（v0.7） | XZ 透传依赖 `lzma-rust2` 接口不成熟或 liblzma C 依赖带来供应链/跨平台构建成本 | 中 | 中 | 用 `Codec` trait 隔离；先用 liblzma（固定版本）打通单流校验与 T31，`lzma-rust2` 通过同一向量后再替换；`cargo-deny`/`cargo-audit` 与 lockfile 固化 |
| R21（v0.7） | 镜像超块引入后残留旧偏移假设（`file_len−512`/`prev+512`）、旧 8864/9376 B 总长或 83 B 清单误算 | 低 | 中 | 全文同步为 `file_len−1024`/`prev+1024`；M0 v0.4 修正为 8863→9375 B、清单 85 B 并重生成向量；T25/T30 覆盖追加与单份自愈 |

---

## 13. 验收标准与安全测试矩阵

| # | 用例 | 期望结果 |
|---|------|----------|
| T1 | 路径穿越 `../x`、绝对路径、盘符、ADS 冒号 | 拒绝（默认） |
| T2 | 符号链接/硬链接/设备节点条目 | 拒绝（默认），显式允许时目标越界仍拒绝 |
| T3 | 声明 10 TiB 的解压炸弹、膨胀比超限 | 触顶中止并给出配额错误 |
| T4 | 两砖互换 / 跨归档剪切 | AEAD 校验失败，统一错误 |
| T5 | 截断文件 / 去掉末尾砖 / 改目录条目 | 超块、目录 hash 或砖 AEAD 失败 |
| T6 | 篡改密钥槽中的 KDF 参数（降级） | 解包标签失败，与口令错同错误 |
| T7 | 篡改超块（`merkle_root`/`manifest_brick`/`flags`/`pad_unit` 等），**同时改主份与镜像同一字段** | `sb_mac` 失败；签名存在时验签失败（签名消息为 `[0,272)`，v0.5）；仅改一份的行为见 T30 |
| T8 | 篡改清单密文或帧头（含 codec_id） | 标签失败 |
| T9 | 未知关键 flag / 未知 codec / 非最短 varint / 保留位非零 / 目录越界 | 拒绝，不猜测 |
| T10 | 错误口令 vs 被篡改的密钥槽 | 两者都完整执行 Argon2id + AEAD 解包，返回同一错误码且耗时分布一致 |
| T11 | 整档替换为旧版副本（回滚） | 归档自身无法察觉（文档已明示）；`verify --expect-root` 检出 |
| T12 | FEC：随机丢弃 ≤ r 块砖 | `repair` 无需密钥恢复原密文砖，修后 AEAD 通过 |
| T13 | 超大 KDF 参数槽（m > 4 GiB / t > 16 / p > 16）与"合法但超本地预算"的槽（如 m=1 GiB、预算 256 MiB） | 前者 `E_KDF_RANGE`；后者 `E_LOCAL_BUDGET`（0x15），执行 KDF 前即拒绝、不触发 LMK |
| T22（v0.5，v0.7 更新） | 签名范围回归：翻转 `sb_mac` 任一字节——（a）主、镜像两份同一相对偏移同时翻；（b）仅翻其中一份 | （a）解锁路径报 `E_SB_MAC`；有签名时报 `E_SIGNATURE`（证明签名消息确实覆盖 240..272）；（b）两份均通过 trailer+CRC 但字节不同 → `E_FORMAT` |
| T23（v0.5，v0.7 更新） | `pad_unit` 归属：**同时改主/镜像两份**超块 `pad_unit`（并重算各自 CRC）；只改 META 复核值；砖明文长度非 `pad_unit` 整数倍；仅改一份超块 `pad_unit` | 两者同步改 → `E_SB_MAC`；只改 META → 解锁后 `E_FORMAT`；砖长度非整数倍 → `E_FORMAT`/`E_RAW_LEN`（按顺序）；仅改一份且重算该份 CRC → 两份均有效但不同 → `E_FORMAT` |
| T24（v0.5） | RS 规范向量：k=4, r=2，数据 `(01,02,03,04)` → 校验 `(D6,36)`；数据 `(FF,00,AA,55)` → `(58,BD)`；随机删 ≤2 块 | 编解码输出与向量逐字节一致；擦除译码恢复原数据；删 3 块报不可恢复 |
| T25（v0.5，v0.7 更新） | 追加世代：连做 2 代快照（含旧砖引用、槽区重写、主+镜像超块，新砖起点 `prev+1024`）；再构造引用"历史区"的恶意目录条目 | 正常归档通过 §4.10 全部校验；恶意目录条目被区间/重叠规则拒绝或砖头校验失败 |
| T26（v0.5） | flags 等价：bit0/bit1 与对应 offset 不一致；bit2 置 1；明文模式但有多个槽或非 kind 0 槽；加密模式夹带 kind 0 槽 | 一律 `E_FLAG_UNKNOWN`/`E_FORMAT` 拒绝 |
| T27（v0.5） | 字典引用：带 DICTS 的固实组；`dict_ref` 越界；未启用 DICTS 却引用非 0；0x11 帧出现非空 `codec_params` | 正例往返一致；越界 `E_FORMAT`；无字典引用非 0 `E_CODEC`/`E_FORMAT`；0x11 带参数报 `E_FRAME`/`E_CODEC` |
| T28（v0.5） | `name_policy=0` 同目录并存 `A.txt` 与 `a.txt`：Linux 内部存储解包 / Windows 目标解包 / `name_policy=1` 打包 | Linux 成功并存；Windows 默认 `E_PATH`（或 `--on-unsafe-name` 处理）；`name_policy=1` 打包即拒 |
| T29（v0.7） | `--isolate` 三禁：含重复内容的两方文件打包；叠加 `--dedupe`；叠加 `--dict auto` | 两方不共享 chunk_id/字典/固实组；`--isolate --dedupe` 报 `E_ARG`；`--isolate --dict auto` 不训练共享字典（回退无字典） |
| T30（v0.7） | 超块镜像（**注意 CRC 覆盖 `[0,140)`，CRC 字段在 `[140,144)`**）：①只翻主份 1 字节；②只翻镜像 1 字节；③两份同一字段改不同值；④截去末尾 512 B；⑤两份同一偏移同时翻 1 字节 | ①② 若翻在 `[0,144)`（数据或 CRC 字段）或 `[504,512)`（trailer）：坏份被 CRC/trailer 拦截，采用完好份并 `verify` 通过（自愈；每份 152 个偏移）；若翻在 `[144,504)`：两份都过 CRC/trailer 但字节不同 → `E_FORMAT`（每份 360 个偏移，不静默忽略）；③ `E_FORMAT`；④ 结构失败（`E_TRUNCATED`/`E_FORMAT`/`E_MAGIC` 按实现顺序记录）；⑤ 必失败：`[0,144)` 双份 CRC 不符 → `E_FORMAT`；`[144,272)` → 解锁后 `E_SB_MAC`（有签名时 `E_SIGNATURE`）；`[272,504)` 保留区非 0 → `E_FLAG_UNKNOWN`；`[504,512)` → `E_MAGIC` |
| T31（v0.7） | XZ-PASSTHRU：合法单流 XZ；多流串联；非 LZMA2 filter；XZ 声明字典 > `max_decoder_mem_kib`；输出长度与 `raw_len` 不符 | 合法单流解压等于原文并可被 `xz -t` 校验；多流/非 LZMA2 报 `E_CODEC`；超字典报 `E_LOCAL_BUDGET`；长度不符报 `E_RAW_LEN` |
| T32（v0.7，M2） | `pakt keygen` 生成 `PAKTKEY1`（2448 B）与 `pakt1…`；`pack --recipient` 后分别用正确/错误私钥解包；篡改 bech32 字符 | 公钥解码为 1216 B 且往返一致；正确私钥解包成功；错误私钥 `E_UNLOCK_FAILED`；坏校验和报 `E_ARG` |
| T14 | 不变量回归：同 DEK 同砖号重写 | 编码器结构上不可达；单测/审计覆盖 |
| T15 | 往返一致性 | 全语料 × 全档位 × 全过滤器 `decode(encode(x)) == x` |
| T16（v0.3） | 名称可移植档：`CON` / `CON.txt` / `COM1` / `COM¹` / 结尾点或空格 / 控制字符 / 冒号（ADS） / Linux 非 UTF-8 文件名（如 `0xff`） / `A.txt`+`a.txt` 大小写碰撞 / NFC 与 NFD 归一化碰撞 | `name_policy=1` 打包即拒（`E_PATH`）；`name_policy=0` 的归档 Windows 解码默认拒（`E_PATH`），Linux/Android 内部存储可解 |
| T17（v0.3） | 元数据映射：同一归档在 Windows / Linux / Android 模拟器解压 | 文件内容哈希三平台一致；mtime 精度按 §7.2 截断；mode/只读位符合映射表；设置失败仅告警 |
| T18（v0.3） | Android 私有目录与 SAF 树两条路径；源 fd 可寻址与不可寻址（缓存回退）各一例；中途篡改一砖 | 正常归档提取成功；篡改归档失败且不留下半成品文件；不可寻址源走缓存复制而非报 I/O 错 |
| T19（v0.3） | Windows 目标路径 > 260 字符；`\\?\` 前置规范化校验 | 提取成功；含 `.`/`..`/尾部点/空段的路径在进 verbatim 前已被拒 |
| T20（v0.3） | 三平台构建与运行：Linux musl 静态二进制（Ubuntu 20.04 容器）；Windows 10/11 x64 与 ARM64；Android arm64-v8a（API 26 模拟器 + API 35 16 KB 页模拟器） | 构建成功；Linux 静态二进制零依赖运行；Android `.so` ELF `LOAD` 段 `p_align=0x4000`；模拟器 instrumented test 全绿 |
| T21（v0.4） | 32 位拒绝：对 `i686-unknown-linux-gnu`、`armv7-linux-androideabi`、`wasm32-unknown-unknown` 执行 `cargo build` | 编译期失败（`compile_error!` 明确提示"32 位不受支持"）；发布清单与 CI 矩阵不含任何 32 位产物 |

---

## 14. 参考标准与文献

- KDF/派生：RFC 9106（Argon2）、RFC 5869（HKDF）
- 非对称与签名：RFC 7748（X25519）、RFC 8032（Ed25519）
- AEAD：RFC 8439（ChaCha20-Poly1305）、CFRG XChaCha20-Poly1305 草案、NIST SP 800-38D（AES-GCM）、RFC 8452（AES-GCM-SIV，仅备选参考）
- 后量子：FIPS 203（ML-KEM）、FIPS 204（ML-DSA）
- 哈希：BLAKE3 规范；压缩：RFC 8878（Zstandard）、XZ/LZMA2 文件格式规范
- 方法：FastCDC（USENIX ATC 2016）；Reed-Solomon over GF(2^8)（PAR2 思路）；rANS/FSE 熵编码
- 编码与密钥文本：BIP-173（bech32）
- 对照基线：ISO/IEC 21320-1（ZIP 容器）

---

## 15. 已收敛的技术决策与剩余验证项（v0.7）

> v0.6 的 17 项待决问题在 v0.7 全部完成评估并拍板（依据《Pakt 技术选型与未决问题评估 v1》；原则：可行性优先、平衡效果与开发时间）。下表为定案摘要；未列入"剩余验证项"的事项不再重复讨论。

| 原编号 | 事项 | v0.7 决定 |
|---|---|---|
| Q1 | 命名查重 / 商业化 | 个人开源与 1.0 使用 Pakt / `.pakt`；分发包名用 `pakt-format` / `paktfile`；商业化前重评英文名与商标 |
| Q2 | Argon2id 标定 | 暂保持桌面 128 MiB/t3/p2、Android 64 MiB/t3/p2；M1 增加 `pakt bench kdf` 在目标机实测后微调；不得低于规范下限 |
| Q3 | PaktCM | 不进 1.0；仅 M5 并行研究，不达标不进版 |
| Q4 | 去重默认 | 1.0 默认关；M3 起 `--dedupe` 显式开启；与 `--isolate` 互斥（`E_ARG`） |
| Q5 | 多卷 | 推迟至 1.x |
| Q6 | 许可 | 规范文本 CC-BY-4.0；参考实现 MIT OR Apache-2.0；CI 加 `cargo-deny` / `cargo-audit` |
| Q7 | 三平台路径映射 | 已关闭（见 §7） |
| Q8 | 收件人公钥 | 1.0 一级路径；M2 实现 `pakt keygen`、`PAKTKEY1`、slot_kind=4；bech32 写死 HRP `pakt` 与标准 bech32 校验和（§5.1） |
| Q9 | 超块单点 | 采纳 512 B 镜像超块（§4.1 / §4.2 / §4.10 / T30） |
| Q10 | BrickDirectory 加密 | 保持明文，并在威胁模型中如实披露 |
| Q11 | BALANCED 默认 | 1.0 默认 XZ-PASSTHRU(0x11)；PaktLZ-HC 编码器可选，仅实测双胜后替换 |
| Q12 | 字典 | 1.0 默认关；仅 `--dict auto` 显式开启（阈值见 §6.4）；`--isolate` 禁用 |
| Q13 | 32 位 | 永久排除；`compile_error!` 编译期守卫 |
| Q14 | Android 落点 | M3 的 `pakt-jni` 原型同时验证私有目录与 SAF 两条路径，再定默认 UI 落点 |
| Q15 | Windows ARM64 | 纳入 1.0 必发构建（交叉编译 + 冒烟；不跑全套性能基准） |
| Q16 | 代码签名 / 上架 | Authenticode 与 Android 商店上架延后至 1.0 后（不阻塞格式冻结）；发布仍提供校验和与签名说明 |
| Q17 | `name_policy=0` | 解码器必须支持；官方打包默认 1，仅 `--loose-names` 显式产出 0，标注不承诺跨平台 |

**仅保留为"实测后调参 / 验证"的事项（设计已定，不再讨论）**：

1. Argon2id 桌面 / Android 默认参数在 M1 基准后最终标定（设计不变）。
2. BALANCED 的 XZ 32 MiB 字典是否达到 1.02–1.08×7z 目标，以及解码峰值是否 ≤64 MiB；不达标则把默认 XZ 字典降到 16 MiB 或按实测调整声明上界/目标，不改格式，不阻塞 M1。
3. 字典训练阈值（§6.4）可在真实语料上微调，但"默认关"与"`--isolate` 禁用"不变。
4. M2 中 `lzma-rust2` 与 liblzma 二选一以 T31 与供应链审查结果为准。

---

## 16. 三平台优先下对 v0.2 方案的合理性审查（v0.3 新增）

> 问题：把定位收缩为"**优先照顾 Windows、Linux、Android**"之后，v0.2 的技术方案哪些仍然合理、哪些不合理或缺失？逐条判定与处置如下。

| # | v0.2 的做法 / 缺口 | 判定 | v0.3 处置 |
|---|--------------------|------|-----------|
| J1 | 纯 Rust 单一核心、无 C/OpenSSL 依赖、显式小端、帧独立 + 资源契约、AEAD + AAD 绑定、每砖子密钥、尾置超块 | **合理，保留**——恰是三平台共用一套代码的最佳形态；Rust 三平台均为官方 Tier 1/2 目标 | 不动 |
| J2 | §6.6 写"`BrickDirectory[i]` 一次 seek 得偏移 → 只读该砖"，核心用共享 seek 游标 | **不合理（并发）**：多线程随机读时共享游标必须加锁，Windows 上更明显；Android fd 上也一样 | 核心改**位置读** `read_at(offset, buf)`（Unix `pread` / Windows `seek_read` / Android fd `pread`），`&self` 线程安全；§6.5、§10 trait |
| J3 | §7 第 7 条"两阶段落盘 rename"写成核心职责、一刀切 | **部分不合理**：① 核心不应碰路径；② Windows 覆盖已有文件需 `REPLACE_EXISTING` 语义（`std::fs::rename` 已具备）；③ Android SAF **不能跨文档原子改名** | 拆成核心 `Sink` + 平台提交策略 §7.3：Windows/Linux 同目录临时文件 + 原子改名；Android 私有目录直接写、SAF 走"缓存暂存 → 验证 → 复制 / `.pakt-part` 改名尽力而为" |
| J4 | §7 第 3 条只写"解码端拒绝" | **不完整**：三平台兼容的关键是**打包端保证**，不是解码端报错 | 新增 `name_policy`（META u8，默认 1 = 可移植档）与 §7.1 打包端强制规则；`name_policy=0` Windows 解码默认拒 |
| J5 | 路径规则缺 Windows 特有细节 | **缺失** | §7.1/§7.2 补：`\\?\` verbatim 不做归一化（必须先规范化）、保留名带扩展名与 `COM¹²³` 上标变体、`CONIN$`/`CONOUT$`、NTFS 默认大小写不敏感、单段 ≤255 B、总长 4096 B |
| J6 | 元数据映射只在评估里提了 POSIX/Windows | **缺失 Android** | §7.2 三列表：Android 内部存储（ext4/f2fs，ns）与外置 SD（FAT32 2 s / exFAT 10 ms）、外置/SAF 权限位无效、大小写敏感性差异 |
| J7 | KDF 默认 128 MiB 一刀切；资源契约只说"解码内存"，没说解锁内存 | **不合理（移动端）**：128 MiB 在中低端机可能触发 LMK；Argon2 内存是解锁期峰值，不属于"单砖解码内存" | §5.2 平台档位：桌面 128 MiB / Android 默认 64 MiB；解锁前读 KeySlot 参数与 `MemoryClass` 比较，不够直接拒绝；打包 UI 显示"打开所需内存"；R19 |
| J8 | 未提 Android 16 KB 页 | **缺失（构建层）**：Android 15 起有 16 KB 页设备，Google Play 对 API 35+ 应用要求 16 KB 对齐的 `.so` | §3.4 基线：NDK r28+ 默认 / r27 加 `-Wl,-z,max-page-size=16384`；§10 CI 校验 ELF `LOAD` 段 `p_align=0x4000`；T20；R16 |
| J9 | Linux CLI 默认动态链接 glibc | **不足**：国产发行版与各代 Ubuntu/Debian glibc 版本跨度大 | 发布 `x86_64/aarch64-unknown-linux-musl` 静态 CLI 作为建议下载；glibc 动态版仅承诺参考平台；R17/T20 |
| J10 | M3 排了"WASM 预览原型"、路线图隐含全平台绑定 | **不合理（预算分散）**：三平台优先就不该为 T3 平台占关键路径 | WASM/iOS/macOS/鸿蒙移出 1.0 预算与验收（T2/T3）；核心抽象保证可后加；M6 聚焦 C ABI + Android AAR + Windows/Linux 发布；1.0 估时 32–36 → 35–40 人周 |
| J11 | 非 UTF-8 文件名在 Linux 上可存在，v0.2 只说"路径为 UTF-8" | **表述含糊** | 明确：不可移植名称**打包直接报错**（`E_PATH`）列出条目，不做替换字符；`name_policy=0` 仅显式 `--loose-names` |
| J12 | 尾置超块 + 随机访问要求可寻址输入，但未讨论 Android ContentProvider 流不可寻址 | **缺失** | §7.3：绑定层 `lseek(fd,0,SEEK_END)` 探测，失败则整档复制到 `getCacheDir()` 再解；"边下边解"1.0 不做 |
| J13 | 并行"N 个线程"写在解码器里 | **措辞不准**：核心库不应建线程池（Android 有自己的线程/协程模型） | 核心只提供"砖级并行调度接口 + 内存预算令牌"，线程由宿主注入（v0.3 §10 `BrickSource: Sync` + 预算参数） |
| J14 | 未界定 Windows ARM64、Windows 7/8.1、Android < 8、32 位 | **未决** | §3.4 明确 T1 基线（Win10 1809+ x64/ARM64；Android 8+/arm64-v8a；Linux x86_64/aarch64）；旧系统排除；**32 位于 v0.4 明确永久不支持（含 wasm32）**；待决仅余 15（Win ARM64 是否必发构建） |
| J15 | C ABI 只写"供 libarchive 风格集成" | **需冻结约定** | 1.0 前冻结 `pakt.h`：`#[repr(C)]`、统一 `extern "C"` 调用约定、错误码表与 §2.8 一致，供 Windows/Linux 的 GUI、.NET、Python、Go 复用 |

**结论**：v0.2 的容器与密码主干在三平台视角下**完全成立**（J1）；不合理点集中在"**I/O 假设**"（J2/J3/J12/J13）与"**平台语义缺失**"（J4–J9），硬件与构建约束只有 Android 16 KB 页一条（J8）。v0.3 已逐项改正；此后的格式设计冻结以 v0.3 为准，v0.2 仅作历史对照。

---

## 附录 A：v0.1 → v0.2 修订记录

| 编号 | 位置 | v0.1 的问题 | v0.2 的修正 |
|------|------|-------------|-------------|
| 1 | §3.2/§4.3 | 砖变长却无偏移表，"随机访问"实际只能顺序扫描 | 新增 **BrickDirectory**（16 B 定长条目，O(1) 定位第 i 砖） |
| 2 | §4.2 | 超块明文且不受任何认证，`merkle_root`/`manifest_brick`/`flags` 可被任意改后重算 | 新增 **`sb_mac`**（DEK 派生 keyed BLAKE3）覆盖超块 [0,240)；三个结构 hash 入超块；签名范围改为 [0,240) |
| 3 | §4.5 | 未禁止同一 DEK 下砖号复用——重写砖＝AEAD 密钥+nonce 重用，会直接崩掉 GCM/ChaCha-Poly 机密性 | 写入**安全不变量 1**（同 DEK 砖号不复用；重写→新砖号；重打包→新 DEK）+ R13 + T14 |
| 4 | §4.7 | "FEC 校验砖"只有一句话：parity 砖形态、长度对齐、条带边界、无密钥如何找到条带都没定义（不可实现） | 完整定义 Stripe / L / PARITY 砖（明文裸数据 + 表内 `parity_mac`）/ FEC 表（放明文区）/ 流式 RS 修复流程 |
| 5 | §4.5/§8 | 迷雾砖用公开 `COVER` 标志位标注，"不可区分"自相矛盾 | 删去所有 COVER 标志；迷雾砖与普通砖完全同构，仅靠"清单不引用"区分 |
| 6 | §5.1 | 同时存在"所有砖用 BrickKey 派生"与"`pakt/header/v1` 清单子密钥"，自相矛盾 | 删除清单专用子密钥；数据/清单/迷雾砖统一用 `pakt/brick/v1 ‖ index` |
| 7 | §4.4 | FrameHeader 的 `content_hash` 标"可选"却无存在标志（违反唯一编码）；`codec_params[]` 无计数；过滤器无参数字段 | 加 `frame_flags`（全 0 保留）；删可选哈希；`param_count` 显式；过滤器改 `(id, param)` 对 |
| 8 | §6.4/§3.3/§1 | 固实组"每 1 MiB 重启点"要求编解码器支持帧内重启，LZMA2/zstd 做不到；与"单遍编码"的字典训练冲突 | 固实组改为**按帧切分 + 共享归档内字典**，删重启点；字典训练注明需两遍/可 seek 才启用 |
| 9 | §6.4 | 去重块与帧边界未对齐（CDC 点可能在帧中间） | 明确：先 FastCDC 分块、**块不跨帧**、再组帧 |
| 10 | §4.8 | 签名表述 `superblock(0..116)‖merkle_root‖generation` 重复覆盖字段、漏字段；无签名块字节格式；签名体积误写 3–4 KiB | 签名消息定为 `superblock[0,240)`；补 SignatureBlock 结构（公钥内嵌+指纹）；体积改约 5.6 KiB |
| 11 | §4.9/§1 | Merkle 叶子/节点/奇数提升规则未定义；§1 表"超块整体入 Merkle 树"表述错误 | 写死叶子/节点/提升规则；改为"全局 Merkle 根入超块并被 MAC/签名覆盖" |
| 12 | §4.3/§4.5/§6.1 | 容量参数互撞：帧原始 64 MiB + STORE + 标签 > 砖上限 16 MiB；表内 STORE 帧 16 MiB 也不可能装下 | `max_frame_raw ≤ 16 MiB`；砖 `stored_len ≤ 20 MiB`；各档默认帧大小与内存声明重算（24/24/64/512 MiB） |
| 13 | §5.2 | Suite 2 写"AES-256-GCM（或 GCM-SIV）"二选一，规范不允许歧义 | 固定 Suite 2 = AES-256-GCM（12 B nonce 全零）；GCM-SIV 仅列文献 |
| 14 | §4.4/§5.1 | "口令‖密钥文件"直接拼接喂 Argon2id 错误；把两个独立槽当"双因素"（任一槽即可单独解 DEK，不是双因素）；没有明文模式槽定义 | 改为 `kf = BLAKE3 derive_key(文件)` + HKDF 合并；`slot_kind=2/5` 才叫双因素；新增 `slot_kind=0` 明文槽 + `flags.bit3` + §5.4 诚实边界 |
| 15 | §5.1/§5.2 | 未写各槽 AEAD 的 nonce 规则与 AAD 前缀；KDF 参数无上下限（4 GiB 参数槽可拖垮受害者）；明文可用 `codec_policy` 语义空洞 | 固定 nonce=0 + `pakt/keyslot/v1` 前缀；**强制范围 m∈[64 MiB,4 GiB], t∈[2,16], p∈[1,16]** + 本地预算门槛；删 `codec_policy`，换为 `manifest_brick_count` 等实字段 |
| 16 | §4.2 | CRC 覆盖写"0–115"错误（应到 crc 字段前）；`flags` bit2"含迷雾砖"泄露且无必要 | CRC 覆盖 0..140；`flags` 重排为 signed/fec/dedup/**unencrypted** |
| 17 | §4.2 | 清单假定只占一块砖，百万条目级清单超 16 MiB 砖上限 | 新增 `manifest_brick_count`，清单跨多砖；明确每版清单是完整视图 |
| 18 | §6.3 | 未定义"必选解码集"，BALANCED 1.0 默认依赖可选透传 | 必选解码 = {STORE, PaktLZ, ZSTD-PASSTHRU}；LZMA2 透传 = 过渡/推荐；BALANCED 1.0 默认 PaktLZ-HC |
| 19 | §4.4/§5.3 | "换密不重写"未提旧槽滞留：rekey 后回滚旧超块即可用旧口令解锁 | 威胁模型第 5 行写明；新增 `--shred-old-slot`（默认关、带警告） |
| 20 | §6.5 | 资源契约语义含糊（含不含清单？）；解锁前读到的契约值未认证 | 精确定义为"单砖工作内存上界、不含清单解析"；写明解锁前是未认证提示、解锁后复核不一致即终止 |
| 21 | §10/§15 | CLI 用 `age1…` 暗示 age 兼容（实际混合 KEM 不兼容）；默认 pack 未强制显式选加密 | 改 `pakt1…` 自研 bech32；`--plaintext` 必须显式 |
| 22 | §9/§1/§5.3 | Silesia 写"约 211 MiB"（实为 212 MB≈202 MiB）；"7z/rar 默认暴露"不准确；错字"公文自身"；"残余风险：无"过于绝对 | 已更正为 202 MiB/212 MB；7z/rar 注明默认关、可开头加密；改"归档自身"；改"密码学层面无" |
| 23 | §13 | T9 把"错误口令 vs 正确路径"当计时不可区分（正确路径必然继续解密，不可比）；T10 表述混乱 | T9 改为"错误口令 vs 槽被篡改"不可区分；T10 改为整档回滚 → `--expect-root` 检出 |
| 24 | §4.9/§5.1/§5.3 | 缺一份可检查的"不变量清单"与 KDF DoS 威胁 | 新增 §4.9 七条不变量；§5.3 第 14 行；§7 第 2 条 KDF 门槛 |

---

## 附录 B：v0.2 → v0.3 修订记录（三平台优先）

| 编号 | 位置 | v0.2 的问题 / 空缺 | v0.3 的修订 |
|------|------|--------------------|-------------|
| B1 | §0 / §3.4 | 明确平台定位但无优先级与验收边界 | 新增 T1/T2/T3 平台分级、L0–L4 能力分级、三平台基线（Win10 1809+ x64/ARM64；Linux x86_64/aarch64 + musl 静态；Android 8+/arm64-v8a，16 KB 页对齐） |
| B2 | §2 | 无"平台优先/核心解耦"原则 | 新增原则 9（三平台优先）、10（核心与平台解耦：`read_at` + `Sink`） |
| B3 | §4.6 META / FILES | 无名称策略字段；缺单段长度上限 | META 新增 `name_policy` u8（默认 1）；FILES 明确单段 ≤255 B、总长 4096 B、深度 256 |
| B4 | §5.2 KDF | 默认 128 MiB 一刀切；未提 Android 解锁内存 | 平台档位：桌面 128 MiB / Android 64 MiB（t=3,p=2）；Android 用 `MemoryClass` 预检、打包 UI 提示所需内存 |
| B5 | §6.5 | "seek + 读"共享游标，不利并发 | 统一位置读 `read_at`（pread / seek_read / fd pread），无全局锁 |
| B6 | §7 第 3 条 / §7.1 | 只写解码端拒绝，无打包端保证；Windows 细节缺 | `name_policy=1` 打包端强制规则（NFC、Windows 非法字符、保留名含扩展名与上标、结尾点空格、大小写碰撞、单段 255 B）；`name_policy=0` 行为 |
| B7 | §7 第 7 条 / §7.2 / §7.3 | "两阶段落盘 rename"一刀切；无 Android 映射与 SAF 提交 | 核心 `Sink` + 平台提交策略表；三平台元数据映射表；SAF 缓存暂存→复制、`*.pakt-part` 改名、不可寻址源缓存回退 |
| B8 | §8 | WASM 在 1.0 创新点之列 | WASM 行改 T3 延后；新增"可移植名称档""三平台一套核心"两行 |
| B9 | §9 | 基准机只有 Linux | 三平台基准机；新增 Android 解锁耗时目标、Windows 长路径/保留名回归 |
| B10 | §10 | `pakt-core` 含落盘/随机访问读，无 I/O trait；无 Android 绑定 | `pakt-core` I/O 无关；新增 `pakt-host`、`pakt-jni`（1.0 必做）；`BrickSource`/`Sink` trait 草图；三平台 CI 矩阵与发布物签名 |
| B11 | §11 | M3 含 WASM 原型；M6 4 人周不含 Android；1.0 32–36 人周 | M0 加 `name_policy` 与 V0.13；M1 加三平台 I/O 与回归；M3 加 Android JNI 原型；M6 4→6 人周（AAR + 签名发布）；1.0 → 35–40 人周；WASM/iOS/macOS/鸿蒙出预算 |
| B12 | §12 | 无 Android/Windows 特有风险 | 新增 R14（SAF/不可寻址）、R15（Windows 路径语义）、R16（16 KB 页/NDK）、R17（glibc 碎片）、R18（三平台漂移）、R19（Android LMK） |
| B13 | §13 | 测试矩阵无平台项 | 新增 T16–T20（名称档、元数据映射、Android 双路径、Windows 长路径、三平台构建） |
| B14 | §15 | 问题 2、7 未决；无三平台相关待决 | 问题 2 部分定案、问题 7 已解决；新增 13–17（armv7、Android 落点、Win ARM64、代码签名、`name_policy=0` 开放策略） |
| B15 | §16（新增） | — | 三平台视角的合理性审查表 J1–J15（合理项 / 不合理项 / 处置） |

---

## 附录 C：v0.3 → v0.4 修订记录（明确不支持 32 位）

| 编号 | 位置 | v0.3 的状态 | v0.4 的修订 |
|------|------|-------------|-------------|
| C1 | 文首 / §0 平台定位 | "32 位 x86/ARM 列 T3 延后""浏览器 WASM 列 T3" | **明确不支持任何 32 位环境**；T3 仅保留 OpenHarmony 64 位目标；wasm32 一并排除 |
| C2 | §2 设计原则 | 无 64 位限定 | 新增原则 11「仅 64 位」：合规实现须有 64 位偏移与 ≥ 4 GiB 平坦地址空间；理由为 MAX 档 512 MiB 解码峰值、全 u64 偏移/长度、Argon2id 单次 64 MiB–4 GiB 连续内存；官方不发 32 位构建，第三方 32 位移植不合规 |
| C3 | §3.4 支持矩阵 | 32 位在 T3；Android 提到 `armeabi-v7a` 未明确排除 | 新增"明确不支持（v0.4 硬性）"行（Windows x86、Linux i686/armv7、Android armeabi-v7a、wasm32、MCU/RTOS）；T1/T2 全部标注为 64 位目标；Android 真机分发仅 `arm64-v8a`（`x86_64` 仅模拟器）；新增「规范符合性（64 位）」：32 位 target 编译期 `compile_error!` 拒绝 |
| C4 | §5.4 非目标 | 未写 | 新增"不支持任何 32 位环境"，不针对 32 位做内存裁剪 |
| C5 | §7 第 10 条 | "WASM 预览器沙箱内只读渲染" | 删除该表述；无任何预览/脚本执行路径 |
| C6 | §8 表 / §10 crate 树 | 表有"浏览器 WASM 只读解包（T3 延后）"；树有 `crates/pakt-wasm` | 该行改为"仅 64 位硬约束（v0.4）"；删除 `pakt-wasm` crate 规划 |
| C7 | §11 / §13 / §15 / §16 | 合计含 WASM；待决 13 未定；J14 写"32 位不再承诺" | 合计与预算去除 WASM/32 位表述；新增测试 T21（32 位 target 编译期失败）；待决 13 定案（不支持）；J14 更新为"v0.4 明确永久不支持" |

> **对外口径（v0.4）**：Pakt 是 **64 位专用格式**——仅支持 64 位 Windows / Linux / Android 等平台；不提供 32 位版本，不保证 32 位环境下的任何行为。

---

## 17. 实现优化建议（v0.5 新增；不改字节格式，只改实现）

**定位**：以下优化均**不改变 v0.5 字节格式**，按收益排序；每条附验收口径（可测）。

1. **I/O：打开只读两次，批量抽取合并区间** —— 打开归档只需 2 次 `read_at`（末 1024 B 主+镜像超块 → 目录 `16×total_bricks` 字节）；批量抽取时把同砖/相邻砖的 EXTENTS 合并成区间一次读入（coalescing），避免"每砖一次系统调用"。验收：10 万小文件归档 `extract` 的总 `read_at` 次数下降 ≥ 50%，输出逐字节一致。
2. **原地解密 + 缓冲复用** —— 砖密文读入缓冲区后原地 AEAD 解密（校验标签后 in-place），解压器把结果直接写入按 `raw_len` 预留的输出缓冲；每工位复用一对缓冲（输入 ≤ 20 MiB、输出 ≤ 16 MiB），消除逐帧 `Vec` 分配。验收：解码 10 GiB 归档时堆分配次数 O(砖数) → O(线程数)，峰值 RSS ≤ `max_decoder_mem_kib`（单工位）。
3. **内存令牌（MemoryBudget）而非线程数限流** —— 每工位开工前申请"单砖峰值"令牌，令牌不足则排队/回退串行；并发线程数 = min(核数, 令牌总数)。验收：预算设 64 MiB 时 4 线程并发 RSS 不越界；预算设 16 MiB 时自动降为 1 工位且不 OOM。
4. **并行 Merkle + 单遍编码** —— 编码每封一块砖即算叶子 hash 压入栈式 Merkle（状态 O(log N)，无需保留全部叶子）；校验时叶子 hash 在线程池并行计算、主线程按砖号归并（同样 O(log N) 内存）。验收：1 GiB 归档 `verify` 在 4 核上吞吐 ≥ 单核 2×，内存不随砖数增长。
5. **子密钥按需派生、生命周期与单砖绑定** —— 每砖 `HKDF-Expand`（2 次 HMAC-SHA-256）在工位线程内并行完成，不预派生整档全部子密钥；子密钥放入 RAII 容器，砖处理完立即 zeroize；DEK 只驻留在加锁/清零的 Secret 容器，进程禁 core dump（`prctl(PR_SET_DUMPABLE,0)` / `madvise(MADV_DONTDUMP)`）。验收：单砖子密钥派生 < 2 µs（桌面），core dump 扫描不到 DEK 明文。
6. **FEC 按片流式编解码** —— 不整条带驻留 k×L：按固定片长（如 1 MiB）对全部 k 块取同一偏移片段做 RS、写入 PARITY 砖对应位置；解码同理。验收：k=64、L=20 MiB 时编解码峰值内存 < 128 MiB，输出与一次性实现逐字节一致。
7. **PaktLZ 解码热路径** —— 输出缓冲一次按 `raw_len` 预留；rANS 四路交错提升 ILP；匹配复制用 word-size 比较；逆过滤器与输出写入融合为一趟（STORE 档直接 `memcpy` 分段）。验收：FAST 档单核解码达到 §6.1 KPI 且 fuzz 零 panic。
8. **流式清单解析（零逐条分配）** —— FILES/EXTENTS/SOLID 条目用借用切片 + 索引区间解析，不逐条构造 `String`/`Vec`；仅在 `list` 或落盘需要时物化路径；所有表先验有序性再使用。验收：100 万条目清单峰值内存 ≤ `清单原始字节 + 48 B×条目数`（与 §6.5 预算一致）。
9. **确定性构建与黄金向量回归** —— 同档位/参数/输入下产出逐字节一致归档（§6.4 tie-break）；M0 黄金向量 + v0.5 新增 RS 向量在 CI 逐字节比对；随机性只允许出现在盐、临时密钥、`archive_uuid`、`created_ns`。验收：重复 pack 同输入（固定这些随机源）SHA-256 一致。
10. **panic 隔离与解析器纪律** —— C ABI/JNI 边界 `catch_unwind`；解析函数一律返回 `Result`；核心 crate `#![forbid(unsafe_code)]`、clippy 禁 `unwrap/expect`；解析器 fuzz 语料进 CI。验收：fuzz 24 h 零 panic/OOM（对应 T20 一类的长稳门禁）。
11. **KPI 测量口径** —— 报告分列"库级解码"与"CLI 端到端（含 I/O 与落盘）"；每项 5 次取中位数并报 P95；冷/热缓存分开写；共享机器噪声 ±10% 时不把小幅差异当结论。验收：`pakt-bench` 输出原始 JSON + 中位/P95 汇总；回归门禁使用同一口径。

---

## 附录 D：v0.4 → v0.5 修订记录（整体一致性审查与实现优化）

| 编号 | 位置 | v0.4 的问题（矛盾 / 不合理 / 缺口） | v0.5 的修订 |
|------|------|--------------------------------------|-------------|
| D1 | §4.2 认证链 #3 / §4.8 / §4.9 不变量 3 | 签名消息写作 `superblock[0,240)`，却声称"覆盖 `sb_mac`"；但 `sb_mac` 在 240..272，不在区间内（自相矛盾） | 签名消息改为 `[0,272)`（覆盖 `[0,240)` 全部字段 + `sb_mac`）；同步 §4.2/§4.8/§4.9/T7/§5.3 |
| D2 | §4.2 偏移 36 / §4.5 / §4.6 | `pad_unit` 只写在加密 META 里，但解清单砖之前就需要知道填充单位（循环依赖），且 `reserved0` 闲置 4 B | 偏移 36 `reserved0` → `pad_unit` u32（明文，1024–65536 的 2 的幂）；META 中降为**复核值**（必须相等）；硬上限同步 |
| D3 | §3.2 / §4.1 / §4.3 | "砖区内各砖连续排列、无空隙"与追加式快照（旧超块/旧目录留在文件中间）冲突；原目录越界规则未定义历史区 | 分"首版 / 追加世代"定义砖区；目录校验改为"区间不越界、互不重叠、不占本版结构区"；新增 §4.10 校验清单；§3.2 增"追加起点"段 |
| D4 | §3.2 / §4.1 / §4.10 | "新槽区可复用旧偏移"与"段序固定、无空隙"冲突，使跨代版式不统一 | 槽区**内容**可逐字节复用（不必重跑 KDF），但必须写入本代新偏移；§4.10 第 3 条写死四段等式 |
| D5 | §4.4 | "salt（kdf_id=0 时必须全 0）"与 kind 3 密钥文件槽用随机 salt 做 HKDF 相矛盾；各类槽合法字段无表 | 改为"按 kind 取值"并新增**每类槽合法字段表**；写死"明文模式 ⇔ 槽条件"等价式 |
| D6 | §4.2 flags | bit2"含去重"与 META `dedupe_id` 重复，且在明文超块向无钥者泄露去重开关；bit0/bit1 与偏移字段可互相矛盾 | bit2 取消语义、必须为 0；bit0 ==（signature_offset≠0）、bit1 ==（fec_table_offset≠0）；写入 §4.10 第 4 条与 T26 |
| D7 | §4.2 `sb_mac`/reserved | 注称"未来小版本只在 reserved(232 B) 定义字段"，但该区不在 `sb_mac` 与签名覆盖内，违反原则 4 | 明确 reserved 全 0、不得定义安全相关字段；若未来定义须升 `format_version` 并扩展 `sb_mac`/签名范围；`sb_mac` 行改写为准确覆盖范围 |
| D8 | §4.9 不变量 1 / §4.7 | "同一 DEK 下砖号永不重复使用（重写砖→新砖号）"与 §4.7"原地修复（同砖号写回）"字面冲突 | 不变量 1 拆清：任何**新明文**必须用新砖号；按 FEC 原样恢复原字节（同砖号、同密文）属修复而非重加密 |
| D9 | §4.7 | "GF(2^8) 本原多项式与生成矩阵在规范附录给出"是**悬空引用**（无该附录）；FEC 表缺校验规则；无密钥修复未写信任边界 | 写死本原多项式 0x11D、α=2、评估点 \(x_i=\alpha^i\) 与系统 RS 定义，附两组测试向量；补条带合法性校验；新增"无密钥修复信任边界"与 §5.3 第 15 行 |
| D10 | §4.8 / §8 | 签名块"约 5.6 KiB"与字节布局不符（实为 5405 B） | 改为 5405 B（约 5.3 KiB）并列出条目尺寸（102 + 5267 + 4 + 32） |
| D11 | §4.6 / §4.5 | SOLID / CHUNKS / DICTS / XATTR 只有语义没有线格式；帧头没有指向归档内字典的字段（"各帧引用字典"无法落地） | 补四节字节布局；约定 `codec_params[0] = dict_ref`（0 = 无字典，n≥1 → DICTS[n−1]） |
| D12 | §4.6 / §6.4 | "块边界与帧边界对齐"可被读成"每个块边界都是帧边界"，与"帧 ≤ max_frame_raw、块 avg 32 KiB"语义歧义 | 改为"块不得跨帧边界（多块可共处一帧）；帧切分落在块边界上" |
| D13 | §5.2 / §7 / T13 / §4.8 | Android 预算不足写"报 `E_KDF_RANGE`/本地预算错误"（两种含义混用同一码）；签名失败无错误码 | 新增 `0x15 E_LOCAL_BUDGET`、`0x16 E_SIGNATURE`；错误码表升为规范正文 §4.11 |
| D14 | §5.2 | 全篇未写默认 `suite_id`（"首选"含糊） | 明确 1.0 默认 `suite_id=1`（XChaCha20-Poly1305）；suite 2 可选 |
| D15 | §6.2 / §6.3 | "必选解码集 = {STORE, PaktLZ, ZSTD-PASSTHRU}"不含 0x02 PaktLZ-HC，但 BALANCED 1.0 默认正是 0x02；必选过滤器集完全未定义 | 必选解码集补入 0x02（解码同 0x01）；必选过滤器集 = {NONE, DELTA, SHUFFLE, BCJ-X86, BCJ-ARM64}；编码器默认只允许必选集，可选 codec 须显式开关 |
| D16 | §7 第 3 条 / §7.1 | "任何 `name_policy` 下都拒绝大小写/Unicode 归一化冲突"与"`name_policy=0` 可在 Linux/Android 内部存储解出"矛盾 | 新增"安全检查与 name_policy 分工"：安全项一律拒；碰撞按目标文件系统是否大小写敏感处理（`name_policy=1` 出现即格式错误）；新增 T28 |
| D17 | §7.2 / §7.3 | xattr 行一边写"不存、不映射"一边写"见 §4.6 可选节"；Windows 行"不含 `\\?\` 的长路径自动退化为普通路径"费解 | 改写两处措辞：xattr 默认不存、启用可选节才存；Windows 统一 verbatim 前缀、≤260 字符可退回普通路径 |
| D18 | §8 | "资源契约头……占用超块预留区约 100 B"不实（实际使用固定字段，不占保留区） | 改为"复用超块固定字段（36/108/112/116 等），零额外块，不占保留区" |
| D19 | §6.4 #1 | 帧级竞争编码没有平局规则，无法保证确定性构建 | 加 tie-break：同体积取 `codec_id` 小者，再取过滤器链字典序小者 |
| D20 | §6.5 / §4.2 表 | 资源契约未区分 KDF 内存/清单解析内存边界；复核值只提一处 | 明确 `max_decoder_mem_kib` 不含 KDF 内存（由 KeySlot 参数给出）与清单解析；解锁后复核 `pad_unit` 与 `max_decoder_mem_kib` 两个复核值 |
| D21 | 新增 §17 | 缺少系统性实现优化指引 | 新增"实现优化建议"11 条（只改实现不改格式），每条带验收口径 |
| D22 | §13 | 缺 v0.5 回归用例 | 新增 T22–T28 七条（签名范围、pad_unit、RS 向量、追加世代、flags 等价、字典引用、name_policy=0 碰撞） |

> **v0.5 未变更（经复核确认自洽）**：所有域分离标签的结构与用法（标签前缀按 v0.6 品牌改为 `pakt/`，长度见 M0 v0.3 §2.1）；`BrickHeader` 16 B；`FrameHeader` 与 M0 STORE 示例 `00 00 00 00 05 05`；KeySlot 布局与 `slot_len = 58+L+P`、收件人 payload 1168 B；`sb_crc32c` 覆盖 0..140；Merkle 规则；`MAX_FRAME_RAW`/`MAX_BRICK_STORED` 容量自洽（16 MiB + 帧头 + 64 KiB 填充 + 16 B 标签 < 20 MiB）；32 位禁令与三平台分级。附录 A/B/C 为历史记录，其中与 v0.5 冲突的旧表述（如"签名范围 [0,240)""flags bit2 去重"）以本附录为准。

---

---

## 附录 E：v0.6 → v0.7 修订记录（技术决策收敛）

| 编号 | 位置 | v0.6 的状态 / 问题 | v0.7 的修订 |
|------|------|--------------------|-------------|
| E1 | §4.1 / §4.2 / §4.9 / §4.10 / §3.2 / §17 | 超块只有末尾 512 B 单份，损坏即全失（§15 Q9）；各处 `file_len−512`、`prev_superblock+512` 假设 | 末尾 1024 B = 主超块 + 逐字节相同镜像；两份分别校验，仅一份有效用有效份，都有效但不同 `E_FORMAT`；所有偏移等式改为 `file_len−1024`、追加起点改 `prev+1024`；读取改一次 1024 B；同步 M0 v0.4 实算修正：最小归档 8863→9375 B、清单 85 B |
| E2 | §6.1 / §6.3 / §10 / §11 | 0x11 仅写"xz/LZMA2 块"，载荷边界未写死（H1）；BALANCED 默认指向尚未实现的 0x02，却把 0x11 标为可选（自相矛盾风险） | 0x11 定名 XZ-PASSTHRU 并冻结为单流 XZ（仅 LZMA2 filter、空 `codec_params`、字典上限检查）；升为 1.0 必选解码；BALANCED 1.0 默认用 0x11，PaktLZ-HC 编码器可选、仅实测双胜后切换；新增 T31 |
| E3 | §5.4 / §6.4 / §13 | `--isolate` 只写"单独成帧"，未禁止共享字典/去重，存在跨域相等性泄露（H3） | 隔离三禁：不同域不进同一固实组、不共享字典、不做跨域去重；`--isolate` + `--dedupe` 报 `E_ARG`；新增 T29 |
| E4 | §6.4 / §15 | 字典与去重默认开关未定（Q4/Q12） | 1.0 默认均关：字典仅 `--dict auto` 显式（阈值写死 + 不满足回退），去重仅 M3 `--dedupe` 显式 |
| E5 | §5.1 / §10 / §11 / §13 | 无 `pakt keygen`；bech32 变体与私钥文件格式未定；收件人路径排期不明（H2/Q8） | 写死标准 bech32（HRP `pakt`）、`PAKTKEY1` 2448 B 私钥文件格式、`pakt keygen` CLI；收件人列为 1.0 一级路径，实现排 M2，补 T32 |
| E6 | §5.2 / §6.3 / §10 | suite 2 与 Argon2id 标定、代码签名未决 | CLI 默认不得产出 suite 2；Argon2id 参数保持并在 M1 实测标定；Authenticode/商店上架延后；Windows ARM64 纳入 1.0 必发 |
| E7 | §7 / §15 | `name_policy=0` 打包默认不明确；许可待定（Q6/Q17） | 官方打包默认 `name_policy=1`，仅 `--loose-names` 显式产出 0；许可定为规范 CC-BY-4.0 + 代码 MIT OR Apache-2.0 |
| E8 | §13 / §11 | 测试缺 `--isolate`、镜像超块、XZ 透传、keygen；M1/M2 范围不匹配新决策 | 新增 T29–T32；T7/T25/T27 同步镜像与 XZ；M1 纳入 XZ 与 `--loose-names`，M2 纳入 keygen/收件人且 PaktLZ-HC 编码器降为可选；总人周不增 |
| E9 | §12 | 新依赖与新偏移风险未挂账 | 新增 R20（XZ 依赖与供应链）、R21（镜像偏移/向量残留） |
| E10 | §4.10 第 6 条 | `slot_len ≥ 58+label_len+payload_len` 与 §4.4 的布局等式矛盾，允许尾随未认证字节 | 改为严格等式 `slot_len == 58 + label_len + payload_len`，消除记录边界歧义 |

> **v0.7 未变更（经复核确认自洽）**：密码原语与域分离标签；KeySlot 布局（收件人 payload 1168 B）；SignatureBlock 5405 B 与覆盖范围 `[0,272)`；BrickDirectory 16 B 条目明文；FEC GF(2^8) 0x11D 规则与向量；`MAX_FRAME_RAW` 16 MiB / `MAX_BRICK_STORED` 20 MiB；32 位永久排除；三平台支持分级。

---

*— Pakt · PAKT-1 v0.7 草案完 —*
