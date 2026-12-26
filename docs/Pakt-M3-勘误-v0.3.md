# Pakt — M3 勘误与实施约定 v0.3

日期：2026-12-23
状态：E-M3-03、E-M3-04 和 E-M3-05 已冻结。M3-S2a–S2f 和 S3a–S3c 已随 `7d02f34` 推送；S3d 历史槽清零已在本地实现；S3e 待办。不修改任何既有冻结字节。
依据：`docs/Pakt-格式项目规划与技术规格-v0.7.md`、`docs/M3范围冻结-v1.md`、`docs/M2签核记录-v1.md`、`docs/Pakt-M2-勘误-v0.2.md`、`docs/M3交接清单-v1.md`

> 公开文档说明（2026-12-25）：文中提到的内部规划、证据、进度、基准、fuzz 与签核文档已从公开仓库当前树移除，可在 Git 历史中查阅；本勘误的字节与错误码口径不变。

规则：本文件只记录 M3 首批（签名、FEC/repair、rekey）的口径、字节冻结草案与实测结论；不修改 `docs/spec-pakt-1.md`、`vectors/v0..v6` 或 22 个冻结错误码。每个子步必须先冻结对应 E-M3 条目，再实现并生成新 `vector_set`。

## 0. 变更记录

- 2026-12-23 M3-S0：建立本文件；登记 M3 首批范围边界（E-M3-01..07）；SignatureBlock、FEC/repair、rekey 的精确字节/CLI/错误映射分别列为 **待 M3-S1/S2/S3 冻结**；M3-S0 不写实现代码、不改依赖/规范/向量/错误码集合。
- 2026-12-23 M3-S1 前置：**冻结 E-M3-03**（SignatureBlock 校验、`PAKSIGN1` 签名密钥文件、`sign-keygen`/`pack --sign-key`/`sign`/`verify --trust` 语义、签名写入顺序与错误映射）；实现与 `vectors/v7` 以本节为准。E-M3-04/05 仍未冻结。
- 2026-12-23 M3-S1 落实：按 E-M3-03 实现 SignatureBlock/`PAKSIGN1`/双签验签/CLI 接入，落盘 `vectors/v7` 与独立 Python、CLI 负向测试与 `fuzz-signature-block`（10^6），错误码覆盖表更新为 22/22；本地门禁全过（Windows 251 tests）、`cargo deny` 四类 ok、`cargo audit` 86 deps 0 漏洞；详见 E-M3-03.6。
- 2026-12-23 M3-S1 闭合：已推送 `19c800b`/`d6324db` 至 `origin/main`；CI run `51231463344` 三作业全绿；本机 WSL Ubuntu-26.04 与云主机 Linux 实跑 `cargo test --workspace --locked` 255 passed / 0 failed（`cfg(unix)` 符号链接用例通过）、fmt/clippy/release、Rust/Python v0–v7、`fuzz-signature-block` 10^6 全过；M3-S2 与 M3-S3 待开始，E-M3-04/05 未冻结。
- 2026-12-23 M3-S2a：**冻结 E-M3-04**（FEC 表 `4+64N` 布局与规格 v0.7 §4.10 多重 64 冲突处置、条带切分与数据→PARITY→清单砖序、`pack --fec`/`--fec=K,R` 与 `repair` CLI、无密钥/有密钥修复语义、64 KiB 流式/分块预算、错误映射表、`vectors/v8` 与 fuzz 计划）；仅文档冻结，未改源码/依赖/`vectors/v0..v7`/22 错误码；E-M3-05 仍待 M3-S3 冻结。

- 2026-12-23 M3-S3a：E-M3-05 文档冻结，接口复核修正目录条目为 16 B，明确保护模式约束、原子无覆盖发布与收件人公钥侧回读范围；本次仅冻结设计。

- 2026-12-23 M3-S4a：E-M3-01.1 记录当时的 CLI 默认 STORE 与 BALANCED 档默认 XZ；该次仅澄清表述。
- 2026-12-23：用户明确选定 PaktLZ FAST 作为普通 CLI 默认；E-M3-01.2 登记该有意变更，只替换普通 CLI 默认，不重定义 BALANCED。
- 2026-12-26：在 E-M3-01.2 下补登 **E-M3-01.2.1**：非竞争 PaktLZ 下大于 64 KiB 的数据帧增加 64 KiB 预检与整帧 STORE 回退（平局归 STORE）；≤64 KiB 数据帧、`--compete`、纯 codec 编码器、PZL1 位流、格式字节、冻结向量、公开选项结构体字段与依赖均不变。
- 2026-12-26：在 E-M3-01.2 下补登 **E-M3-01.2.2**：`--compete` 竞争归档统一 4 MiB 帧（使 PaktLZ FAST 在每帧都参与竞争），并对大于 64 KiB 的帧增加 64 KiB 样本 STORE 快速退出——所有非 STORE 候选样本都不严格优于 STORE 样帧时直接写 STORE，不再整帧编码 Zstd/XZ/PaktLZ；平局归 STORE。非竞争行为、纯 codec 编码器、PZL1 位流、格式字节、冻结向量、公开选项结构体字段与依赖均不变。
- 2026-12-26：在 E-M3-01.2 下补登 **E-M3-01.2.3**：非竞争显式 `Codec::Xz` 对大于 64 KiB 的帧应用与 PaktLZ 相同的 64 KiB 前缀预检与整帧 STORE 回退（预检用 64 KiB 字典与当前 `xz_profile`；完整 XZ 帧严格小于无过滤 STORE 帧才保留，平局归 STORE）；≤64 KiB 小帧与 `--compete` 不变，读取端/格式/向量不变。
- 2026-12-26：在 E-M3-01.2 下补登 **E-M3-01.2.4**：实验性 `XzProfile::Balanced` 从初版 preset 3（Fast+HC4）重定义为 Normal 模式 + HC4 匹配器 + `nice_len=32` + 自动深度（以 preset 5 为种子，字典仍按帧/样本大小覆盖）；`Max`/`Fast`/默认档与 `--compete` 默认策略不变，仍为标准单 Block CRC64 `.xz`，读取端/格式/向量不变。

## 1. 基线与适用范围

- M2 已签核并关闭：`main@3dd4fcd` 与 `origin/main` 同步；实现/证据提交 `f41d33f` 的 CI run `51217081319` 全绿；纯文档提交 `3dd4fcd` 的 CI run `51218341102` 三作业全绿（supply-chain 01:26:56Z、ubuntu 01:30:17Z、windows 01:32:12Z 完成）。
- M0 冻结规范 `docs/spec-pakt-1.md` 与 `vectors/v0/`、`vectors/v1/` 自 `33102e3` 无 diff；M2 冻结向量 `vectors/v2..v6` 不改。M3 新向量按 `v7`=签名、`v8`=FEC/repair、`v9`=rekey 预分配（只增不复用）。
- 本文件在 M3-S0 只做范围与设计审查记录；未冻结的字节/CLI/错误映射不得先写实现或生成向量。

## 2. M3 实施边界条目

### E-M3-01 首批范围、优先顺序与默认不变量（M3-S0 冻结）

- M3 首批只包含三项：**M3-S1 签名**、**M3-S2 FEC/repair**、**M3-S3 rekey**；随后 M3-S4 全量回归/签核/交接。其余规格 v0.7 M3 候选全部暂缓并写入 `docs/backlog.md`：Shamir、硬件密钥槽 `slot_kind=5`、CHUNKS/`--dedupe` 实现、追加新砖的增量快照与历史世代视图、COVER 迷雾砖、0x02 HC 编码器、suite 2、PaktCM、`pakt-core`/`pakt-host` 拆 crate、Android/JNI/SAF、macOS/iOS、coverage-guided/24h fuzz、外部审计与发布工程。
- 默认与兼容不变量（整个 M3 首批必须保持）：
  1. 既有 v0–v6 与 M2 生成的默认/哈希/字典/固实/多线程归档继续可读。保持同选项下的既有编码行为；普通 CLI 默认 codec 的显式决策例外见 E-M3-01.2。
  2. `content_hash` 默认开、`--dict auto`/`--dedupe` 默认关、`--threads` 默认 1、`--isolate` 三禁与 `--isolate --dedupe` 的 `E_ARG` 不变；`--dedupe` 在 M3 首批仍为 no-op（不改变字节）。
  3. FEC 与签名默认不启用；新增能力只能由显式选项触发。
  4. 22 个冻结错误码集合与退出码规则不变（不加不改）；`0x16 E_SIGNATURE` 在 M3-S1 补齐运行时触发与负向断言，目标为 22/22 可运行时触发。
  5. 不静默弱化 M1 E10 按成员提取的认证边界；新能力/新选项的认证边界写入文档与负向测试。
- 顺序纪律：每个子步先在对应 E-M3 条目冻结字节/CLI/错误映射/预算，再实现、生成 `vectors/v7+`、独立 Python 校验、负向与确定性 fuzz；每步全绿才进下一步；发现规格冲突先停码改勘误/范围，不先绕过。

#### E-M3-01.1 CLI 默认与 BALANCED 档位（M3-S4a 勘误）

- 依据 [E-M2-04 与 E-M2-04.1](Pakt-M2-勘误-v0.2.md#e-m2-04-帧级竞争编码与默认档)，`aef7d0d` 基线的 `pakt pack` 不传 `--codec` 且未启用 `--compete` 时，CLI 当时沿用 M2 的 `0x00 STORE`；BALANCED 档保留设计默认 `0x11 XZ-PASSTHRU`，不是 CLI 的隐式默认。`--compete` 仍显式启用，写入 `META.tier_id=2`，各帧的实际 codec 仍由竞争结果决定，并不强制使用 XZ。
- 本条澄清 D-M3-05 的表述，不变更默认值、实现、现有归档字节或冻结向量；V6.00/V6.01 是固定元数据下的明文 STORE 回归夹具。参见 S4a 默认档回归证据。

#### E-M3-01.2 普通 `pack` 默认改为 PaktLZ FAST（2026-12-23）

- 用户明确选择默认压缩，采用已支持的 `0x01 PaktLZ FAST`（`META.tier_id=1`，最大帧 4 MiB、窗口 8 MiB）。未传 `--codec` 且未启用 `--compete` 时，行为与显式 `--codec paktlz` 相同；新归档字节和数据帧布局可与原默认不同。`--dict auto` 仍需显式开启；在此默认下按 PaktLZ 规则处理。
- 显式 `--codec store` 仍选 `0x00 STORE`，`zstd`、`xz` 等显式选项不变。启用 `--compete` 时保留原候选和 `tier_id=2`；未指定 `--codec` 时保留原内部 STORE 选择（含 `--dict auto` 时的回退），不隐式启用 PaktLZ 字典。BALANCED 设计档仍为 `0x11 XZ-PASSTHRU`。
- 只切换 CLI 默认；库 `M1PackOptions::default()`、既有归档读取、冻结格式及向量 v0–v9、错误码和依赖不改。回归覆盖默认/显式 PaktLZ 的帧头和压缩 payload 一致、显式 STORE、竞争模式仍用原帧上限和隐式字典回退，以及校验/提取往返。
- 2026-12-26 更新：上一条中“竞争模式仍用原帧上限”为 2026-12-23 当时口径；竞争模式帧上限与样本快速退出自 2026-12-26 起按下方 E-M3-01.2.2 调整（4 MiB 帧，不再使用 8 MiB 帧上限）。

##### E-M3-01.2.1 非竞争 PaktLZ 的 STORE 预检与整帧回退（2026-12-26）

- **动机与边界**：PaktLZ FAST 面向通用可压语料；对已编码的 H.264/H.265/AV1 视频、JPEG 或已压缩流，逐 4 MiB 帧跑完整 PaktLZ 编码既慢（实测 8.82 GiB 已编码媒体混排文件仅省约 0.63%，耗时却是直接存储的数倍），又因 PZL1 固定头/熵编码开销产生约千分之几的体积膨胀。PAKT-1 砖内本来就允许逐帧不同 `codec_id`（`--compete` 即如此），无需改格式即可让压不动的帧写 `STORE`。
- **生效条件（同时满足）**：非竞争（`options.compete == false`）、当前选定 codec 为 `M1Codec::PaktLz`（CLI 未传 `--codec` 的默认 `pack`、显式 `--codec paktlz`，以及库 `PackOptions { codec: Codec::PaktLz, compete: false, .. }`）、且当前数据帧原始长度 `raw.len() > 65,536`（64 KiB）。作用入口为唯一数据帧编码函数 `encode_data_frame`，因此覆盖 `pack_paths`（及 `*_with_control`）、`PushArchiveWriter`（流式普通帧与固实组帧）和内存构建器。
- **两步确定性规则**：
  1. **64 KiB 预检**：取 `raw[..65536]`，先应用 `options.filters`（与正式编码相同的过滤器链），再按当前字典引用 `dict` 调用 PaktLZ FAST 帧体编码（`window_log` 等参数与正式一致）；若所得压缩体长度 **严格小于 65,536 字节**则放行完整 PaktLZ 编码，否则直接写 `STORE` 帧。预检过滤器或预检编码返回错误时不跳过、吞掉预检结果并走完整正式编码路径，让正式编码给出权威结果（错误映射不变化）。默认不使用百分比魔数阈值（避免把有真实约 3% 收益的临界文本误判为不可压）。
  2. **整帧比较回退**：预检通过后，分别编码完整 PaktLZ 帧 `paktlz_frame` 与 `STORE` 帧 `store_frame`，**仅当 `paktlz_frame.len() < store_frame.len()`（完整帧字节长度，含各自帧头，严格 `<`）才选 PaktLZ，平局或更大一律选 `STORE`**。`STORE` 候选始终按 `FilterChain::empty()`、`dict=None`（`dict_ref=0`）编码，因此回退帧头满足 `codec_id=0x00`、`filter_count=0`、`dict_ref=0`、`body_len == raw_len`，帧字节与同样原始数据的直接 `STORE` 编码完全一致。
- **明确不变项**：
  - `raw.len() <= 65,536` 的小数据帧完全走原 `encode(selected, raw)`，与改动前 PaktLZ 逐字节一致。设这条界线的原因：64 KiB 以下的帧从固定 PZL1 表头开销中获益极小，而既有黄金向量 `vectors/v3/V3.02` 的小固实帧（约 235 B，带字典）恰因 PZL1 表头略大于 STORE；设 64 KiB 界线后 `vectors/v0..v9` 无需任何修改、重生成逐字节相同，同时视频/大文件产生的 4 MiB 数据帧全部落在优化区间。
  - 库默认 `PackOptions`/`M1PackOptions` 的 `codec` 仍为 `Store`；`--codec store/zstd`、实验变体 `PaktLzHc`（`0x02`，不进任何自动候选）均不变；显式 `--codec xz` 的 >64 KiB 帧预检/回退自同日 E-M3-01.2.3 起生效（≤64 KiB 小帧与纯编码器函数不变）。`--compete` 自带 STORE/PaktLZ/Zstd/XZ 候选与 64 KiB 样本排名；其帧上限与样本快速退出自 2026-12-26 起以 E-M3-01.2.2 为准（不再维持本条目最初记录时的旧竞争行为）。
  - `paktlz::encode_fast*`、`encode_frame_body*`、`encode_m1_frame*` 纯 codec 函数与 `pakt bench codec` 基准完全不变（编码器 Oracle 字节摘要不变）；`META.tier_id` 仍为 `1`（档位/策略标签，读取端按各帧自身帧头 `codec_id` 分派，与 `--compete` 混合 codec 砖同理；`manifest.rs` 仅校验 `tier_id <= 3`）。CLI 默认 `pack` 与显式 `--codec paktlz` 仍走同一分支，同输入与相同 META（含创建时间戳字段）下归档逐字节相同；CLI 每次运行会写入当前 META 创建时间戳，因此两次独立 CLI 打包的整归档字节与整档 SHA-256 通常不同，但各数据帧的编码结果（帧头参数与压缩码流）逐字节确定可复现。
  - 公开选项结构体（`PackOptions`/`M1PackOptions`）不新增字段（`M1PackOptions` 保持 `Copy`）、无新 CLI 参数、无新第三方 crate、`Cargo.lock` 不变；22 个冻结错误码、AEAD/Merkle/content_hash、字典表 `DICTS` 与 FEC 布局均不改。
  - **容器开销说明**：非竞争 PaktLZ 的分帧粒度仍为 `max_frame_raw = 4 MiB`（砖原始跨度上限也按该参数累计），所以整包全是 STORE 回退帧时，数据砖数量仍多于 `--codec store`（后者按 8 MiB 帧/砖切分），归档总字节可能比纯 `--codec store` 多出部分砖对齐填充/砖目录开销（按 4096 B 对齐填充估算上限约每多 1 砖 +4 KiB、4 MiB 粒度下约 +0.05% 量级；因保留的可压帧仍会节省字节，实测整包在视频语料上反而小于纯 STORE）。**帧体本身零压缩膨胀**（回退帧 `body_len == raw_len`），若调用方要求字节级最小体积与最少砖数，显式 `--codec store` 仍是最佳路径。

##### E-M3-01.2.2 竞争模式的 4 MiB 帧与 64 KiB 样本 STORE 快速退出（2026-12-26）

- **动机与问题**：旧 `--compete` 使用 8 MiB 帧上限，而 PaktLZ FAST 的整帧限制为 4 MiB，导致 8 MiB 整帧里 PaktLZ 候选被跳过，实际只剩 STORE、Zstd（level 3）和 XZ（preset 6、8 MiB 字典）在竞争；同时旧流程即使在 64 KiB 样本阶段已经看出所有非 STORE 候选都压不过 STORE，也会继续对整帧运行 Zstd/XZ。对已编码视频/图片这类高熵数据，整帧 XZ 的代价最大：223 MiB 视频小样 5 轮中位从新逻辑非竞争 PaktLZ 的 1.57 s / STORE 的 1.00 s 恶化到 `--compete` 的 92.53 s。
- **方案选择（改竞争策略，不扩展 PaktLZ 到 8 MiB）**：选择把竞争归档的有效帧上限收敛到 4 MiB，而不改 PaktLZ FAST 编码器的 4 MiB 契约。理由：`E-M2-02` 已冻结 PZL1 FAST 的单帧范围 1..=4 MiB，编码器对 >4 MiB 硬拒绝，扩展会触及冻结口径、独立实现假设及编码器 hash 表内存（8 MiB 原始帧约为 4 MiB 帧的两倍表内存）；改竞争帧上限不动线格式、编码器位流或读取端，旧读取端也能按超块 `max_frame_raw` 正常读取新的 4 MiB 竞争归档。代价：`tier_id=2` 竞争归档相对旧版布局/字节改变（无冻结向量依赖 `--compete`，`vectors/v0..v9` 不变）；可压语料上 XZ 的最大上下文/字典范围从 8 MiB 变为 4 MiB；4 MiB 帧粒度使容器砖数略增。
- **生效条件与帧上限**：`options.compete == true` 时，经 `encode_data_frame` 覆盖 `pack_paths`（含 `*_with_control`）、`PushArchiveWriter`（含流式/固实组帧）和内存构建器；有效 `max_frame_raw = min(调用方上限, 4 MiB)`（`pack_paths`/`PushArchiveWriter` 直接设置 4 MiB；`validate_competition` 仍保留原有调用方上限 ≤8 MiB 与 24 MiB 预算校验，随后 `with_effective_frame_cap` 收敛到 4 MiB）。`META.tier_id=2` 与各帧头记录实际 `codec_id`/`codec_params`/过滤链的方式不变。
- **64 KiB 样本 STORE 快速退出（仅 `raw.len() > 65,536` 字节的帧）**：
  1. 候选集合仍为 STORE、PaktLZ、Zstd、XZ，各含空过滤链与显式 `options.filters`（非空时）；字典只给匹配其 codec 的候选，其余 `dict_ref=0`。
  2. 先对全部非 STORE 候选在 `raw[..65536]` 上按原有方式编码完整样本帧并记录字节长度；XZ 样本改用 `max_frame_raw = 65,536` 计算样本字典（64 KiB 字典），避免仅为探测给每帧分配 4 MiB 整帧字典（XZ 不使用归档字典）；样本帧不写入归档。
  3. 计算无过滤 STORE 样帧的完整帧字节长度（含帧头）；若所有非 STORE 候选的样本帧长度都 **`>= STORE` 样帧长度**（即没有任何候选严格优于 STORE，平局归 STORE），候选集直接收为 `[store]`，只对完整 `raw` 生成标准 STORE 帧并走原有预算检查/解码复验，跳过整帧 PaktLZ/Zstd/XZ 编码；不再按样本大小直接写出未经验证的压缩帧。
  4. 若有候选样本严格小于 STORE 样帧，则沿用原有规则：取样本排名前两位的非 STORE 候选 + STORE 做整帧编码、预算检查、生产解码器往返复验与严格字节长度/tie-break 比较。样本编码返回错误时仍按错误上报，不把失败吞成 STORE。
- **小帧与不变承诺**：
  - `raw.len() <= 65,536` 的帧仍全候选实测，不走样本快速退出；`raw.len() > 4 MiB` 的 PaktLZ skip 守卫保留作低层兜底，但正常竞争路径已不会产生 >4 MiB 帧。
  - 非竞争路径（默认 `PackOptions::default().compete == false` 与 E-M3-01.2.1）完全不受影响；纯编码器 `paktlz::encode_fast*`、`encode_frame_body*`、`encode_m1_frame*`、PZL1 位流、`pakt bench codec` 与编码器 Oracle 不变；`PackOptions`/`M1PackOptions` 字段、公开函数签名、22 个冻结错误码、`Cargo.lock` 与 `vectors/v0..v9` 均不变；`--dict auto`、固实组、FEC、签名与加密容器布局不变，混合 codec 砖仍由各帧 `codec_id` 分派。
  - 新旧读取兼容：新版可读取旧版 8 MiB 竞争归档（按超块/帧头）；旧版读取端可读取新版 4 MiB 竞争归档（PAKT-1 解码上限 16 MiB，帧头自描述）。
- **测试与实测**：新增/更新的测试覆盖 4 MiB 竞争帧上限（`pack_paths`、`PushArchiveWriter`、内存构建器与 CLI `inspect` 断言 `max_frame_raw: 4194304`），以及 512 KiB 随机数据在显式过滤链下直接落标准 STORE 帧、可压 860 KiB 文本仍正常竞争胜出并可往返、≤64 KiB 小帧仍往返的快速退出单测。合成基准（Windows i5-10400、release、`--plaintext`、热缓存，预热后连续 5 次墙钟）：64 MiB 随机不可压数据 `--compete` 中位约 0.530 s（逐次 0.507–0.545 s；归档 67,180,399 B），同数据 `--codec store` 中位约 0.335 s（归档 67,147,247 B）；64 MiB 重复文本 `--compete` 中位约 0.412 s（归档 13,519 B），同数据 `--codec store` 中位约 0.073 s（归档 5,383,327 B）。新逻辑下 64 MiB 随机数据 `verify` 通过、解包 SHA-256 与源一致；真实 108 文件规模本轮未复测，量级以小规模合成基准与旧 3 视频小样对照为限。

##### E-M3-01.2.3 非竞争显式 XZ 的 STORE 预检与整帧回退（2026-12-26）

- **动机与边界**：显式 `--codec xz`（或库 `Codec::Xz` 且 `compete: false`）此前对每帧直接完整运行 XZ；对已编码视频/图片/随机数据，即使将 preset 从 6 降到 3 或 1，编码耗时仍与高压缩档几乎相同且压不动（合成 8 MiB 随机数据三档均约 3.38 s），还会因 XZ 流头/尾与容器填充使归档略大于原始输入。该路径应像非竞争 PaktLZ 一样先在 64 KiB 前缀上判断是否值得整帧 XZ，不值得则直接写标准 STORE 帧。入口仍为唯一数据帧编码函数 `encode_data_frame`，覆盖 `pack_paths`（含 `*_with_control`）、`PushArchiveWriter`（普通帧与固实组帧）与内存构建器。
- **生效条件**：`options.compete == false`、当前选定 codec 为 `M1Codec::Xz`、且当前帧 `raw.len() > 65,536` 字节。≤64 KiB 小帧完全保持原直接 XZ 编码（保护小向量/小固实帧，逐字节不变）。
- **两步确定性规则**：
  1. **64 KiB 预检**：取 `raw[..65536]`，先应用 `options.filters`，再以 `max_frame_raw = 65,536`（因此 XZ 字典为 64 KiB，避免为探测分配 8 MiB 字典）和 `options.xz_profile` 编码 XZ 帧体；仅当帧体长度 **严格小于 65,536 B**（即完整 XZ 样帧严格小于 STORE 样帧，固定帧头相互抵消；平局归 STORE）才进入完整编码，否则直接写标准无过滤 STORE 帧。预检应用过滤器或编码出错时视为放行（交由完整正式编码报告权威结果），不把错误吞成 STORE。
  2. **整帧比较**：预检通过后编码完整 XZ 帧（应用 `options.filters`、`options.xz_profile` 与按 `max_frame_raw` 计算的字典），与无过滤 STORE 帧的精确字节长度比较；**仅当 `xz_frame.len() < store_frame.len()` 才保留 XZ，平局或更大一律写标准 STORE 帧**（`codec_id=0x00`、`filter_count=0`、`dict_ref=0`、`body_len == raw_len`，与直接 STORE 编码逐字节一致）。
- **不变承诺**：`--compete` 候选/样本/预算逻辑、`--codec store/zstd`、非竞争 PaktLZ 预检、`PaktLzHc`、纯编码器函数（`encode_frame_body*`、`encode_m1_frame*`、`paktlz::encode_fast*`）、PZL1 位流、`META.tier_id` 规则、`vectors/v0..v9`、22 个冻结错误码、格式字节、加密/FEC/签名/字典/固实组布局全部不变；`PackOptions.xz_profile` 是上一小步已公开的字段，本步不再新增字段/CLI 参数/依赖。所有档位输出仍是标准单 Block、LZMA2、CRC64 `.xz` 流，读取端零改动；旧版读取端也能读取包含 `STORE`/`0x11` 混合帧的归档。
- **测试与验证（精简）**：新增 `archive::tests::xz_noncompete_store_probe_and_fallback_rules`（大随机帧直接 STORE、随机帧配 delta 过滤仍回退无过滤 STORE、可压文本与直接 XZ 编码逐字节一致并可往返、`XzProfile::Fast` 同时作用于预检与整帧、精确 64 KiB 不进策略而 64 KiB+1 进入、前缀可压/尾部随机可往返、≤64 KiB 小帧保持直接 XZ）与 `s2_public_api::xz_incompressible_frames_fall_back_to_store_through_public_options`（公开 `pack_paths` 下 256 KiB 随机 XZ 归档与 STORE 归档等长、可压文本 XZ 严格更小、verify/提取通过）。短基准（Windows i5-10400、release、`--plaintext --no-progress`、热缓存、新进程墙钟）：8 MiB 随机数据 `--codec xz --xz-profile max` 改造前单次 3.391 s，新逻辑 `max`（n=3 中位 0.095 s）/`balanced`（n=2 中位 0.091 s）/`fast`（n=2 中位 0.104 s）均直接落 STORE，归档 8,397,983 B 与直接 `--codec store`（n=3 中位 0.090 s、8,397,983 B）等长；8 MiB Rust 源码 `--codec xz max` 新逻辑 2.466 s / 308,431 B 对比改造前 2.441 s / 308,431 B（各 n=3），保持完整 XZ 且长度一致。Windows 上通过 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、上述定向测试与既有 PaktLZ/竞争/CLI 定向回归、release 重新构建与 `pakt-vectors check vectors/v0`–`v9`；未重跑 workspace 全量、WSL、rustdoc、MSRV、独立 Python 与 fuzz。

##### E-M3-01.2.4 `XzProfile::Balanced` 重定义为 Normal+HC4 中间档（2026-12-26）

- **动机**：初版 `Balanced`=preset 3 实际使用 Fast 模式 + HC4，与 `Max`（Normal BT4 nice64）之间速度/压缩率跨度大；旧重复日志语料出现 +78% 体积代价。需要补一个仍保持 Normal 最优解析、但用更便宜匹配器的中间档，使三档形成 `Max`（最慢最小）→`Balanced`（约 1.6–5× 提速、体积 +3.8%–9.3%）→`Fast`（最快）的梯度。
- **参数调整**：`XzProfile::Balanced` 的种子预设由 3 改为 5，并显式覆盖 `mode = EncodeMode::Normal`、`mf = MfType::Hc4`、`nice_len = 32`、`depth_limit = 0`（`lzma-rust2` 在 0 时按 `4 + nice_len/4 = 12` 计算自动深度）；字典仍由帧/样本 `max_frame_raw` 计算并在构造选项时覆盖（`xz_encoder_options`）。`Max` 仍为 preset 6（Normal BT4 nice64，默认，历史字节不变）；`Fast` 仍为 preset 1（Fast HC4 nice128）；`XzProfile::preset()` 返回种子预设 6/5/1。`--compete` 默认仍 `Max`，仅显式 `--xz-profile balanced` 才改变 XZ 候选样本/整帧编码。
- **不变承诺**：只改变显式 `--xz-profile balanced` / `PackOptions.xz_profile = XzProfile::Balanced` 的 XZ 编码字节；所有档位仍输出标准单 Block、单 LZMA2、CRC64、无尾部填充 `.xz`，帧头/读取端/格式/`vectors/v0..v9`/22 错误码/依赖/CLI 参数/公开字段均不变；`Max` 与 `Fast` 输出逐字节不变。`PackOptions.xz_profile` 为前序实验入口已有字段；Opakt 继续精确 pin crates.io `0.0.0-preview.2` 不受本地实验分支影响。
- **测试与短基准**：更新 `codec::tests::xz_profiles_roundtrip_and_default_keeps_legacy_bytes`，断言三种档位的种子 preset（6/5/1）及 `xz_encoder_options` 对 Balanced（Normal/HC4/nice32/depth0/8 MiB）、Max（Normal/BT4/nice64）、Fast（Fast/HC4/nice128）的字段；三档往返与旧 `Balanced` 变更不影响 Max/Fast 字节。CLI 基准（Windows i5-10400、release、`--plaintext --no-progress`、热缓存、n=3 中位，8 MiB 切片）：

  | 语料 | `max` | 旧 `balanced`(p3) | 新 `balanced`（Normal HC4 n32） | `fast` |
  | --- | --- | --- | --- | --- |
  | Rust 源码 | 2.456 s / 308,431 B | 0.330 s / 345,295 B | 0.502 s / 337,103 B | 0.247 s / 369,871 B |
  | 文档/文本 | 2.308 s / 971,983 B | 0.683 s / 1,119,439 B | 1.131 s / 1,045,711 B | 0.425 s / 1,176,783 B |
  | 变化日志 | 4.260 s / 1,418,399 B | 1.579 s / 1,741,983 B | 2.642 s / 1,471,647 B | 0.634 s / 1,799,327 B |

  读表：新 `balanced` 相对 `max` 在源码/文档/日志上分别快 4.9×/2.0×/1.6×，归档 +9.3%/+7.6%/+3.8%；相对旧 preset3 在日志上小 15.5% 但慢约 1.67×；`fast` 保留最快档。新 `balanced` 归档 `verify` 通过。Windows 上通过 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、定向测试、release 重建与 `pakt-vectors check vectors/v0`–`v9`；未重跑 workspace 全量、WSL、rustdoc、MSRV、独立 Python 与 fuzz，真实 108 文件媒体语料未复测。

### E-M3-02 M3 子步验收与证据口径（M3-S0 冻结）

- M3-S1 签名：`vectors/v7` + 独立 Python + 负向/fuzz；`E_SIGNATURE` 运行时负向覆盖；新依赖精确 pin、许可证/审计/MSRV 通过；签名密钥文件与 `pakt sign`/`verify --trust` 语义在 E-M3-03 冻结。
- M3-S2 FEC/repair：`vectors/v8` + 独立 Python + T12/T24 相关正负向 + fuzz；无密钥擦除/有密钥定位边界、修复后校验、预算与错误映射在 E-M3-04 冻结。
- M3-S3 rekey：`vectors/v9` + 独立 Python + T25 相关正负向 + fuzz；追加世代布局、`--shred-old-slot` 范围、签名/FEC 组合与 CLI 在 E-M3-05 冻结。
- 性能/体积/内存声明一律原始 JSON + 5 次中位、新进程、区分共享 VM 噪声；不把库调用/CLI/热缓存/持久存储/单线程/多线程混写；无实测不宣称。G1（解码 583.480 MB/s、1.072553×7z）、KDF desktop 669.161 ms、整砖 24,576 KiB 预算与 M2 10 GiB/54.6 MB 线程证据作为回归对照，任何新默认或新特性不得静默回退。
- 新解析面（签名块、FEC 表/条带、rekey 世代链/槽区）各补确定性 fuzz 入口，每入口 ≥10^6 无 panic；不冒充 coverage-guided/24h。新路径逐条补 `docs/错误码负向覆盖表-v2.md`，断言具体错误码而非仅“失败”。

### E-M3-03 SignatureBlock 与双签名（M3-S1 冻结）

#### E-M3-03.1 SignatureBlock 字节布局与签名原语

- **布局（固定 5405 B，逐字节）**：
  - `[0,2)` `u16_le alg_count = 2`；`[2,4)` `u16_le reserved = 0`。
  - 条目 1（Ed25519，`[4,106)`）：`u16_le alg_id = 1`、`u16_le pk_len = 32`、`pk_ed25519[32]`、`u16_le sig_len = 64`、`sig_ed25519[64]`。
  - 条目 2（ML-DSA-65，`[106,5373)`）：`u16_le alg_id = 2`、`u16_le pk_len = 1952`、`pk_mldsa65[1952]`、`u16_le sig_len = 3309`、`sig_mldsa65[3309]`。
  - `[5373,5405)` `key_fingerprint[32] = BLAKE3(pk_ed25519 ‖ pk_mldsa65)`。
  - 解析必须严格按上述偏移与长度，任何其它 `alg_count`/`reserved`/`alg_id`/长度/尾随字节都拒绝；不存在变长扩展。
- **签名消息**：选定超块（主/镜像逐字节相同，任一份等价）的 `superblock[0..272)`（含 `[0,240)` 全部字段、CRC32C、三个结构 hash 与 `sb_mac` 240..272）。两条签名使用同一 272 B 消息，无额外域分离前缀。
  - Ed25519：RFC 8032 纯 Ed25519（`ed25519-dalek` `Signer::sign`，确定性，无 context）。
  - ML-DSA-65：FIPS 204 纯 ML-DSA-65 确定性签名（`ml_dsa::SigningKey::<MlDsa65>::sign_deterministic(msg, &[])`，`rnd = 0^32`，context 为空；验证用空 context）。
  - `key_fingerprint` 使用未加 key 的标准 BLAKE3-256。
- **验证语义**：签名块存在即必须验签；Ed25519 与 ML-DSA-65 两者均通过才有效。验签不依赖密钥/口令。验签顺序与超块 `sb_mac` 的相对优先级见 E-M3-03.5（有签名时先验签、后验 `sb_mac`，以满足 T22：翻转有签名归档的 `sb_mac` 报 `E_SIGNATURE`）。
- **依赖冻结（M3-S1）**：
  - `ed25519-dalek = "=3.0.0"`（BSD-3-Clause，默认 features `fast,zeroize`，rust-version 1.85）。
  - `ml-dsa = { version = "=0.1.3", default-features = false, features = ["alloc", "zeroize"] }`（Apache-2.0 OR MIT，rust-version 1.87）。
  - 二者均加入 `pakt-crypto` 精确 pin；workspace MSRV 1.89、工具链 1.100.1 满足；必须通过 `cargo deny check` 与 `cargo audit --deny warnings`，不通过则停码回退方案而不是放宽策略。禁止自写密码原语。

#### E-M3-03.2 签名密钥文件 `PAKSIGN1`（80 B）

```
offset 0   8   magic = "PAKSIGN1"（ASCII）
offset 8   2   u16_le version = 1
offset 10  2   u16_le kind = 1（Ed25519 seed + ML-DSA-65 seed）
offset 12  4   reserved = 0（4 个 0 字节）
offset 16  32  ed25519_seed[32]（Ed25519 32 B 种子）
offset 48  32  ml_dsa_65_seed[32]（FIPS 204 ξ / ML-DSA-65 32 B 种子）
总长 80 B
```

- 生成：`sign-keygen` 通过 OS CSPRNG（`getrandom`）分别取 32+32 B 种子；不保存展开私钥/公钥；同一对种子可独立复算出相同两把公钥与同一指纹（Ed25519 `SigningKey::from_bytes(seed)`；ML-DSA-65 `SigningKey::from_seed(&seed)`）。
- 解析错误映射（与 `PAKTKEY1` 相同口径）：长度不符/`kind != 1`/`reserved != 0` → `E_FORMAT`；magic 不符 → `E_MAGIC`；version != 1 → `E_VERSION`。输入私钥文件拒绝符号链接；不存在/非常规文件/IO 错误走 CLI I/O 错误（退出码 2）。
- 私钥文件写入：绝不覆盖已有文件（`create_new`）、拒绝符号链接、Unix 权限 0600；失败清理半成品。
- 公钥导出：S1 仅以 32 B `key_fingerprint`（64 位小写十六进制）作为信任锚导出，不额外定义完整公钥文件；完整公钥内嵌在归档 SignatureBlock 中，可与指纹互相校验。
- 指纹文本格式：小写十六进制 64 字符（`[0-9a-f]{64}`）；CLI 输入 `--trust` 接受大小写十六进制 64 字符，按字节比较。

#### E-M3-03.3 CLI 冻结

- `pakt sign-keygen --secret-out FILE [--fingerprint-out FILE]`
  - `--secret-out` 必填：写 80 B `PAKSIGN1`（Unix 0600，不覆盖、拒绝符号链接）；`--fingerprint-out` 可选：写 `hex(fingerprint) + "\n"` 共 65 B ASCII（Unix 0644，不覆盖、拒绝符号链接）；两路径必须不同。
  - 成功时 stdout 仅打印一行 64 字符小写十六进制指纹（与 `keygen` 打印公钥一致）。
- `pakt pack ... --sign-key FILE`
  - 可选；与现有 `--plaintext | -p | --password-file | --recipient` 任一秘密方式组合。提供时在流式打包收尾计算最终超块（含 `flags.bit0=1`、`signature_offset=key_slots_offset+Σslot_len`、`signature_len=5405`、重算 CRC 与 `sb_mac`）后双签，写出 `[bricks][dir][slots][signature 5405 B][SB][SB mirror]`；不提供时字节与 M2 完全一致。
  - 明文归档（`--plaintext`）DEK 为 32 个 0 字节，仍按同一 `sb_mac` 规则签名，允许 `--plaintext --sign-key`。
  - 若 `--sign-key` 文件非法，按 E-M3-03.2 映射错误；不得写出半成品归档。
- `pakt sign ARCHIVE -o OUT (--plaintext | -p PASS | --password-file F | --identity KEYFILE) --sign-key FILE [--threads N]`
  - 先以提供的秘密对 `ARCHIVE` 做完整校验（含既有签名若有；不含 `--trust`，只查自洽）；校验失败按既有错误码退出，不写 `OUT`。
  - `OUT` 必须是与 `ARCHIVE` 不同的路径（否则 `E_ARG`）；通过临时同目录文件+原子替换写出 `OUT`；失败不留下半成品。`--threads N` 语义与 `verify` 相同，仅影响输入校验阶段。
  - 对未签名归档：保留 `ARCHIVE[0, superblock_offset)`（砖/目录/槽区/历史区），在槽区后插入新的 5405 B 签名块，再写新的主/镜像超块；新长度 = 旧长度 + 5405。
  - 对已有签名归档（重新签名/换钥）：保留 `ARCHIVE[0, old signature_offset)`，丢弃旧签名块与旧超块对，写新签名块与新超块对；新长度 = 旧长度（`signature_offset` 不变）。
  - 超块仅修改：`flags |= bit0`、`signature_offset = prefix_end`（槽区末尾）、`signature_len = 5405`，并重算 `sb_crc32c`、`sb_mac`；其余字段（`generation`、`prev_superblock`、`merkle_root`、`total_bricks`、`manifest_*`、`pad_unit`、`brick_dir_offset`、`key_slots_offset`、`key_slot_count`、`max_*`、`fec_table_*`、`brick_dir_hash`、`fec_table_hash`、`key_slots_hash`）原样保留。不改写砖/目录/槽区/历史世代。
  - 签名确定性：同一归档 + 同一 `PAKSIGN1` 重复执行 `sign` 输出逐字节相同；Ed25519/ML-DSA-65 均为确定性签名，故重复运行可逐字节回归。
  - 适用范围：S1 支持 generation ≥ 1 的无 FEC 归档（含已有签名归档重签）；带 FEC 归档（`flags.bit1=1`）在 M3-S2 完成前仍按 `E_SUITE_UNSUPPORTED` 拒绝，S2 再冻结签名+FEC 交互；rekey 与签名交互留 S3（E-M3-05）。（M3-S2d 已实现读取/验签/重签对 FEC 归档的支持，历史 `E_SUITE_UNSUPPORTED` 占位已移除，见 E-M3-04.6。）
- `pakt verify ARCHIVE ... [--trust HEX]`
  - 必须验签（签名块存在时）；无 `--trust` 输出自洽结果但 `signature_trusted: false`；`--trust HEX` 与归档 `key_fingerprint` 逐字节相等才输出 `signature_trusted: true`，否则 `E_SIGNATURE`。对无签名归档提供 `--trust` 亦返回 `E_SIGNATURE`（不得把无签名归档当作受信签名归档）。
  - 有签名归档在 `used_mirror:` 之后新增两行：`key_fingerprint: <64 lowercase hex>`、`signature_trusted: true|false`；无签名归档输出保持既有格式不变。
  - `--trust` 不替代完整性验签，也不改变 `--expect-root` 语义；签名通过但期望根不符仍按 `E_MERKLE`。
- `pakt list` / `pakt extract`：对带签名归档同样验证签名（只查自洽/完整性，不引入 `--trust`）；验签失败按 `E_SIGNATURE` 退出，成功时输出格式不变。`pakt inspect` 仍只做超块结构/偏移展示，不验签。
- 能力边界（与规格 §4.8/§4.10 一致，文档与输出不得夸大）：签名只证明当前超块来源与完整性；**不防整档回滚到更早的已签版本，也不防整段截断后替换成旧版**，防回滚需外部单调记录/`--expect-root` 类锚定。

#### E-M3-03.4 校验顺序与错误映射（全部沿用既有错误码）

有签名归档在 `validate_offsets` 通过后：先解锁 KeySlot（口令/身份错误 → `E_UNLOCK_FAILED`，不泄露签名状态）→ 读取并解析签名块结构（失败 → `E_FORMAT`）→ 校验指纹与双签（失败 → `E_SIGNATURE`）→ 校验 `sb_mac`（失败 → `E_SB_MAC`）。无签名归档仍先 `sb_mac`（`E_SB_MAC`）。

| 触发条件 | 错误码 | 说明 |
|---|---|---|
| `flags.bit0=1` 但 `signature_offset=0`、`signature_len=0`、或槽区末尾≠`signature_offset`、或 `signature_offset+signature_len`≠`file_len-1024` | `E_FORMAT` | `Superblock::validate`/`validate_offsets` 静态拒绝 |
| `signature_len != 5405` | `E_FORMAT` | CLI 签名层在读取前再次校验固定长度 |
| 签名块 `alg_count != 2`、`reserved != 0`、`alg_id` 非 `1,2` 升序、`pk_len`/`sig_len` 不符、尾随/截断 | `E_FORMAT` | `SignatureBlock::decode` 严格结构拒绝 |
| 声明的 `key_fingerprint != BLAKE3(pk_ed25519 ‖ pk_mldsa65)` | `E_SIGNATURE` | 指纹与公钥绑定失败 |
| Ed25519 公钥/签名无效或验签失败（单签篡改、消息被改） | `E_SIGNATURE` | 两签任一失败即拒绝 |
| ML-DSA-65 公钥/签名编码无效或验签失败（单签篡改、消息被改） | `E_SIGNATURE` | 两签任一失败即拒绝 |
| 签名覆盖消息 `[0,272)` 任一字节被改（含 T22：两份超块同偏移翻转 `sb_mac` 并重算 CRC，或直接改超块字段后自洽） | `E_SIGNATURE` | 有签名时签名先于 `sb_mac` 判定，故 T22(a) 有签名报 `E_SIGNATURE` |
| 无签名归档（`flags.bit0=0`）翻转 `sb_mac`（T22(a) 无签名路径） | `E_SB_MAC` | 既有行为不变 |
| 带签名归档签名有效但 `sb_mac` 与 DEK 复算不符 | `E_SB_MAC` | 验签通过后发现 MAC 不符（例如持签名钥未持 DEK 乱签） |
| `--trust` 指纹不等于归档指纹，或对无签名归档使用 `--trust` | `E_SIGNATURE` | 不新增错误码；不属于 `E_ARG`（参数格式合法但信任判定失败） |
| `--trust` 非 64 位十六进制 | `E_ARG` | 参数格式错误 |
| `PAKSIGN1` 长度/kind/reserved 非法 | `E_FORMAT` | 与身份密钥文件同名错误口径 |
| `PAKSIGN1` magic 非法 / version != 1 | `E_MAGIC` / `E_VERSION` | 同上 |
| `sign -o OUT` 与输入 `ARCHIVE` 同路径 | `E_ARG` | 拒绝原地覆盖输入 |

#### E-M3-03.5 验收关联

`vectors/v7`（合法双签归档、单签/双签篡改、指纹不符、结构负向、签名覆盖 `sb_mac` 的 T22 相关负向、重复 `sign` 逐字节一致）；独立 Python 验签（不调用 Rust，Ed25519 + ML-DSA-65 + BLAKE3 指纹）；fuzz 入口解析签名块不 panic（≥10^6）；错误码负向覆盖表更新至 22/22 运行时显式断言；M3-A2。

#### E-M3-03.6 落实记录（2026-12-23，Windows 本地 + WSL Ubuntu + 云主机 Linux；已推送，CI run `51231463344` 全绿）

- 依赖与许可证：精确 pin `ed25519-dalek = "=3.0.0"`、`ml-dsa = "=0.1.3"`（新增传递依赖进入 `Cargo.lock`，`cargo audit` 82→86 crate、0 漏洞；`cargo-deny check` 四类 ok，`sha2 0.10.9`/`0.11.3` 重复依赖按既有 `multiple-versions = "warn"` 策略仅告警）；未手写密码原语。`pakt-crypto/src/signature.rs` 使用确定式 Ed25519 与 ML-DSA-65 签名，并实现 `PAKSIGN1` 编解码/生成/校验（Unix 新建文件 0600、同一路径 `E_ARG`、拒绝符号链接）；`pakt-spec/src/signature.rs` 实现 5405 B `SignatureBlock` 严格编解码/结构校验。
- 运行时/CLI：`crates/pakt-cli/src/signature.rs` 统一归档签名验证（先解锁→签名块结构→指纹/双签→`sb_mac`；无签名直走 `sb_mac`）；`sign-keygen`、`sign`、`pack --sign-key`、`verify --trust` 接线；`sign` 仅支持输出到新文件原子落盘、同路径 `E_ARG`、失败不写半成品、重复对同一归档签名逐字节一致、支持 generation≥1（无 FEC）；`verify` 有签名输出追加 `key_fingerprint: <64 hex>` 与 `signature_trusted: true|false`，无签名保持旧输出；`list`/`extract` 验签但不改输出格式，`inspect` 只展示不验签；带 FEC 标志归档在 S1 仍 `E_SUITE_UNSUPPORTED`（exit 7）。
- 向量/独立实现：`crates/pakt-conformance/src/vectors_v7.rs` 生成 `vectors/v7/`（V7.00 合法签名归档 27,212 B/`signature_offset=20783`/flags 9/指纹 `6ac4905d…f6605`；V7.01 Ed25519 签名单字节翻转；V7.02 ML-DSA-65 单字节翻转；V7.03 指纹翻转；V7.04 结构负向块与 `PAKSIGN1` 负向；V7.05 signed T22；V7.06 重签确定性）；`tools/verify_vectors_v7.py` 以纯 Python 独立实现 Ed25519（RFC 8032）与 ML-DSA-65（FIPS 204）验签及指纹/结构/负向检查（不调用 Rust/第三方密码库），`python tools/verify_vectors_v7.py vectors/v7` → `ALL 7 V7 VECTORS OK`（约 0.45 s）；`pakt-vectors check` v0–v7 全过，v0–v6 原样未改。
- 测试/fuzz/门禁：新增 CLI 签名集成测试 7 项（Windows 本地实跑 6 项，`cfg(unix)` 的 `cli_sign_keygen_and_sign_input_reject_symlinks` 已由 WSL Ubuntu-26.04、云主机 Linux 与 ubuntu-latest CI 实跑通过）、`pakt-spec`/`pakt-crypto` 签名单测与 v7 单测；Windows workspace `cargo test --workspace --locked --offline` **251 passed, 0 failed**（较 M2 基线 239 +12），Linux workspace **255 passed, 0 failed**；`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --offline -- -D warnings`、`cargo build --release --workspace --locked`、`actionlint`、`git diff --check` 通过；release CLI 手工冒烟（`pack`/`sign-keygen`/`pack --sign-key`/`sign`/`verify --trust`）通过。新增 `fuzz-signature-block` 入口（`pakt-fuzz` 新 bin），Windows `target/fuzz/fuzz-signature-block.exe 1000000 0x50414b5400000007` → `iterations=1000000 elapsed_ms=10290 max_len=5405 status=ok`；WSL Linux `elapsed_ms=10572`、云主机 Linux `elapsed_ms=9179`。CI run `51231463344`（创建 02:47:43Z、完成 02:55:09Z）三作业全绿：supply-chain 02:48:12Z、ubuntu-latest 02:52:27Z、windows-latest 02:55:09Z。
- 边界：签名只证明当前超块来源/完整性，不防整档回滚/截断；`--trust` 仅身份信任判定、不替代完整性验签；`verify`/`list`/`extract` 验签依赖 DEK 解锁，因此错密码先于验签报 `E_UNLOCK_FAILED`；`pack --sign-key` 与独立 `pack` 后 `sign` 的归档字节不可直接比较（随机元数据不同），确定性口径仅“同归档同钥重复 `sign` 逐字节一致”；Android/macOS/iOS 未编译未实机；M3-S2/S3 尚未开始。

### E-M3-04 FEC 表、RS(2^8) 条带与原地 repair（M3-S2 冻结）

状态：**E-M3-04 于 M3-S2a 冻结；M3-S2a–S2f 已完成本地实现与验收**（Windows + WSL Ubuntu-26.04，未提交/未推送，远端 CI 未运行）；不改变既有冻结字节、`vectors/v0..v7` 与 22 个错误码。实现与验证详见 E-M3-04.6/04.7。

#### E-M3-04.1 数学、FEC 表字节布局与规范冲突处置

- **GF(2^8) 与 RS**：本原多项式 `0x11D`、本原元 α=2、评估点 `x_i=α^i (i=0..k+r−1)`；对每个字节位置 `t`，将 `(D_0[t],…,D_{k−1}[t])` 视为 `deg f<k` 多项式在 `x_0..x_{k−1}` 的取值，插值后在 `x_k..x_{k+r−1}` 求值得到 r 个校验字节。`k∈[4,64]`、`r∈[1,8]`、`k+r≤255`（本批最大 72，仍显式校验）。规范单字节向量 `k=4,r=2`：`(0x01,0x02,0x03,0x04)→(0xD6,0x36)`；`(0xFF,0x00,0xAA,0x55)→(0x58,0xBD)`。擦除译码取任一 k 个幸存块位置与值解 Vandermonde 线性系统，再在缺失位置求值；缺块数 >r 或幸存块 <k 为不可恢复。
- **FEC 表字节布局**：`fec_table_offset` 指向 `u32_le entry_count`，随后紧跟 `entry_count` 条固定 64 B 条目：
  - 偏移 0..4：`stripe_id u32_le`；4..6：`data_count u16_le`（k）；6..8：`parity_count u16_le`（r）；
  - 8..16：`data_start_brick u64_le`；16..24：`parity_start_brick u64_le`；
  - 24..28：`block_len u32_le`（L）；28..32：`reserved u32_le = 0`；
  - 32..64：`parity_mac[32]`。
  - 总长 `fec_table_len = 4 + 64 × entry_count`；`fec_table_hash = BLAKE3(FEC 表全部字节)`。
- **规范冲突处置（冻结）**：规格 v0.7 §4.7 的 `u32 entry_count + entry_count × 64 B` 与 §4.10/既有实现“`fec_table_len` 为 64 的整数倍”冲突。按 §4.7 冻结为：`flags.bit1=1` 时 `entry_count ≥ 1`、`fec_table_len ≥ 68` 且 `fec_table_len % 64 == 4`；`flags.bit1=0` 时 `fec_table_offset=0`、`fec_table_len=0`、`fec_table_hash=0³²`。M3-S2b 将 `Superblock::validate` 的旧“64 整数倍”检查改为 `len ≥ 68 && (len−4) % 64 == 0`；M0 冻结规范、既有向量与错误码不改，历史不存在 FEC 归档。
- **`parity_mac`**：`K_fec(s) = HKDF-Expand(DEK, "pakt/fec/v1" ‖ u32_le(stripe_id), 32)`（即既有 `pakt-crypto::derive::fec_key`）；`parity_mac = BLAKE3_keyed(K_fec, parity_0 ‖ … ‖ parity_{r−1})`，各 block 按 parity 砖号升序、每块恰好 L 字节裸奇偶数据（不含 16 B 砖头）。明文归档 DEK=`0³²` 仍按同一公式计算。
- **`stripe_id`**：编码器按条带顺序输出 `0,1,…,entry_count−1`；解码器至少要求严格递增互异（重复/递减 `E_CANON`），不额外要求连续编号。

#### E-M3-04.2 条带切分、砖号布局与 `pack --fec` 写出

- **段与切分算法（编码器确定性规则）**：
  1. 砖区按现有 `pack` 顺序产生数据砖（无 `--fec` 时的全部数据砖，不含清单砖；含可选字典砖、固实组砖与非固实文件砖）。数据砖号 `0..D−1`。
  2. 以清单 SOLID 组的砖区间 `[first_brick, first_brick+brick_count)` 形成独立段；不属于任何 SOLID 组的连续数据砖号形成极大连续段。相邻 SOLID 组也各自成段，**任何条带不跨段**。当前 `pack` 只有一个 SOLID 组；`--dict auto` 的字典砖是普通非固实数据砖，在当前顺序下它位于固实组之前、单独构成长度 1 的段，因此默认 `k≥4` 时不建条带、不被 FEC 覆盖（文档明确，不为此调整砖序）。
  3. 每个段从段首开始按 `k` 连续切块：`[start,start+k)`、`[start+k,start+2k)` ……，末尾不足 `k` 的尾砖不建条带、不进入 FEC 表。若所有段均无完整 k 块，`pack --fec` 返回 `E_ARG`（不留下输出文件）。
  4. 条带按段/砖号升序依次编号 `stripe_id = 0..S−1`；`data_start_brick` 为该条带 k 个连续数据砖的首砖号。
- **`block_len` 与 RS 输入**：`L = max(stored_len_i)`（该条带 k 个数据砖的目录 `stored_len`），要求 `16 ≤ L ≤ 20 MiB`；对每块数据砖取其 payload 字节（密文‖AEAD 标签，长度 `stored_len_i`）并在尾部补 0 到 L；只对补零后的数据做 RS，原砖 payload 字节与长度不改。PARITY 块为长度 L 的裸奇偶字节（不加密、无 AEAD、无填充）。
- **砖号/物理布局**：
  - 数据砖 `0..D−1` 保持原顺序；PARITY 砖紧随全部数据砖，编号 `D..D+S×r−1`：按条带 `j=0..S−1` 与 parity 序号 `p=0..r−1` 连续排列，`parity_start_brick = D + j×r`。
  - 清单砖移到 PARITY 砖之后：`manifest_brick = D + S×r`，`manifest_brick_count` 不变；`total_bricks = D + S×r + M`。目录按砖号升序；generation 1 的砖从偏移 0 按砖号连续排列到 `brick_dir_offset`（含 PARITY 与清单砖）。
  - PARITY 砖头：`brick_index=砖号`、`stored_len=L`、`flags=0x0001`、`reserved=0`；目录条目 `stored_len`/`flags`/`reserved` 与砖头一致，偏移按实际写出位置。Merkle 叶子按 §4.9 对 PARITY `BrickHeader ‖ payload` 计算。
  - 段序固定：砖区 → BrickDirectory → FEC 表（`fec_table_offset = brick_dir_offset + 16×total_bricks`、`fec_table_offset + fec_table_len = key_slots_offset`）→ KeySlot 区 →（如签名）SignatureBlock → 超块主/镜像。`flags.bit1=1`，`fec_table_offset/len/hash` 填实；签名/FEC 可同时使用，签名仍覆盖 `superblock[0..272)`（含 FEC 字段），验签顺序先签名后 `sb_mac`（见 E-M3-03.4）。
- **默认与兼容**：不加 `--fec` 时 `flags.bit1=0`、无 FEC 表、无 PARITY 砖、`manifest_brick = D`；按相同元数据和同一 codec 比较旧布局，CLI 默认 codec 的例外见 E-M3-01.2。`--fec` 可与 `--plaintext`/口令/密钥文件/收件人/`--sign-key`/`--compete`/`--isolate`/`--dedupe`（no-op）/`--dict auto` 同用；`pakt sign` 对已有 FEC 归档按 E-M3-03.3 保留前缀（含 FEC 表）重签，支持无签名或有签名 FEC 归档。
- **编码器内存**：流式打包按条带增量累积 `r × L` 奇偶字节（随最大数据砖长度增长；最坏 `r=8,L=20 MiB` 为 160 MiB）加当前砖缓冲；该内存不是解码契约，不计入 `max_decoder_mem_kib`；仅在显式 `--fec` 时发生。性能/体积声明须等 S2f 按原始 JSON+5 次中位实测，不在 S2a 宣称。

#### E-M3-04.3 CLI 冻结与 `repair` 语义

- **`pakt pack ... --fec` 语法**：
  - `--fec`（无值）等价 `--fec=16,2`；`--fec=K,R` 自定义；`K,R` 为十进制无符号整数，恰好一个逗号，不允许空格/正负号/其他分隔；`k∈[4,64]`、`r∈[1,8]`、`k+r≤255`。重复出现 `--fec`/`--fec=...`（含与 bare 混用）或语法/范围非法 → `E_ARG`；`--fec` 后不消费下一个独立参数（避免与 INPUT 歧义），`pakt pack --fec 8,2 ...` 中的 `8,2` 仍按输入路径解析。
  - `--fec` 默认关；若最终没有任何条带（无数据砖/每段均不足 k）→ `E_ARG`，失败不留半成品。`pakt --help`/`pack --help` 需列出 `--fec` 与 `--fec=K,R`。
- **`pakt repair` 语法**：
  `pakt repair ARCHIVE (--missing IDX [--missing IDX ...] | (--plaintext | -p PASS | --password-file F | --identity KEYFILE))`
  - **模式判定**：显式提供任一秘密选项（`--plaintext`/`-p`/`--password-file`/`--identity`）为**有密钥模式**；无任何秘密选项为**无密钥模式**。`repair` 不因环境变量 `PAKT_PASSWORD` 自动切换模式（无密钥模式必须无秘密选项）。`ARCHIVE` 必须恰一个位置参数；不接受 `-o`/`--dry-run`/`--threads`（未知选项 `E_ARG`）；`ARCHIVE` 必须为常规文件且拒绝符号链接（否则 `E_ARG`，不修改）。
  - **无密钥模式**：必须至少一个 `--missing IDX`，每项为十进制 u64 砖号；重复（按数值）/超出 `total_bricks`/不属于任何 FEC 条带（含清单砖、未覆盖尾砖、字典砖等）→ `E_ARG`。无密钥模式**不自动检测**静默位翻转；`--missing` 即调用方声明的已定位擦除位置。若归档带签名（flags.bit0=1），先验签（结构/指纹/双签失败按 E-M3-03.4：结构 `E_FORMAT`、验签 `E_SIGNATURE`）；若归档无签名则仅做结构/哈希一致性校验。无密钥路径执行 `validate_offsets`、目录/FEC 表/槽区 hash 与目录↔FEC 表/目录砖头↔砖偏移等不依赖密钥的静态交叉校验（不要求解清单，故跳过清单 META/固实组解码校验），不验证 `sb_mac`/砖 AEAD/`parity_mac`。对列出砖所在条带：总缺失数（data+parity）≤r 时用任一 k 个幸存块擦除译码恢复全部缺失块；恢复数据块按目录 `stored_len` 截断，重建 16 B 砖头（`brick_index`、目录 `stored_len`/`flags`/`reserved`），写回原砖偏移；恢复后重算全部 N 块砖的 Merkle 根，必须等于超块 `merkle_root`，否则按 `E_MERKLE` 失败且不发布（原归档不变）。列出砖的原字节不要求可读：暂存副本按目录偏移跳过这些砖区间并写入恢复字节。
  - **有密钥模式**：禁止同时给 `--missing`（`E_ARG`）；先按既有顺序解锁并完成签名（如有）→ `sb_mac` → 目录/FEC 表/槽区 hash → 静态目录/FEC 表/清单/SOLID 校验。损坏定位：
    1. 以目录条目（受 `brick_dir_hash`/`sb_mac` 保护）为准构造期望 16 B 砖头；读取该砖 payload 按目录偏移与 `stored_len`，先尝试用期望砖头 AEAD 打开。若 AEAD 成功但实际砖头与目录不一致，标记该砖头需重建；若 AEAD 失败，计为数据砖擦除。
    2. 用 `parity_mac` 校验全部 r 块 parity payload（裸奇偶字节，不含砖头）。砖头损坏或缺失单独检测，不影响 payload MAC 判定；parity payload 或砖头损坏可由数据砖重算修复。
    3. 每条带：设数据擦除数 e。若 `parity_mac` 通过且 `e≤r`：去擦除恢复缺失数据 payload，再对恢复后的数据砖用期望砖头做 AEAD 复验，失败→`E_BRICK_AUTH`；成功则重建数据砖头+payload，并保持/重算 parity 字节与砖头（重算结果须与通过 MAC 的原 parity 字节一致）。若 `parity_mac` 失败：当 `e=0`（全部 k 个数据砖 AEAD 通过）时由 k 个数据砖重算全部 r 个 parity payload 与砖头（重算后 `parity_mac` 必须与 FEC 表记录一致，否则 `E_BRICK_AUTH`）；当 `e>0` 时 parity 不可信且无法安全恢复数据→`E_BRICK_AUTH`。若 `e>r`→`E_FORMAT`。全条带无损坏则该条带不改写。
    4. 全部条带处理完后，对暂存副本执行完整有密钥校验（有签名验签、`sb_mac`、三个结构 hash、目录/FEC 表/清单/SOLID、全部非 PARITY 砖 AEAD、全部 `parity_mac`、Merkle 根）；任一失败返回对应错误码（最终 Merkle 不符 `E_MERKLE`），丢弃暂存副本、原归档不变。
  - **原地落盘与原子性**：`repair` 只允许改写既有砖的 16 B 砖头/payload 字节；不得改变文件长度、砖号、砖偏移、`stored_len`、目录、FEC 表、清单、签名块、超块主/镜像字节（砖头恢复后的字节等于目录/原值）。实现采用同目录临时副本 + 完成后原子替换原路径；Unix 保留源文件权限位；失败清理临时文件且原文件保持逐字节不变。目标不可写/空间不足/替换失败按 CLI I/O 错误（退出码 2）返回；成功时标准输出严格为：
    - 有密钥：`repaired <N> brick(s) in <ARCHIVE> (keyed; archive verified)`（N 为实际改写的砖数，已完整复验通过）。
    - 无密钥：`repaired <N> brick(s) in <ARCHIVE> (no-key: structural repair only; authenticity not verified)`（不得出现“归档完好/verified”等表述）。
  - **边界**：无密钥不提供真实性，无法发现未列入 `--missing` 的静默损坏（由最终 Merkle 根只能发现与超块记录不一致，不能证明超块本身未被改写）；目录/FEC 表/超块/清单损坏不属于 `repair` 修复范围，按结构/hash 错误失败；需要新砖号/追加新世代的迁移路径明确不支持。

#### E-M3-04.4 校验顺序、预算与错误映射（全部沿用既有 22 码）

- **校验顺序**：尾部超块选择 → 基础字段/布局 `validate_offsets`（含新 `fec_table_len` 规则）→ 世代链 → 解锁 KeySlot（错误秘密 `E_UNLOCK_FAILED`）→ 签名（如有；结构 `E_FORMAT`、验签 `E_SIGNATURE`）→ `sb_mac`（`E_SB_MAC`）→ `brick_dir_hash` → `fec_table_hash`（无 FEC 时非零 hash 仍按现有 `E_HASH_MISMATCH`）→ `key_slots_hash` → 静态目录（PARITY 规则）→ FEC 表解析/跨字段（含尚未解密的目录/表区间检查）→ 清单解码与 META 复核 → 扩展表引用检查（EXTENTS/SOLID/DICTS 不得引用 PARITY 砖；FEC 条带数据区间不得部分/跨固实组）→ 逐砖读取：非 PARITY 按现有预算/AEAD/帧解码，PARITY 校验砖头与目录/表一致并流式计算 Merkle 叶 → 每条带 `parity_mac` 校验（有 DEK 的所有完整校验路径）→ Merkle 根 → `--expect-root`/`--trust`。`verify`/`list`/`extract`/`sign` 均走完整校验，故有密钥时都校验 `parity_mac`；`inspect` 保持只读超块字段不解析 FEC 表。（S2d 实现边界：`extract` 未指定 `MEMBER` 时走完整校验；指定 `MEMBER` 时沿用 M1-E10 只校验静态目录/清单/目标砖，不运行全量 `verify_archive_core`，不校验全部条带 `parity_mac` 与整档 Merkle 根。）
- **PARITY 与预算**：`max_decoder_mem_kib` 定义不变（任意单个非 PARITY 砖解码峰值工作内存上界）；PARITY 砖不加密不打开 AEAD，完整校验以 `FecStreamChunk = 65,536 B` 分块读取并更新 Merkle/`parity_mac`，该 64 KiB 缓冲不计入 `max_decoder_mem_kib`。`repair` 单线程、按列分块 `FEC_REPAIR_CHUNK_LEN = 65,536 B` 处理每条带，修复工作内存上界 = 已解析 FEC 表 `fec_table_len` 字节 + `(k+r)×65,536` 字节（`k+r≤72`，≤4,608 KiB）+ 固定小结构/64 KiB 读写缓冲；不计入 `max_decoder_mem_kib`，不新增 CLI 预算开关；分配失败经 `try_reserve` 返回 `E_LOCAL_BUDGET`。无密钥修复与有密钥修复均遵守该分块口径。
- **错误映射表（触发条件 → 错误码；S2b–S2f 逐条断言测试名）**：

| 触发条件 | 错误码 | 断言位置/说明 |
|---|---|---|
| `pack --fec`/`--fec=...` 语法/范围/重复非法，或最终无任何可建条带（无数据砖或每段不足 k） | `E_ARG` (0x14) | CLI pack 测试；失败不留输出 |
| `repair` 非 FEC 归档（flags.bit1=0）；无密钥无 `--missing`；有密钥带 `--missing`；`--missing` 重复/非数字/越界/不属于任何条带；`--dry-run`/`--threads` 等未知选项；`ARCHIVE` 符号链接/非常规文件 | `E_ARG` (0x14) | CLI repair 测试；不修改原文件 |
| `flags.bit1` 与 `fec_table_offset/len` 不等价；`fec_table_len` <68 或 `%64 !=4`；无 FEC 时 `fec_table_len != 0`；FEC 段偏移不按 §4.10 首尾相接 | `E_FORMAT` (0x01) | `Superblock::validate`/`validate_offsets` 单测 |
| `fec_table_hash != BLAKE3(FEC 表)`，或无 FEC 时 `fec_table_hash != 0³²` | `E_HASH_MISMATCH` (0x0A) | hash 校验路径（保持既有 no-FEC 语义） |
| FEC 表声明 `entry_count != (fec_table_len−4)/64`、表内截断/多余字节、`reserved!=0`、`block_len∉[16,20MiB]`、`block_len≠max(数据砖 stored_len)`、`data_start/parity_start` 越界/溢出/区间相互重叠或与清单砖重叠、条带引用数据砖带 PARITY flags 或 parity 砖不带 PARITY flags、存在未被任何条带引用的 PARITY 砖、跨/部分跨固实组、EXTENTS/SOLID/DICTS/CHUNKS 引用 PARITY 砖 | `E_FORMAT` (0x01) | `pakt-spec` FEC 表单测、`layout`/`archive`/`vectors_v8` 负向 |
| FEC 表 `stripe_id` 重复或非严格升序 | `E_CANON` (0x06) | FEC 表解析单测/负向向量 |
| 砖头与目录条目 `brick_index`/`stored_len`/`flags`/`reserved` 不一致（含 PARITY 砖）；无 FEC 时目录条目带 PARITY flag；未知砖 flags/reserved 非 0 | `E_BRICK_HEADER` (0x0C) | 既有 `read_brick_header` + 新增 PARITY 用例 |
| 有密钥完整校验时 `parity_mac` 与 r 块 parity payload 连接不符 | `E_BRICK_AUTH` (0x0D) | `verify`/`list`/`extract`/`sign` 负向；T12 |
| 非 PARITY 砖 payload AEAD 失败（既有） | `E_BRICK_AUTH` (0x0D) | 既有路径回归 + FEC 归档负向 |
| 有密钥 `repair`：`parity_mac` 失败且存在数据擦除 e>0；或恢复数据砖 AEAD 复验失败；或 recompute parity 后 MAC 仍不符 | `E_BRICK_AUTH` (0x0D) | CLI repair 负向，原文件不变 |
| `repair`：某条带缺失/损坏数据块 >r 或幸存块 <k（无密钥 `--missing` 计数 >r 同） | `E_FORMAT` (0x01) | 无密钥/有密钥 repair 负向 |
| `repair`：无密钥恢复后 Merkle 不符（错误缺失列表或存在未列出的静默损坏）；或有密钥最终复验 Merkle 不符 | `E_MERKLE` (0x12) | repair 负向，原文件不变/临时副本清理 |
| 有密钥 `repair`：错误口令/身份 → `E_UNLOCK_FAILED`；有签名归档验签失败 → `E_SIGNATURE`；正确签名但 `sb_mac` 错 → `E_SB_MAC`；目录/FEC/槽 hash 错 → `E_HASH_MISMATCH` | 0x09 / 0x16 / 0x0B / 0x0A | 沿用 E-M3-03.4 顺序，先于任何写盘 |
| `repair` 目标不可写/空间不足/原子替换失败 | CLI I/O 错误，退出码 2 | 不留半成品，原文件不变 |
| 无密钥 `repair` 对签名归档签名结构非法/验签失败 | `E_FORMAT` / `E_SIGNATURE` | 先验签后修复 |

#### E-M3-04.5 `vectors/v8`、测试、fuzz 与验收

- **测试矩阵**：
  - RS/GF 单测：规范向量 `(01,02,03,04)→(D6,36)`、`(FF,00,AA,55)→(58,BD)`；`k=4..64/r=1..8` 代表组合随机擦除 ≤r 恢复；仅数据缺失、仅 parity 缺失、数据+parity 混合缺失；>r/幸存 <k 失败。
  - 格式/跨字段单测：FEC 表编解码严格布局与 `4+64N` 长度；`stripe_id` 顺序；`block_len`/范围/重叠/清单/SOLID 边界；PARITY 砖头/目录/flags；超块 flags/offset/hash 规则变更（更新旧多重 64 断言）。
  - CLI 集成：`pack --fec` 默认关及默认字节回归；k=4,r=2 砖布局（数据→parity→manifest）、`manifest_brick`、目录/Merkle/FEC 表/`parity_mac`；`--fec` 裸默认 16,2 与 `--fec=4,2`；`--fec` 无条带 `E_ARG`；`--sign-key` 与 `pakt sign` 对 FEC 归档；`verify`/`list`/`extract` FEC 正向；`repair` 无密钥显式缺失（数据/parity/混合/多砖/单砖，恢复后与原文逐字节一致）、错误缺失列表 `E_MERKLE` 且原文件不变、>r `E_FORMAT`；有密钥数据 payload 损坏、砖头损坏、parity payload/砖头损坏、混合损坏、错误密码/签名/结构/hash、成功后有完整复验与 stdout 口径；`cfg(unix)` 权限保留/符号链接拒绝由 WSL 实跑。
  - 固实组：覆盖“条带不跨固实组”；`--dict auto --fec` 字典砖在默认 k 下未被覆盖且不导致错误（明确断言）。
  - 既有回归：`docs/spec-pakt-1.md`、`vectors/v0..v7`、M2/M3-S1 默认字节/行为/错误码不变。
- **`vectors/v8` 计划（S2f 落盘 `vectors/v8/`，含 `MANIFEST.txt`/README）**：
  - `v800_fec_archive_basic.json`：k=4,r=2、≥2 条带、块长度不等的合法 FEC 归档（固定元数据/固定时间/UUID 以便字节可复现）；含 FEC 表、PARITY 砖、目录、Merkle、`parity_mac`、超块 flags/hash/偏移。
  - `v801_fec_signed_archive.json`：FEC + `PAKSIGN1` 双签合法归档；验签+FEC 表/parity_mac。
  - `v802_fec_tail_uncovered.json`：k=4,r=1，含不足 k 的尾砖不进入 FEC 表；验证 `manifest_brick` 在 parity 之后、尾砖不被条带引用。
  - `v803_fec_repair_positive.json`：由 V8.00 派生的受损归档（数据 payload 单字节翻转 + parity 砖头单字节损坏），给出无密钥 `--missing` 列表与期望“修复后 SHA-256 = V8.00 归档字节”；覆盖有密钥自动定位/修复。
  - `v804_fec_structural_negative_blocks.json`：FEC 表/砖头/flags/offset/hash/stripe 顺序/区间重叠/清单/固实组边界等结构负向块与期望错误码。
  - `v805_fec_mac_and_repair_failures.json`：`parity_mac` 篡改、超 r 擦除/不可恢复、错误缺失列表导致 `E_MERKLE` 等负向与期望错误码。
  - 独立 Python `tools/verify_vectors_v8.py`（不调用 Rust）：纯 Python 实现 GF(2^8)/RS 编解码、FEC 表解析/校验、`parity_mac`（HKDF 用标准库，BLAKE3 复用独立实现）、Merkle 重算、修复重建；V8.01 签名验证复用 v7 独立 Ed25519/ML-DSA 实现；逐条检查期望错误码/恢复字节。
- **fuzz**：新增确定性入口 `fuzz-fec-table`（随机/变异 FEC 表字节按长度与字段边界解析/校验）与 `fuzz-fec-repair`（随机小型 k/r/L/缺失组合运行 RS 擦除译码并检查不 panic/不越界），各 `≥10^6` 次无 panic（`--profile fuzz`），不宣称 coverage-guided/24h。
- **验收**：M3-A3；错误码映射逐条进入 `docs/错误码负向覆盖表-v2.md`；性能/体积/内存声明仅在 S2f 以原始 JSON+5 次中位给出，区分共享 VM/热缓存边界。

#### E-M3-04.6 落实记录

- **2026-12-23 M3-S2b（纯数学与格式层，已完成；本地提交，未推送）**：
  - `crates/pakt-spec/src/fec.rs`：GF(2^8)（0x11D、α=2）乘法/求逆、系统 RS `parity_matrix`/`encode_parity_chunk`/`encode_parity`、`ErasurePlan`（按升序取前 k 个幸存位置预计算 Lagrange 系数，`recover_chunk` 分块恢复）与 `decode_erasures`；`FecTableEntry`/`FecTable` 64 B 条目与 `4+64N` 表编解码、严格 `stripe_id` 升序（重复/递减 `E_CANON`）、`validate_directory_layout` 静态校验（数据/参数/块长范围、目录数=total_bricks、`manifest_brick` 紧接数据+PARITY 且清单末尾=total_bricks、数据区间不重叠且在数据区、PARITY 连续按条带排列且目录 flags/stored_len 一致、无未引用 PARITY、`block_len=max(数据 stored_len)`；SOLID 组/清单语义交叉检查留 S2d）；`parity_brick_header` 构造并校验 `flags=0x0001/reserved=0/stored_len∈[16,20MiB]`。
  - `crates/pakt-spec/src/superblock.rs`：`Superblock::validate` 的 FEC 长度规则改为 `flags.bit1=1 → len>=68 && (len-4)%64==0`；更新旧 FEC 偏移单测（68 B 表）并新增长度正负向单测。`crates/pakt-crypto/src/fec.rs`：`ParityMacHasher` 流式 keyed BLAKE3（派生 `K_fec` 后清零临时 key）、一次性 `parity_mac` 与常量时间 `verify_parity_mac`（形状/块长非法 `E_FORMAT`，MAC 不符 `E_BRICK_AUTH`）；明文零 DEK 同公式。
  - 验证：规范向量 `(01,02,03,04)→(D6,36)`、`(FF,00,AA,55)→(58,BD)` 通过；`k∈{4,7,16,32,64}` × `r∈{1,2,3,4,6,8}` 代表组合随机数据编码 + 缺失 ≤r/混合数据 parity 恢复、>r/坏形状拒绝、GF 域律与逆元、FEC 表严格字节/非法字段/顺序/静态布局负向、`parity_mac` 独立 Python 固定向量与流式/篡改负向。Windows workspace **272 tests**（255→272；新增 17），fmt/clippy `-D warnings` 通过；既有 CLI/默认字节/`vectors/v0..v7`/22 错误码未改（仅 S1 历史 FEC 占位测试把 64 改为合法 68 表长以保持 `E_SUITE_UNSUPPORTED`）。
  - 边界与待办：本步仅库层，未接入 CLI 打包/读取/修复；`vectors/v8` 未生成；S2c–S2f 待办；未重跑 WSL/CI，未推送远程。
- **2026-12-23 M3-S2c（`pack --fec` 写出，已完成；本地提交，未推送）**：
  - `crates/pakt-cli/src/fec_writer.rs`（新增，内部模块）：`FecParams::new/validate`（`k∈[4,64]`、`r∈[1,8]`、`k+r≤255`，非法映射 `E_ARG`）、条带增量 `FecWriter`（`observe_data_brick` 按段累积 `r×L` 奇偶，满 k 块即算 `parity_mac` 并写入临时 `ParitySpool`，`end_segment` 丢弃不足 k 的尾段，`finish_data` 填实 `parity_start_brick=D+j*r` 并生成 `FecTable`，无完整条带返回 `E_ARG`）与顺序读取 `read_next_parity`；临时 spool 在系统临时目录独立文件、`Drop` 清理。
  - `crates/pakt-cli/src/stream.rs`：`M1ArchivePlan.fec: Option<FecParams>`（默认 `None`）；`M1StreamingArchive` 接入 `FecWriter`，拆分 `append_brick/emit_data_brick/emit_manifest_brick/emit_parity_brick`；段边界为字典砖（`--dict auto` 下独立成长度 1 段不建条带）、SOLID 组（不跨组，`end_file` 收段）、非 SOLID 连续数据砖极大段；`finish()` 在数据砖后写出全部 PARITY 砖，`manifest_brick=D+S*r`，`fec_table_offset=brick_dir_offset+16*total_bricks`、`fec_table_len=4+64S`、`fec_table_hash=BLAKE3(FEC 表)`、`key_slots_offset=fec_table_offset+fec_table_len`，超块 `flags.bit1=1` 并保持 `seal_superblock`/`validate_offsets`，写盘序为砖区→目录→FEC 表→槽区→（如签名）→超块对；无 `--fec` 路径偏移/字节不变。
  - `crates/pakt-cli/src/cmd/pack.rs` / `cli.rs`：新增 `--fec`（bare 默认 `16,2`）与 `--fec=K,R`，重复/语法/范围非法或无完整条带返回 `E_ARG`（失败不留输出/临时文件）；`--fec` 不消费下一个独立参数；`pakt --help`/`pakt pack --help` 同步列出两种形式；`M1ArchivePlan` 字面量（`stream.rs` 测试、`vectors_v3.rs`、`examples/content_hash_probe.rs`）补 `fec: None`。
  - 测试与验证：新增 `crates/pakt-cli/tests/fec_pack.rs` 4 项（帮助列出两种形式；非法选项/重复/无完整条带/不消费下一参数均 `E_ARG` exit 2 且无输出；4×4 MiB 零文件 `--fec=4,2` 独立解析超块偏移/目录/FEC 表/槽区 hash/全部砖头/Merkle/`encode_parity`/`parity_mac` 并通过 `--sign-key` 与口令组合；5 文件尾砖不覆盖与 `--dict auto --fec` 段边界/bare 默认 16,2）；新增 `fec_writer` 单测 2 项（增量奇偶与一次性对齐、分段重置/尾段丢弃）与 `stream` 固实组段边界单测 1 项。Windows workspace **279 tests**（272→279，全部通过），`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo build --release --workspace --locked --offline`、`python tools\verify_vectors_v7.py`（v0–v7 冻结回归）、`git diff --check` 通过；未改 `docs/spec-pakt-1.md`、`vectors/v0..v7`、22 错误码、依赖或默认打包字节；未生成 `vectors/v8`；未重跑 WSL/云主机/CI，未推送。
  - 边界：本步仅写出；读取/校验路径仍识别 `flags.bit1` 即返回 `E_SUITE_UNSUPPORTED`（exit 7），`verify/list/extract/sign` 的 FEC 正/负向支持留 S2d；新测试中的 `parse_fec_archive` 是独立测试解析辅助，不进入库 API。S2c 计划的“带 `--fec` 归档可通过自身解析/校验”以该独立结构解析与 `encode_parity`/`parity_mac` 重算证据闭合，不改变 `pakt verify` 当前拒绝行为。
- **2026-12-23 M3-S2d（FEC 读取/校验路径，已完成；本地提交，未推送）**：
  - `crates/pakt-crypto/src/merkle.rs`：新增公开流式 `LeafHasher`（`new(&BrickHeader)`/`update(&[u8])`/`finalize() -> [u8;32]`），`leaf_hash` 改为委托它并新增单测 `leaf_hasher_streaming_matches_one_shot`。
  - `crates/pakt-cli/src/layout.rs`：`validate_static_directory` 移除对 `SB_FLAG_FEC` 的直接 `E_SUITE_UNSUPPORTED` 拒绝，新增未知 superblock flags 的 `E_FORMAT` 检查；仅无 FEC 时拒绝 PARITY 目录条目（`E_BRICK_HEADER`），有 FEC 时允许 PARITY 条目；更新静态目录单测覆盖该规则。
  - `crates/pakt-cli/src/stream.rs`：`UnlockedArchive` 增 `fec_table: Option<FecTable>`；`unlock_source` 校验目录后紧接 FEC 表/槽区邻接关系，有 FEC 时读取 `fec_table_len` 字节校验 `fec_table_hash`（不符 `E_HASH_MISMATCH`），无 FEC 时要求 `fec_table_hash == 0³²`，随后校验 `key_slots_hash`、静态目录、`FecTable::decode` 与 `validate_directory_layout`；新增 `validate_manifest_fec_cross_fields`（EXTENTS/DICTS 不得引用 PARITY；SOLID 组不得覆盖 PARITY；FEC 条带数据区间不得部分/跨固实组）并在清单解码后调用。完整校验中 PARITY 砖不走 AEAD/整砖预算，以 `FEC_STREAM_CHUNK = 65_536 B` 分块校验砖头与目录/表一致并计算叶哈希；`verify_fec_parity_macs` 按 FEC 表顺序逐条带流式计算 `ParityMacHasher` 并校验 `parity_mac`（不符 `E_BRICK_AUTH`），在 `scan.finish()` 后、Merkle 根/`--expect-root` 前执行；顺序与 `--threads` 路径共用同一校验逻辑。新增 `stream::tests` 的 FEC 夹具辅助与 2 项单测（正向多线程/篡改错误码；表 `E_CANON`/`block_len` `E_FORMAT`/清单跨字段负向）。
  - `crates/pakt-cli/src/archive.rs`：legacy `verify_and_open_source` 检测到 `SB_FLAG_FEC` 时委托 `verify_and_open_dict_source`（流式完整校验 + `ArchiveReader`），无 FEC 路径保持字节/行为不变。
  - 测试：新增 `crates/pakt-cli/tests/fec_verify.rs` 2 项（`verify`/`list`/全量 `extract`/成员 `extract`/`sign` 重签/`--trust`/口令正确与错误/`--threads` 1/2/4 正向；PARITY payload、PARITY 砖头、FEC 表 hash、数据 payload 篡改的 `E_BRICK_AUTH`/`E_BRICK_HEADER`/`E_HASH_MISMATCH` 映射及无输出/无临时文件）；更新 `crates/pakt-cli/tests/fec_pack.rs`（FEC `verify` 正向、签名/口令组合、尾砖与 `--dict auto` 校验正向）与 `crates/pakt-cli/tests/signature.rs`（历史 FEC 占位改断言 `E_FORMAT` exit 1）。Windows workspace **284 tests**（279→284，新增 5）全部通过；`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo build --release --workspace --locked --offline`、`python tools\verify_vectors_v7.py`（v0–v7 回归）、`git diff --check` 通过；未改 `docs/spec-pakt-1.md`、`vectors/v0..v7`、22 错误码、依赖或默认打包字节；未生成 `vectors/v8`；未重跑 WSL/云主机/CI，未推送。
  - 边界：PARITY payload 在完整校验中分两遍 64 KiB 流式读取（先算 Merkle 叶、再算 `parity_mac`）以保持并行管线与内存上界；`extract` 指定 `MEMBER` 沿用 M1-E10 局部校验，不覆盖全部 `parity_mac`；`inspect` 不解析 FEC 表；`vectors/v8`、`repair`、独立 Python/fuzz 留 S2f/S2e。
- **2026-12-23 M3-S2e（`pakt repair` 原地修复，已完成；Windows 本地，未推送）**：
  - `crates/pakt-crypto/src/brick.rs`：新增 `BrickAeadVerifier` 流式 XChaCha20-Poly1305 tag 校验器（不保存整砖密文/明文，任意分块），单测 `streaming_tag_verifier_matches_open_brick`；`crates/pakt-crypto/Cargo.toml` 直接精确 pin `chacha20 = "=0.9.1"`、`poly1305 = "=0.8.0"`（原已由 `chacha20poly1305 0.10.1` 间接锁定；`Cargo.lock` 仅 `pakt-crypto` 依赖列表 +2 行，未新增第三方 crate 版本）。
  - `crates/pakt-cli/src/stream.rs`：新增 `RepairArchive { directory, fec_table, dek }` 与 `unlock_for_repair(source, file_len, secret)`，复用 `unlock_source` 全部前置校验并要求 FEC 归档（非 FEC `E_ARG`），读取并解码清单后执行 `validate_manifest_fec_cross_fields`。
  - `crates/pakt-cli/src/repair.rs`（新增，`#![forbid(unsafe_code)]` 环境）：
    - `repair_no_key(path, missing)`：校验常规文件/非 symlink；拒绝空/重复/越界/清单砖/不属任何条带缺失号（`E_ARG`）；顺序结构校验（signed 先 `verify_signed_superblock` 验签、`validate_offsets`、世代链、目录/FEC 表/槽区三 hash、静态目录、FEC 表目录布局；不读清单、不验 `sb_mac`/AEAD/`parity_mac`）；跳过 `--missing` 砖，其余砖 16 B 砖头与目录比对（`E_BRICK_HEADER`）；同目录临时副本上按条带 `ErasurePlan` 64 KiB 分块恢复缺失 data/parity 头与 payload（数据按目录 `stored_len` 截断，重建 16 B 砖头）；用 O(log N) 栈式 `MerkleAccumulator` 流式重算全部 N 砖 Merkle 根并要求等于 `sb.merkle_root`（否则 `E_MERKLE`，不发布；内部单测 `streaming_merkle_accumulator_matches_batch_root` 对拍 `merkle_root` N=1..33）；成功后原子替换。
    - `repair_keyed(path, secret)`：`unlock_for_repair` 后逐条带：目录期望砖头 + `BrickAeadVerifier` 流式验数据 payload 并比较实际砖头定位损坏（e），`ParityMacHasher` 流式验 `parity_mac`（不含砖头）；`e>r`→`E_FORMAT`；`parity_mac` 通过且 `e≤r`→按 `ErasurePlan` 恢复坏头/擦除数据、写临时、flush 后流式 AEAD 复验恢复数据（不符 `E_BRICK_AUTH`），再从临时数据流式重算 parity 比对（不符 `E_BRICK_AUTH`）并修 parity 头；`parity_mac` 失败时 e>0→`E_BRICK_AUTH`，e=0→由原数据重算全部 parity payload、写临时流式比对计 `changed`、重写全部 parity 头、flush 后流式重验 `parity_mac`（不符 `E_BRICK_AUTH`）；全条带无损坏不改写。最终 `verify_archive_source_with_options_unlocked(..., ReadOptions::sequential())` 完整复验临时副本后发布。
    - 安全写入：写前 `ensure_archive_writable` 探活（不可写 I/O exit 2，无 `E_`）；同目录 `.pakt-tmp-{pid}-{16hex}` 临时副本，成功 `sync_all` + `fs::rename` 覆盖（Unix `set_permissions` 保留源权限，Drop 清理临时文件）；失败原档逐字节不变。不修改砖号/偏移/长度/目录/FEC 表/清单/超块。
  - `crates/pakt-cli/src/cmd/repair.rs`（新增）、`cmd/mod.rs` 的 `resolve_explicit_secret`、`cli.rs`/`lib.rs`：严格解析单个 `ARCHIVE`；显式 `--plaintext`/`-p|--password`/`--password-file`/`--identity` 任一即 keyed 且禁止 `--missing`；无显式秘密选项即 no-key 且必须至少一个 `--missing`，**不读取 `PAKT_PASSWORD`**；`--missing` 严格 ASCII 十进制 u64、按数值去重，重复/非数字/越界/清单砖/不属条带 `E_ARG`；拒绝 `-o`/`--dry-run`/`--threads`/额外位置参数/非 FEC/目录（`E_ARG`）。成功 stdout 固定一行：keyed `repaired <N> brick(s) in <ARCHIVE> (keyed; archive verified)`；no-key `repaired <N> brick(s) in <ARCHIVE> (no-key: structural repair only; authenticity not verified)`。
  - 测试：新增 `crates/pakt-cli/tests/repair.rs` 6 项 Windows 用例（no-key 数据/parity/混合多砖擦除恢复逐字节等于原档、严格 stdout、`PAKT_PASSWORD` 被忽略、错误 `--missing`→`E_MERKLE`/超 r→`E_FORMAT`/未列出坏头→`E_BRICK_HEADER`/参数与非 FEC/目录→`E_ARG`、失败原档不变；signed no-key 先验签恢复原签名档与签名篡改→`E_SIGNATURE`；keyed 数据 payload/数据头/parity payload/parity 头/同砖头+payload/两数据擦除+parity 头/数据头+parity payload（e=0 重算 parity）7 场景恢复原档、`verify` OK、无临时文件与签名组合；keyed 超 r `E_FORMAT`、数据擦除+parity 篡改 `E_BRICK_AUTH`、keyed+`--missing`/无显式秘密且无 missing `E_ARG`、FEC 表篡改 `E_HASH_MISMATCH`、签名篡改 `E_SIGNATURE`、Windows 只读目标 exit 2 无 `E_` 且原档不变；口令错 `E_UNLOCK_FAILED`/正确恢复；9×4 MiB 两条带+未覆盖尾砖/清单 keyed/no-key 与尾砖/清单拒绝）；另含 `#[cfg(unix)]` 0640 权限保留 + symlink ARCHIVE 拒绝 1 项（Windows 未执行，待 WSL/Linux CI）。
  - 验证：Windows workspace **292 tests**（284→292，新增 8：`pakt-crypto` 40、`pakt-cli` 单测 107、`tests/repair.rs` 6 等）全部通过；`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo build --release --workspace --locked --offline`、`python tools\verify_vectors_v7.py`（v0–v7 回归）、`git diff --check` 通过；未改 `docs/spec-pakt-1.md`、`vectors/v0..v7`、22 错误码或默认无 FEC 字节。
  - 边界：无密钥仅修显式 `--missing` 已知擦除、只做结构性恢复，不验 AEAD/`parity_mac`/`sb_mac`、不提供真实性/签名信任，不发现未列入 `--missing` 的静默数据/parity 翻转；两模式均不修复目录/FEC 表/超块/清单自身损坏（`E_FORMAT`/`E_HASH_MISMATCH`/`E_SIGNATURE`/`E_UNLOCK_FAILED` 等前置校验拒绝）。修复阶段按 64 KiB 分块（`(k+r)×65,536 B + 固定 64 KiB`），无密钥 Merkle 根为 O(log N) 流式累加；有密钥最终完整复验复用既有 `verify_archive_source_with_options_unlocked`，其 N×32 B Merkle 叶子向量保留行为沿用既有校验路径（不计入修复阶段流式口径）。未跑 WSL/云主机/Linux CI；`vectors/v8`、独立 Python v8、`fuzz-fec-table`/`fuzz-fec-repair` 留 S2f；未推送。
#### E-M3-04.7 M3-S2f 向量、独立复验与 fuzz 收口（2026-12-23，本地）

- 落盘 V8.00–V8.05；V8.02 未覆盖砖号修正为 `[4, 5]`，只改向量 JSON 元数据及清单 hash，内嵌归档字节/hash 不变。新增独立 `tools/verify_vectors_v8.py`；六向量涵盖 FEC 表/砖/目录/Merkle/`parity_mac`、签名 + FEC、尾部未覆盖砖、repair 正例与负向。跨字段 EXTENTS/DICTS/SOLID 负向仍由既有 Rust 用例覆盖。
- 新增 `fuzz-fec-table` 与 `fuzz-fec-repair`；Windows `--profile fuzz` 各 1,000,000 次、`status=ok`，原始输出、种子与可复现命令见 `docs/fuzz记录-m3-s2f.md`。这只是确定性 fuzz，不是 coverage-guided 或 24h fuzz。
- Windows workspace 304 tests、WSL Ubuntu-26.04 workspace 309 tests，均 0 失败；两端 fmt/clippy `-D warnings`/release 通过，Rust 与独立 Python v0–v8 均通过，WSL `cfg(unix)` repair 权限/符号链接用例通过；`actionlint` 与 `git diff --check` 通过。
- 边界：本地未跑远端 CI、`cargo-deny`/`cargo audit`、云主机或移动平台；无性能/体积声明；`repair` 实际分配失败注入仍未验证。未提交、未推送。
### E-M3-05 rekey、追加世代与 `--shred-old-slot`（M3-S3a 冻结，2026-12-23；仅文档）

本条为可实现口径；M3-S3b 起必须按本节实现。若发现实现/现有结构冲突，先停码并另立修订，不得自行变更冻结语义。本冻结不修改 `docs/spec-pakt-1.md`、`vectors/v0..v8` 或 22 个既有错误码。

#### E-M3-05.1 追加布局与保留字节

- 输入须先经当前完整验证路径：签名（若有）、`sb_mac`、目录/FEC/槽区摘要、FEC 表布局、清单及跨字段、全部砖 AEAD/Merkle/内容哈希与每条 `parity_mac`。验证失败不得产生输出。
- 只追加 generation：`generation = old.generation + 1`（checked；溢出 `E_FORMAT`），`prev_superblock = old_file_len - 1024`（旧主超块偏移；即使读取选中镜像也指向主份）。不追加或重加密砖；DEK、UUID、manifest、砖号与砖内容保持不变。`brick_dir_offset = old_file_len`；新目录逐字节复制完整旧目录，砖 offset/length/flags/排序不变。 前代主份的 magic/version/generation 检查失败时，允许按现有双份选择器回退至同一偏移处的 1024 B 超块对，并核对选中份 generation；两份均不可用仍返回原主份错误。保持 `prev_superblock` 指向主份及历史前缀原样，兼容既有只检查前代主份字段的读取路径。
- 新目录后依次复制 FEC 表（若存在，原始字节不变）、写新 KeySlot 区、可选 SignatureBlock（5405 B）、新主/镜像超块（各 512 B 且彼此逐字节相同）。有 FEC 时新 FEC offset 指向副本、len/hash 保持不变；无 FEC 时 offset/len/hash 均为 0。新 flags 继承 FEC，plaintext 位由新槽模式决定，SIGNED 按 .3；更新目录/槽/签名偏移、槽数/槽区 hash。`total_bricks`、manifest 定位/数量、`merkle_root`、suite、pad/decoder/frame 限额等语义字段不变；砖目录与 FEC hash 因字节不变而不变。
- 长度公式：`D = total_bricks * BRICK_DIR_ENTRY_LEN`（冻结条目为 16 B）；`brick_dir_offset = old_file_len`；`fec_len = old.fec_table_len`（无 FEC 为 0）；`key_slots_offset = old_file_len + D + fec_len`；signed 时 `signature_offset = key_slots_offset + new_slots_len`，否则为 0；`new_primary_offset = key_slots_offset + new_slots_len + (signed ? 5405 : 0)`；新文件长度为 `new_primary_offset + 1024`。每个运算 checked，并通过既有 `validate_offsets`。字段定稿后按 CRC → `sb_mac` → 双签顺序计算。

#### E-M3-05.2 凭据与旧世代可用性

- 新世代仅有一个新 KeySlot 区、至少一个槽；沿用现有 KeySlot 编码与 64 KiB 上限，不引入槽类型或依赖。冻结支持新明文单槽、新口令单槽、多收件人槽（kind 4）；不支持 kind 2、多种槽混合、旧槽复制或隐式继承。口令 KDF 参数/默认值沿用当前 pack 槽生成器；若现有接口不能安全生成，则该步阻塞并回修设计，不自创编码。
- 明文与凭据保护模式互换返回 `E_ARG`。kind 0 固定解包为全零 DEK，明文档包装全零 DEK 也不能为既有砖提供保密性。明文只可保持明文；凭据保护档在口令与收件人模式之间或模式内轮换；转换保护模式须重打包。
- 未 shred 时完整历史字节保留：旧世代超块、槽区、MAC/签名继续有效，旧凭据可打开对应旧世代；新凭据打开新世代。rekey 不撤销旧凭据；由于复用同一 DEK，DEK 泄露会影响历史与当前砖，须换 DEK 重打包。

#### E-M3-05.3 签名组合

- 旧归档未签名时，新签名可选；提供现有 `PAKSIGN1` 私钥则签新世代，否则不签。旧归档已签名时，必须且只能选 `--sign-key FILE` 或 `--drop-signature`：前者签新超块；后者显式取消新世代 SIGNED 并打印警告。不得沿用旧签名或让新超块引用旧 SignatureBlock；旧块留在历史区仅作旧世代历史字节。
- 新签名消息、长度与校验顺序沿用 E-M3-03。新签名块紧邻新主超块；shred 先验证输入旧签名，再按本条生成新签或明确丢弃。

#### E-M3-05.4 CLI、输出与 shred

- 冻结语法：`pakt rekey ARCHIVE -o OUT (--old-plaintext | --old-password-file FILE | --old-identity KEYFILE) (--new-plaintext | --new-password-file FILE | --new-recipient PAKT1... [--new-recipient PAKT1...]) [--sign-key FILE | --drop-signature] [--shred-old-slot --confirm-shred-old-slot]`。旧凭据恰好一个；新凭据恰好一个类别，recipient 可重复。禁止 argv 明文密码、不回退 `PAKT_PASSWORD`、不支持旧/新 inline password；`-o` 必填，OUT 不能是输入路径或同一文件身份，目标已存在拒绝。`--sign-key`/`--drop-signature` 互斥；未签源可单独 `--sign-key`，未签源用 `--drop-signature` 为 `E_ARG`。不加 `--force` 或原地输出。
- 普通输出：同目录唯一临时文件，完整写入并 `sync_all` 后以原子、不可覆盖方式发布新 OUT；发布时目标若已出现，同样返回 `E_ARG`。不得以路径预检加可覆盖 `rename` 代替。平台或文件系统无法保证时失败并清理临时文件。任何失败清理临时文件，源逐字节不变、目标不产生部分文件。
- shred 仅作用于**新 OUT 副本**。写入前完整解析并枚举从直接前代直到 generation 1 的全部祖先槽区；每个区间按相应旧超块的偏移、长度、count 与链关系 checked 验证。链断裂、世代不连续、槽区越界/重叠或不能安全枚举 → `E_FORMAT`，不创建输出。对每个祖先 KeySlot 区对应字节写零；不擦输入源，不碰新槽、砖（含清单/PARITY）、旧目录/FEC/超块/签名。所有祖先旧 `key_slots_hash` 因此不匹配，历史代旧凭据不能解锁 shred 后的 OUT；新凭据仍须能解锁新代。
- `--shred-old-slot` 必须与 `--confirm-shred-old-slot` 同时出现；缺确认或孤立确认均 `E_ARG`。写入前 stderr 明示不可逆范围并提示：只改 OUT 内历史槽字节，不擦输入、备份、快照或 SSD/COW 介质残留；不保证物理安全擦除，亦不防回滚到未 shred 的源副本。确认是 CLI 第二开关，不弹交互对话框。

#### E-M3-05.5 错误映射、负向用例与向量

- 只用现有 22 码。参数缺失/重复/冲突、输入输出同文件、目标已存在、confirmation 不匹配、非法收件人 → `E_ARG` exit 2（目标存在须由新命令统一映射为 `E_ARG`）；旧凭据不匹配 → `E_UNLOCK_FAILED` exit 9；主/镜像/历史链 magic → `E_MAGIC` exit 3；版本 → `E_VERSION` exit 4；超块/槽/链/区间/count 字段不一致或 generation overflow → `E_FORMAT` exit 1；槽/目录/FEC 摘要不符 → `E_HASH_MISMATCH` exit 10；旧超块 MAC → `E_SB_MAC` exit 11；brick AEAD/Merkle/内容 hash/parity_mac 依现有 verifier 分别为 `E_BRICK_AUTH`/`E_MERKLE`/`E_HASH_MISMATCH`/`E_BRICK_AUTH`；签名错误 → `E_SIGNATURE` exit 22；IO/权限/temp/sync/rename 失败为现有 CLI I/O exit 2（无 `E_` 码）。新槽须在产出前按槽数和区间解析回读。明文/口令槽还须解锁并与原 DEK 一致，否则 `E_FORMAT`；收件人写入只有公钥，复用既有包装器，并用配套测试身份逐槽验证 DEK 往返，不要求运行时提供新收件人私钥。
- 每个负向按测试名和错误码断言：CLI 互斥/重复/路径/confirm、坏旧凭据、新槽读回、坏祖先链/magic/version/槽区 overlap/hash/MAC、输入读取/输出写入/sync/rename 失败、签名重签/丢弃组合、FEC 表/PARITY/Merkle 不一致。每种失败均断言源不变、既存目标不变、新目标无半成品且无 `.pakt-tmp-*` 残留。shred 成功另断言所有祖先槽区为零、旧代凭据均失败、新代凭据成功，且覆盖范围外字节逐字节不变。
- `vectors/v9` 至少：V9.00 无 FEC 基础；V9.01 generation 2/3 未 shred 新旧凭据与目录/砖/清单不变；V9.02 全祖先槽区 shred 后新代可解/旧代不可解并对照 OUT 与源；V9.03 signed 重签；V9.04 signed 显式丢弃；V9.05 FEC 表与 PARITY 砖逐字节保留且新代全校验；V9.06 参数、坏旧凭据、结构错误码负向。含 MANIFEST、README、独立 Python（不调用 Rust）解析链、区间、目录/FEC/KeySlot hash、CRC/`sb_mac`/签名字段、砖字节与精确错误名/数值；另有 Rust conformance 与 CLI 负向。新增解析入口 fuzz ≥1,000,000 次 deterministic 0 panic，不称 coverage-guided/24h。S3b–S3e 完成后按 M3-A4 全门禁验收；本次冻结不等于实现或验证通过。
#### E-M3-05.6 S3b 内部追加核心本地记录（2026-12-23）

- 已实现内部追加核心：先完整验证输入，再追加 generation 元数据，保留 DEK/UUID/砖/清单，复制目录/FEC，写新槽、可选签名与双超块；未实现 CLI、路径发布或 shred。
- Windows workspace 316 tests、WSL Ubuntu-26.04 workspace 321 tests；两端 fmt、Clippy `-D warnings`、release、Rust v0–v8 通过。Windows 独立 Python v2/v5 通过；WSL Python 校验未运行，解释器缺少 `argon2`。远端 CI 未运行。
- 新增 I/O 错误区分：来源 EOF 仍为 `E_TRUNCATED`，真实文件源 OS I/O 错误保留 CLI I/O exit 2，测试 `brick_source_io_errors_keep_io_exit_mapping`。未增加错误码。以上为 S3b 本地阶段记录，不代表 E-M3-05 全部验收；S3c–S3e 仍待完成。

#### E-M3-05.7 S3c CLI 与无覆盖发布（2026-12-23）

- `pakt rekey` 接入现有追加核心；只接受显式旧/新凭据，不读取 `PAKT_PASSWORD`，不支持 argv 口令。签名归档要求重签或显式丢弃新代签名；FEC 保留。源文件以只读方式打开，要求操作期间不被其他进程修改。
- 同目录独占临时文件写出并 `sync_all`，仅通过硬链接原子创建 OUT；不支持硬链接时失败，不回退为可能覆盖目标的 `rename`。现有目标（含输入的路径别名）与发布竞争映射 `E_ARG`；普通 I/O 为 exit 2。常规失败清理临时文件；强制终止或文件系统拒绝清理时仍可能留临时文件，不会以未完成文件发布 OUT。
- `tests/rekey.rs` 覆盖凭据组合、`E_ARG`/`E_UNLOCK_FAILED`/`E_TRUNCATED`、签名/FEC、源前缀与既存目标不变；`fsutil` 的 `no_replace_publish_*` 覆盖发布竞争和写入故障。S3d shred 与 S3e v9、独立复验和 fuzz 不在本步。
- Windows/WSL Ubuntu-26.04 分别通过 322/327 项 workspace tests，两端 fmt、Clippy `-D warnings`、release 和 Rust v0–v8 通过；`actionlint` 与 `git diff --check` 通过。本轮独立 Python 未跑完（已探测解释器缺 `argon2`），远端 CI 未运行。

#### E-M3-05.8 S3d 历史槽清零（2026-12-23）

- 双开关默认关闭，开启后只改变新 OUT 的祖先槽区。创建临时文件前完整枚举祖先，验证超块、槽范围/记录与摘要、历史目录和砖范围，沿用既有验签与 `sb_mac` 校验；支持合法镜像及全零的已清理祖先槽。写出时直接填零，之后沿用同目录 `sync_all` 和无覆盖发布。
- 回归覆盖旧口令和收件人无法打开清零后的对应历史代、新凭据能打开新代、范围外历史字节逐字节不变、签名/FEC 组合、双开关负向以及深层祖先损坏不发布。实际 sync 故障、系统强制终止及不支持硬链接的文件系统未实测。
- 本地 Windows / WSL Ubuntu-26.04 分别通过 328 / 333 项 workspace 测试；两端 fmt、Clippy `-D warnings`、release、Rust 和独立 Python v0–v8 均通过。Windows `actionlint`、离线 deny、使用本地公告库的 audit 通过；deny 仍报既有重复依赖警告。未核查远端 CI。独立 Python v0–v8 是既有格式回归，不是对新 rekey 格式输出的独立复验。
- 清零不擦输入、备份和快照，不保证物理擦除或防回滚；若 DEK 已泄露，须用新 DEK 重打包。S3e 再补 v9、独立 rekey 复验和新入口 fuzz。

#### E-M3-05.9 S3e v9、独立复验与确定性 fuzz（2026-12-23）

- `vectors/v9` 落盘 V9.00–V9.06 与 SHA-256 清单；Rust 逐字节生成并回读，独立 Python 不执行 Rust/CLI，复核多代链接和元数据区间、目录/FEC/槽摘要、CRC/`sb_mac`、双签、砖字节/Merkle/AEAD、清单内容和保留 FEC/PARITY。V9.06 记录 5 个固定负向，区分格式码和 CLI exit；CLI 参数行为以 Rust 实际入口为准。
- 生产 rekey 仍用原有随机数路径。为保持向量可复现，Rust 生成器先验证真实随机收件人输出，再仅替换公开测试槽及依赖该槽的摘要/MAC/双尾，并重新验证。旧向量、冻结规范、依赖与错误码不变。
- Windows `fuzz-rekey-history` 以种子 `0x50414b540000000f` 运行 1,000,000 次，0 panic，覆盖小型明文整档与定向祖先槽/尾部变异；原始记录见 `docs/fuzz-raw-m3-s3e.txt`。CI 配置新增 v9 双实现校验及 100,000 轮 rekey 冒烟，本地 `actionlint` 通过；远端 CI 未核查。不是 coverage-guided/24h fuzz 或外部安全审计。

- 双平台本地门禁：Windows / WSL Ubuntu-26.04 分别 328 / 333 项 workspace 测试通过；两端 fmt、Clippy `-D warnings`、release、Rust 和独立 Python v0–v9 均通过。离线 deny（既有重复依赖警告）和本地公告库 audit 通过。M3 签核及远端 CI 证据留 S4。

### E-M3-06 依赖、错误码、测试与 fuzz 实施约定

- **依赖**：M3-S0 不新增依赖。M3-S1 若引入签名库，必须在 E-M3-03 记录候选版本、许可证、维护状态、MSRV/平台/`no_std`/unsafe 评估、`cargo deny check` 与 `cargo audit --deny warnings` 结果，精确 pin 并同步 `Cargo.toml`/`Cargo.lock`；不通过则停止该步回 S0 决策，不得手写密码原语或其他绕过。
- **错误码**：沿用 22 码与现有命名，不新增；各 E-M3-03/04/05 必须列出“触发条件 → 错误码 → 断言测试名”，禁止只断言“失败”。`E_SIGNATURE` 在 M3-S1 前仍仅登记（M2 复核 21/22 运行时显式断言）；S1 完成后更新覆盖表为 22/22 并记录。
- **向量**：`vectors/v7` 签名、`vectors/v8` FEC/repair、`vectors/v9` rekey，各含 `MANIFEST.txt`、README、独立 Python 复验（不调用 Rust）；`vectors/v0..v6` 与 `docs/spec-pakt-1.md` 原样保留，CI 向量/Python 步骤扩展为 v0–v9。
- **fuzz**：新增解析面各补入口并运行 ≥10^6 次无 panic（`--profile fuzz`），记录原始输出/耗时/输入数；仅确定性变异口径，不宣称 coverage-guided/24h。
- **性能/回归**：每步复跑 fmt/clippy/tests/release/向量/Python/deny/audit/actionlint；回归历史 STORE 字节（v6 默认哈希夹具及显式 `--codec store` 路径）和已有 codec，并按 E-M3-01.2 测试当前 CLI 默认与显式 PaktLZ FAST 一致；G1/KDF/整砖预算/线程证据不退化或复测说明；共享 VM 噪声/热缓存边界披露。
- **文档/推送**：每步更新 `docs/开发进度.md`、README、CHANGELOG、错误码表、`docs/backlog.md`；新行为/边界同步 `docs/M3范围冻结-v1.md` 状态；远程推送前须用户明确确认并记录 CI run ID/结论。

### E-M3-07 明确暂缓项（回写 backlog，不纳入 M3 首批签核）

- Shamir 分片恢复与硬件密钥槽 `slot_kind=5`（FIDO2/TPM）：保持编号预留与拒绝路径，不实现。
- CHUNKS / `--dedupe` 实际去重、跨信任域限制深化、XATTR、`--on-unsafe-name=skip|rename`：`--dedupe` 在 M3 首批继续 no-op；T29 中“去重不泄漏块相等性”的完整覆盖留后续。
- 追加新砖的增量快照写入、`list --generation N` 历史世代视图、COVER 迷雾砖；rekey 仅做元数据新世代。
- 0x02 PaktLZ-HC 编码器、suite 2 AES-256-GCM、PaktCM。
- `pakt-core`/`pakt-host` 拆 crate、Android JNI/SAF/AAR、macOS/iOS、Windows ARM64/musl 发行构建、coverage-guided/24h fuzz、独立实现/外部安全审计/发布工程。
- 任何默认压缩档位/字典/线程/哈希行为变更与大规模 10 GiB 全 codec 回归；仍按触发式风险补测。