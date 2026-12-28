# Pakt（PAKT-1）

> 不止打包，还是一份约定 / A pack with a pact.

Pakt 是一个离线归档格式与命令行工具：把文件和目录打成单个 `.pakt` 归档，在同一个容器里提供压缩、口令或收件人加密、可验证完整性、可选签名与损坏修复，并对外提供可复用的 Rust 归档引擎。

**当前稳定版：`v1.0.1`。** [GitHub Release](https://github.com/ashes68/pakt/releases/tag/v1.0.1)（源码发行版，不附二进制）；同时发布四个 Rust 库 crate 的 `1.0.1`（`pakt-spec` / `pakt-crypto` / `pakt-filters` / `pakt-engine`）。`pakt-scheduler` 已合并回 `pakt-engine` 内部 `scheduler` 模块，不再独立发布；历史预览包 `pakt-scheduler 0.0.0-preview.3` 保留在 crates.io、不 yank。仓库已开源：参考实现采用 MIT 或 Apache-2.0 双许可，规范与文档采用 CC BY 4.0。请仅用可丢弃数据试用，并保留独立备份。

**已知限制与风险接受**：`v1.0.0` 由预览线直接转正（负责人决定跳过尚未闭合的预览版退出条件），`v1.0.1` 为同一稳定版线的维护版本，不改变下列未完成项状态。`ml-dsa 0.1.3` 集成未完成独立安全审查、风险接受记录未签署；coverage-guided / 24h fuzz 未完成；`A5-WIN-STARTUP`（Windows 短命令变慢）未修复；未做发布回滚演练与漏洞邮箱端到端验证；仅验证 Windows x64 MSVC 与 WSL Ubuntu-26.04 x86_64 GNU。以上均为已知未验证项，不表述为已通过。

**[查看功能、风险与验证状态报告](docs/预览版功能与风险报告-v1.md)** · **[v1.0.0 退出预览决定](docs/路线图与预览版退出条件-v1.md#v100-exit)**

## 能力概览

- **单文件离线归档**：64 B 文件头、自包含清单、按砖（brick）校验与可校验跳读。
- **压缩与过滤器**：默认 PaktLZ FAST（v3 编码器改用 5 字节哈希链与浅链 lazy 查找，PZL1 位流与解码器不变，默认输出字节相对旧版变化且压缩率/速度语料相关，详见 CHANGELOG；非竞争下大于 64 KiB 的数据帧会自动做 64 KiB STORE 预检与回退，压不动的帧直接按 STORE 存储）；另支持 STORE、Zstd、XZ（显式 `--codec xz` 对大于 64 KiB 的帧同样先做 64 KiB 预检与整帧 STORE 回退；默认 preset 6（Normal BT4），`--codec xz` 或 `--compete` 下可用 `--xz-profile max|balanced|fast` 选择编码策略（`balanced`=Normal HC4 `nice_len=32` 中间档，`fast`=preset 1 Fast HC4），码流与读取端不变）与逐帧竞争选择（竞争统一 4 MiB 帧，大于 64 KiB 的帧先做 64 KiB 样本探测，所有候选样本都压不过 STORE 时直接写 STORE、不再整帧编码）；支持强制预压缩过滤器、字典与固实组；另提供三项显式 opt-in 压缩率开关（输出仍是标准 PAKT-1 帧与 EXTENTS，官方旧解码器可直接读取）：`--coalesce`（不按单文件切帧，把非固实文件字节连续共帧并写普通 EXTENTS 切片，默认与 `--compete`、`--dict auto` 互斥；提升跨小文件与跨文件冗余压缩率，代价是随机单文件读取需解码所在整帧）、`--auto-filter`（用 128 KiB 分层抽样按 PaktLZ FAST 打分在 `none`/`bcj-x86`/`delta:2`+`shuffle:2`/`delta:2`/`shuffle:2` 中按 2% 滞回选滤器，与显式 `--filter`、`--compete` 互斥）和 `--zstd-profile fast|balanced|max`（仅 `--codec zstd`，对应 Zstd 级别 3/7/13，默认 `fast` 字节不变）。全量解包（不传成员名）采用单遍融合提取：一次解锁与逐砖解码同时完成整档校验（砖认证、Merkle 根、FEC parity_mac、每文件 `content_hash` 与 EXTENTS/SOLID 规则）和成员临时文件写入（目标目录内同目录 `.pakt-tmp-*`，封存时 fsync；临时文件 create/write/mtime/fsync/close 由按条目分片的内部写线程池并行执行，最多 16 个 I/O 辅助线程并以全局 32 MiB 字节预算背压，独立于 `--threads` 读并发且写入顺序确定；归档所需目录在扫描前并行预创建并记录，失败/取消回滚本次新建目录），整档校验通过后才按清单顺序 rename 发布并逐个发出 `Extract` 进度（保持 S4 取消语义：发布阶段第 k 个 `Extract` 事件取消仅前 k 个文件落盘，此前已发布的目录条目保留）；校验失败或取消会清理临时文件与本次新建目录，已存在目标在发布前复查并拒绝（`E_PATH`）；逐文件 extent 砖号非单调的归档回退为整档 verify 后逐成员提取。按成员选择提取仍走单文件按需流式路径。
- **加密与签名**：口令或收件人公钥加密；可选 Ed25519 + ML-DSA-65 双算法归档签名。
- **完整性与修复**：BLAKE3 链与逐砖 AEAD；可选 FEC 冗余（`--fec-profile light|balanced` 按连续数据段自动均分 k≤64 条带、覆盖尾砖，并按校验开销与元数据代价自动选择更小的帧/砖目标；抽样发现大文件仍可压缩或含字典/固实组时保持默认帧上限，`strong`/旧 `--fec` 保持固定 16,2）与 `pakt repair` 原地修复；`pakt rekey` 支持换密换钥。
- **CLI 体验**：7 个长耗时命令支持进度条与 Ctrl+C / Ctrl+Break 协作式取消（退出码 130），进度只写 stderr，不污染 stdout；`pakt pack --threads N` 可选启用写侧帧并行，`verify`/`extract` 等 `--threads N` 读侧除多砖并行外，在单砖多帧且声明解码预算允许时会启用帧级并行。
- **Rust 库 API**：`pakt-engine` 提供读侧、写侧、提取、签名、修复、换钥、密钥文件、进度/取消与 push 式流写入器；写侧支持公开 `WriteOptions`/`pack_paths_with_write_options`/`PushArchiveWriter::new_with_write_options` 的有界有序帧并行，并提供 `tuning` 设备性能自适应规划 API（`DeviceProfile`/`WorkloadHint`/`ExecutionPolicy`/`plan_execution` → `ExecutionPlan`），以及可选的 `OperationContext`/`ExecutionRecorder`/`ExecutionReport` 执行记账（计划槽位/预留 vs 实际调度记账峰值，不是进程 RSS）；仅支持 64 位目标，最低 Rust `1.92`。
- **实验与预研边界**：`Codec::PaktLzHc`（`0x02`）是实验性变体（CLI 不暴露、不推荐新归档）；PaktCM 仍是独立预研线，未纳入当前默认能力。

## 快速上手（CLI）

源码构建最低为 Rust `1.92`，仓库默认开发工具链为 `1.100.1`。以下为 Windows PowerShell 示例；Linux/WSL 将 `target\release\pakt.exe` 换成 `./target/release/pakt`：

```powershell
cargo build --release --locked -p pakt-cli
Set-Content -Path hello.txt -Value 'Hello, Pakt' -Encoding UTF8
.\target\release\pakt.exe pack -o hello.pakt --plaintext hello.txt
.\target\release\pakt.exe verify hello.pakt --plaintext
.\target\release\pakt.exe extract hello.pakt -C out --plaintext
```

示例使用不加密的 `--plaintext`。普通 `pack` 默认使用 PaktLZ FAST；需要不压缩时显式传入 `--codec store`。其他命令见 `pakt --help`。

写侧并行（P1 + P3 STORE 封砖流水线）：`pakt pack --threads N`（省略或 `1` 保持原单线程路径）把完整数据帧编码放入有界有序工作窗口，协调线程仍独占归档状态、按提交顺序接收结果并封砖写盘。支持 PaktLZ FAST/HC、Zstd、XZ 与 `--compete`，固定元数据/清单时与单线程归档**逐字节一致**；纯 STORE（`--codec store` 且未开 `--compete`）不走帧编码窗口，而是在 `threads > 1` 且预算至少 2 槽时走有界有序**封砖流水线**：worker 并行做砖明文组装、`seal_brick`（AEAD）与砖头/叶哈希，协调线程仍独占写盘、Merkle 目录与 FEC 顺序观察，砖索引/FEC 条带顺序与单线程一致；`threads = 1` 或预算不足 2 槽保持原同步路径。`--threads` 必须为正整数，缺值/重复/非法返回 `E_ARG`（退出码 2）。桌面写窗口预算已由 P0 实测冻结为 **256 MiB**（读窗口 96 MiB；预算只限制在途任务预留之和，不是进程 RSS 上限）；XZ 编码器工作集按 profile 用窗口 + `Hash234` + BT4/HC4 表估算（`lzma2_get_memory_usage` 是解码器口径，旧预留曾严重低估 XZ Max）。P5b 多帧矩阵重校准后，256 MiB 写窗口可容纳 XZ Max 8 MiB 约 2 槽、XZ Balanced/Fast 约 3 槽、`--compete` 4 MiB 约 4 槽、PaktLZ 4 MiB 8 槽（预算上限；4 线程→4 槽、8 线程→8 槽，单任务预留 29,396 KiB）、PaktLZ-HC 4 MiB 2 槽（107,220 KiB，过滤链 111,317 KiB）、Zstd 4 MiB 约 11 槽；纯 STORE 封砖任务单槽预留 `43,600 KiB`（→6 槽，实际并发还受 `--threads` 与 CPU 数约束），预算只够 1 槽时自动走同步路径；当前核心不引入异步运行时依赖，也不支持运行中途改线程数；第三方异步宿主可按需启用 `pakt-engine` 默认关闭的 `async` feature（P6，纯 std 线程卸载，无 tokio/全局线程池，详见开发指南 §6.13）。架构细节与 P0 实测记录见 [三编码器统一多线程设计草案 v1](docs/三编码器统一多线程设计草案-v1.md)。

设备性能自适应（P2 + P4 慢存储规则）：库新增 `pakt_engine::tuning` 纯函数规划 API（根导出 `plan_execution`、`DeviceProfile`、`WorkloadHint`、`ExecutionPolicy`、`ExecutionPlan` 等），第三方应用可按宿主提供的 CPU/内存/省电/热节流/存储类型与冷热缓存提示（`with_storage_class` / `with_cold_storage`）和操作负载规划并发，自动在 CPU 不足、小任务（<8 MiB）、单帧/单砖、纯 STORE 且非 SSD/NVMe、预算不足或省电/热节流时关闭多线程，并把可用的 `ReadOptions`/`WriteOptions` 填进既有入口；规划器是纯函数、不改归档字节，不自动改 codec/XZ 档位/过滤/加密（`suggested_xz_profile` 仅在显式允许折衷时给出 `Balanced` 建议）。纯 STORE 写侧在自动模式下随封砖流水线一起在 `SataSsd`/`Nvme` 提示且为多砖时启用，其他存储提示保守关闭；`Fixed` 显式模式可覆盖存储/大小/冷盘启发式（仍受 64 槽、请求线程数与预算约束）。**读侧慢存储限流**：Auto 读操作（Verify/Extract/List）在热 HDD/移动盘上限 2 线程、冷 HDD/移动盘禁用（`DisabledByStorage`），网络盘热 4/冷 2，未知存储冷盘上限 2，SATA SSD/NVMe 不受额外限流；Pack 不受读上限影响。CLI 尚未增加 `--threads auto`，现有 `--threads N` 与默认单线程不变；API 用法与规则见开发指南 §6.11。**解压/校验同样在设计内**：`WorkloadHint` 支持 `Verify`/`Extract`/`List`，`plan.read()` 可直接传给 `ExtractOptions { read, .. }` 与 `verify_archive_source_with_options`；纯 STORE 读自动模式仅在 SATA SSD/NVMe 提示下启用，其他存储默认保守关闭（Fixed 显式模式仍可强制）。单砖多帧读侧并行（P4）受归档声明 `max_decoder_mem_kib` 约束，默认 24 MiB 下 XZ/Zstd 大工作集帧常回退顺序，实际主要受益于 PaktLZ 单砖多帧或显式抬高解码预算的归档。

架构收口：`ExecutionPlan` 增量提供只读 `route()` / `planned_slots()` / `task_reserve_kib()` / `window_budget_kib()` 与 `ExecutionRoute`，规划与运行共用同一预留/预算算术；帧上限与任务预留统一由内部 `resources.rs::CodecDescriptor` 描述，整帧编码策略（非竞争预检/STORE 回退、`--compete` 候选与样本快速退出）收口到内部 `codec_policy.rs`，`stream.rs` 拆出 `manifest`/`unlock`/`verify`/`read` 子模块而保持公共导出路径与单写者有序提交不变。**P5/P5b 可选执行报告与多帧校准矩阵**：`pack_paths_with_context`、`verify_archive_source_with_context` 与 `PushArchiveWriter::new_with_context` 可通过 `OperationContext::with_recorder(ExecutionRecorder)` 记录调度预留峰值与完成工作单元数（无 recorder 时热路径不变），`ExecutionReport` 提供 `within_planned_peak()`/`budget_headroom_kib()`；口径仍是调度记账而非 OS RSS。`tools/run_pack_peak_calibration.py` + `examples/pack_peak_probe.rs` 已扩展为 19 用例 full 矩阵（XZ Max/Balanced/Fast、`--compete`、非空过滤链、PaktLZ-HC、真实壁纸+随机+数值+结构化 mixed 语料），在 Windows 暖、WSL2 暖、WSL 页缓存冷各跑 3 轮中位（共 171 次），全部 `within_planned_peak=true`/`verified=true`；3 轮中位 WS 最高为计划的 93.0%、单轮最高 95.5%。矩阵暴露并重校准两项预留：PaktLZ 4 MiB 单任务 22,228→**29,396 KiB**（工作集 `4×raw+4096`），PaktLZ-HC 新增独立哈希链索引后 **107,220 KiB**（256 MiB 下 2 槽），Zstd/XZ/compete/STORE 不变；详见 [多帧峰值校准记录 v2](docs/Pack-多帧峰值校准记录-v2.md)、三份 `docs/pack-peak-calibration-matrix-2026-12-26-*.json` 与 [v1 历史记录](docs/Pack-多帧峰值校准记录-v1.md)。真实 HDD/网络盘/移动盘硬件（仅 P4 慢源/慢 sink 模拟测试）、字典/加密/FEC、mixed 上的 XZ Max/compete、Windows 冷缓存与 extract 多阶段聚合仍未覆盖；长期边界与明确不做项见 [ADR-0001](docs/ADR-0001-长期架构边界.md)，可用 `python tools/check_architecture_guards.py` 检查无 unsafe/依赖边界/默认单线程。

**P6 可选异步接口（`async` feature）**：`pakt-engine` 新增默认关闭的 `async` feature 与 `pakt_engine::future`（根导出），第三方可启用 `features = ["async"]` 使用 `spawn_blocking`、`pack_paths_async`、`verify_archive_file_async`、`extract_archive_async`、`OwnedSecret`、`AsyncOperationControl`、`AsyncError`/`JoinError`。纯标准库实现，每次调用一个名为 `pakt-async` 的 OS 线程执行既有同步入口，可在任意异步执行器 poll；无 tokio/async-std、无全局线程池、无新依赖、无 `unsafe`。Future drop 不会终止后台线程，取消通过 `CancelToken` 协作完成；pack/verify 转发进度、取消与 `ExecutionRecorder`，extract 仅转发进度/取消（聚合执行报告尚未接入）。默认构建不编译该模块，不改变同步 API、CLI、归档字节、冻结格式/向量、错误码或默认 `threads=1`；详见开发指南 §6.13。

阶段剖析与 STORE 封砖流水线（P3）：早期短测显示 PaktLZ/Zstd/XZ 写侧由编码主导，协调线程封砖/写盘/接收占比很小；纯 STORE 128 MiB 写侧 `seal` 约占 31%，是唯一较明显候选。本轮据此落地纯 STORE 封砖流水线（与帧编码窗口共用内部 `OrderedWindow` 调度，`frame_window` 与新增 `seal_window` 均为其薄封装）：worker 并行封砖/叶哈希，协调线程顺序 append 并观察 FEC，`threads=1` 保持原同步路径。Windows 本机 i5-10400 release CLI 对 128 MiB 随机数据（`--plaintext --no-progress --codec store`、热缓存）5 轮交错短测中位：`--threads 1` **607.9 ms** → `--threads 4` **385.4 ms**（约 **1.58×**，耗时约 -36.6%；归档均 134,289,263 B，双方 verify 通过）。已有砖级并行读在 32 MiB 归档短测中 t4 相对 t1 约 1.6–2.0x（含进程启动）。P3 当时未启动 P4；后续 P4 已落地单砖多帧并行解码与冷盘/HDD/网络盘读并发上限（正确性由定向测试与慢源/慢 sink 模拟测试锁定，真实 HDD/网络盘硬件与端到端加速比尚未实测；默认 24 MiB 解码预算下 XZ/Zstd 大工作集帧会回退顺序）；后续 P5/P5b 已补齐可选 `ExecutionReport`/`OperationContext` 与多帧校准矩阵探针（含 PaktLZ/PaktLZ-HC 预留重校准，见上段与开发指南 §6.12），仍不落地 scratch 复用/feeder 预读；详情、固定元数据逐字节一致/FEC 顺序测试与边界见 [设计草案](docs/三编码器统一多线程设计草案-v1.md) §10 P3/P4/P5 小节。

关于已经压缩过的视频/图片等大文件：无损压缩本来就压不动 H.264/H.265/AV1 或 JPEG 的内部码流，但非竞争 PaktLZ 会自动避免“白忙一场”——大于 64 KiB 的数据帧先取前 64 KiB 做 PaktLZ 预检，采样压不小就直接写 STORE 帧、跳过整帧 PaktLZ 编码；预检通过的再比较完整帧大小，只有严格小于 STORE 才保留 PaktLZ（平局也归 STORE）。因此视频帧体不会再因压缩而膨胀，实测整包体积都比纯 STORE 更小（相对原文件最多只剩容器对齐填充的极微量固定开销），打包耗时也贴近直接存储；≤64 KiB 小帧与显式 `--codec store/zstd` 规则不变。显式 `--codec xz` 对大于 64 KiB 的数据帧套用同样的 64 KiB 预检与整帧 STORE 回退（预检用 64 KiB 字典与当前 `--xz-profile`；完整 XZ 帧严格小于 STORE 帧才保留，平局归 STORE），≤64 KiB 小帧仍直接走 XZ。`--compete`（竞争模式）自 2026-12-26 起改用 4 MiB 帧，让 PaktLZ、Zstd、XZ 都参与每帧竞争；超过 64 KiB 的帧先以 64 KiB 样本比较 STORE 与各非 STORE 候选，若没有任何候选的样本帧严格小于 STORE 样帧，就直接写 STORE 帧、不再整帧运行 Zstd/XZ/PaktLZ（平局同样归 STORE）。这样视频/图片开竞争也不会再像旧版那样慢几十倍，可压数据仍逐帧挑选更小的候选。若明确只存视频并追求最短打包时间，仍可直接加 `--codec store`。

关于竞争模式的实测：在 release 构建、`--plaintext` 与热缓存下，64 MiB 不可压随机数据 `--compete` 预热后 5 轮中位约 0.53 s（归档 67,180,399 B），同数据 `--codec store` 约 0.335 s（归档 67,147,247 B，差异来自容器对齐与固定开销）；64 MiB 可压重复文本 `--compete` 约 0.412 s（归档 13,519 B），同数据 `--codec store` 约 0.073 s（归档 5,383,327 B）。旧 `--compete` 在 223 MiB 视频小样上 5 轮中位约 92.53 s，新逻辑已不再对不可压帧整帧运行 XZ/Zstd；真实 108 文件规模尚未在本轮复测，上述合成数据仅用于验证快速退出路径和量级（完整逐次记录见 [CHANGELOG](CHANGELOG.md)）。

实测参考（同机 release、不加密的 `--plaintext`，详细口径见 [CHANGELOG](CHANGELOG.md)）：108 个 H.264/HEVC 视频与 JPEG 图片共约 8.82 GiB 混排时，默认 PaktLZ 打包中位耗时从 **124.5 s 降到 39.2 s（约 3.2 倍，接近纯 `--codec store` 的 37.7 s）**，归档比纯 STORE 小且不比原文件膨胀；另一组 1.54 GiB 视频从 21.1 s 降到 7.3 s（约 2.9 倍）。可压源码的压缩码流和帧头与改动前逐字节一致，只多花 64 KiB 采样预检本身的少量常数时间（240 MiB 纯代码三方交错复测 `pack` 中位：无预检基线约 6.41 s、现版约 6.59 s；早期实现多构造 STORE 候选缓冲带来的额外开销已消除）；少数“前 64 KiB 不可压、后半段略可压”的视频帧会比旧 PaktLZ 略少省一点空间（详见 CHANGELOG）。

长耗时命令（`pack`、`extract`、`verify`、`list`、`sign`、`rekey`、`repair`）在终端 stderr 默认显示进度条，脚本/管道下默认关闭；可用 `--progress` 强制开启（管道下按行输出快照）或 `--no-progress` 强制关闭。进度行同时显示实时平滑速率、已耗时与预计剩余（字节阶段按 `MiB/s` 等字节速率，`verify` 按 `bricks/s`；总量或速率未知时显示 `--`）。按 **Ctrl+C**（Windows 也支持 **Ctrl+Break**）在下一个数据块/条带边界协作取消并退出码 **130**（stderr `pakt: cancelled`），不会发布半成品归档；再按一次会立即强制退出（退出码 130，可能留下 `.pakt-tmp-*` 临时文件需手动清理）。

**全量提取并行写入与 PaktLZ FAST v3 实测（Windows x64 release，本机热页缓存，详细口径见 [CHANGELOG](CHANGELOG.md)）**：全量提取（`--plaintext --no-progress`，5 轮中位）QQ 目录 2,197 文件归档 `--threads 4` **6,446.9→3,352.3 ms（-48.0%，1.92×）**、默认线程 **7,415.4→3,336.3 ms（-55.0%，2.22×）**，微信目录 437 文件归档 `--threads 4` **1,315.1→604.1 ms（-54.1%，2.18×）**，1,200 个文本文件（均值约 32.5 KiB）的 `--coalesce` 归档 `--threads 4` **2,548.7→1,280.2 ms（-49.8%，1.99×）**；新二进制并行 I/O 单轮波动较大（QQ t4 3,014–3,834 ms，口径见 CHANGELOG），输出树逐文件 SHA-256/mtime/只读属性与基线及源一致。PaktLZ FAST v3 使 `bench codec` wmp.dll 11.46 MB 帧 **1,632.9→942.6 ms（-42.3%）** 且 ratio 0.4260→0.4250，10 个系统 DLL/EXE 共 315.5 MB `pack --threads 4` **12,586→7,655.5 ms（-39.2%）**（归档 -0.12%）；语料相关结果（QQ 目录归档 +0.03%）与未验证项（WSL/冷缓存/非 Windows）见 CHANGELOG。全量提取的内部写线程池默认按逻辑核数×2 自动（clamp 2..=16，独立于 `--threads`），可用环境变量 `PAKT_EXTRACT_WRITE_THREADS` 覆盖：`off`/`0`/`1` 关闭为协调线程直写（不派生辅助线程），`2..=16` 指定写线程数，未设或 `auto` 为默认自动。

## 作为 Rust 库使用（`pakt-engine`）

从 crates.io 引入（版本精确固定为 `1.0.1`）：

```toml
[dependencies]
pakt-engine = { version = "=1.0.1" }
```

workspace 内联调或原型期仍可使用本地 path 依赖：

```toml
[dependencies]
pakt-engine = { path = "../pakt/crates/pakt-engine" }
```

`pakt-engine` 的公开面覆盖：

- **读侧**：`inspect_archive_source`、`verify_archive_source_with_options`、`ArchiveReader`（列成员与按成员流式读取）。
- **写侧与提取**：`pack_paths`、`pack_paths_with_write_options`、`PushArchiveWriter::new_with_write_options`、`WriteOptions`、`PackOptions`、`extract_archive`、`ExtractOptions`，以及 `host` 模块（原子写、临时文件、时间/权限映射、CSPRNG）。
- **签名、修复与换钥**：`sign_archive`、`repair_keyed` / `repair_no_key`、`rekey_archive` / `write_rekey_archive`。
- **密钥文件**：`keygen_identity` / `keygen_signing_key`、`read_identity_key` / `read_signing_key`、`Identity`。
- **进度与取消**：`ProgressObserver`、`CancelToken`、`OperationControl` 与各 `*_with_control` 入口；取消返回 `EngineError::Cancelled`。
- **并发与设备自适应**：`ReadOptions`/`WriteOptions` 显式并发与窗口预算；`tuning::{plan_execution, DeviceProfile, StorageClass, WorkloadOperation, WorkloadHint, ConcurrencyMode, ExecutionPolicy, PlanReason, ExecutionPlan}` 纯函数规划（`#[non_exhaustive]` + getter；`DeviceProfile::with_cold_storage` 与 `PlanReason::DisabledByStorage` 覆盖冷盘/慢存储场景，详见开发指南 §6.11）。
- **流式写入**：`PackEntry`、`PushArchiveWriter`。
- **错误模型**：`EngineError::{Pakt, Io, Arg, Cancelled}`；`Pakt` 透传 22 个冻结 `ErrorCode`。

库不依赖 `pakt-cli`。`Codec::PaktLzHc`（`0x02`）为实验性变体：CLI 不暴露、`Codec::parse_cli("paktlz-hc")` 返回 `None`、不推荐新归档使用，仅保留 `0x02` 解码与库内显式实验。

库默认 `PackOptions::codec` 仍是 `Codec::Store`；库调用方若显式设置 `Codec::PaktLz` 且 `compete: false`（对应 CLI 默认或 `--codec paktlz`），同样适用上述“大于 64 KiB 数据帧的 64 KiB 预检与整帧 STORE 回退”规则，回退帧为普通 `STORE` 帧（`codec_id=0x00`、空过滤链、`dict_ref=0`），格式、读取兼容性与 `paktlz::encode_fast*` 纯编码器函数均不变。显式设置 `compete: true` 时，帧上限同样收敛为 4 MiB，且大于 64 KiB 的帧适用上述 64 KiB 样本 STORE 快速退出规则；`--compete` 旧版生成的 8 MiB 帧归档仍可正常读取（读取按超块/帧头参数解帧）。显式 `Codec::Xz` 且 `compete: false` 时，大于 64 KiB 的数据帧同样适用 XZ 64 KiB 预检与整帧 STORE 回退；≤64 KiB 小帧与 `--compete` 规则不变。

```rust
use pakt_engine::{inspect_archive_source, verify_archive_source_with_options, ArchiveReader, FileSource, ReadOptions, Secret};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let source = FileSource::open(std::path::Path::new("hello.pakt")).expect("open archive");
    let len = source.len();
    let _meta = inspect_archive_source(&source, len).expect("unauthenticated metadata");
    let summary = verify_archive_source_with_options(&source, len, Secret::Plaintext, None, ReadOptions::sequential()).expect("verify whole archive");
    let reader = ArchiveReader::open(source, len, Secret::Plaintext).expect("open reader");
    let idx = reader.find_file("hello.txt").expect("member exists");
    let mut out = Vec::new();
    reader.stream_file_with_options(idx, &mut out, ReadOptions::sequential()).expect("stream member");
    assert_eq!(out, std::fs::read("hello.txt")?);
    let _ = summary.merkle_root;
    Ok(())
}
```

设备性能自适应规划示例（纯函数，不改变 `PackOptions`；把 `plan.write()` 传给 `pack_paths_with_write_options` / `pack_paths_with_control_and_write_options` / `PushArchiveWriter::new_with_write_options` 即可，`plan.read()` 可传给 verify/extract/stream 的读选项）：

```rust
use pakt_engine::{tuning::{plan_execution, DeviceProfile, ExecutionPolicy, StorageClass, WorkloadHint, WorkloadOperation}, Codec};

let device = DeviceProfile::basic()
    .with_available_memory(8 * 1024 * 1024 * 1024)
    .with_storage_class(StorageClass::Hdd)
    .with_cold_storage(true); // 冷 HDD 读会自动顺序执行；Fixed 可显式覆盖
let workload = WorkloadHint::new(WorkloadOperation::Verify)
    .with_codec(Codec::PaktLz)
    .with_input_bytes(512 * 1024 * 1024)
    .with_estimated_bricks(64);
let plan = plan_execution(&device, &workload, &ExecutionPolicy::auto())?;
println!("{}", plan.explain());
let read_options = plan.read();
```

完整可编译调用范例（打包、流式写入、解压、校验与成员流式读取）见 [`crates/pakt-engine/examples/developer_integration.rs`](crates/pakt-engine/examples/developer_integration.rs)；该示例已通过 `cargo clippy -p pakt-engine --example developer_integration -- -D warnings`。

库 crate 的职责与发布顺序为：

| crate | 职责 |
|---|---|
| [`pakt-spec`](https://crates.io/crates/pakt-spec) | PAKT-1 格式基础类型、常量、错误与布局校验 |
| [`pakt-crypto`](https://crates.io/crates/pakt-crypto) | 密钥槽、AEAD、签名与 FEC MAC |
| [`pakt-filters`](https://crates.io/crates/pakt-filters) | 强制预压缩过滤器 |
| [`pakt-engine`](https://crates.io/crates/pakt-engine) | 归档读/写/提取/签名/修复/换钥引擎（含内部 `scheduler` 调度模块） |

> `pakt-scheduler` 已合并回 `pakt-engine` 内部 `scheduler` 模块，不再独立发布；历史预览包 `0.0.0-preview.3` 仍保留在 crates.io（不 yank），仅用于维持旧预览版的精确依赖解析。

完整 API 契约、安全四态、错误码与扩展维护规则见 **[pakt-engine 开发指南](docs/pakt-engine-开发指南-v1.md)**；只依赖 `pakt-engine` 的独立消费端示例见 [`crates/pakt-engine-smoke`](crates/pakt-engine-smoke)。发布与版本记录见 [变更日志](CHANGELOG.md)。

## 文档

- [PAKT-1 格式规范](docs/spec-pakt-1.md) · [M1](docs/Pakt-M1-勘误-v0.1.md) / [M2](docs/Pakt-M2-勘误-v0.2.md) / [M3](docs/Pakt-M3-勘误-v0.3.md) 勘误
- [预览版功能与风险报告](docs/预览版功能与风险报告-v1.md) · [路线图与发布条件](docs/路线图与预览版退出条件-v1.md)
- [pakt-engine 开发指南](docs/pakt-engine-开发指南-v1.md)
- [变更日志](CHANGELOG.md) · [安全政策与私密漏洞报告](SECURITY.md)

公开仓库仅保留对外文档；实施与证据记录、工程质量标准、规划/进度、backlog、基准原始数据与里程碑签核等内部过程文档已从当前版本移除，需要追溯时可在 Git 历史中查阅。

## 许可

规范与项目文档采用 [CC BY 4.0](LICENSE-CC-BY-4.0)。参考实现、CLI、测试、工具和生成向量采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)；归属声明见 [NOTICE](NOTICE)。