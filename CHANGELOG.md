# Changelog

本项目从 M0 起按小步记录；冻结字节变更必须同步勘误与 `vector_set`。

## v1.0.1（2026-12-28，维护版：压缩率开关、自适应 FEC、全量提取并行写入与 PaktLZ FAST v3；不改 PAKT-1 字节格式）

- **版本与发布目标**：workspace 版本 `1.0.0` → `1.0.1`（内部依赖精确 pin 同步）；四个库 crate 按序发布 `1.0.1` 到 crates.io：`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine`；GitHub tag/Release `v1.0.1`（源码发行，不附二进制）。PAKT-1 字节格式、冻结向量 `vectors/v0..v9`、22 个错误码与 `1.x` 向后兼容承诺不变。
- **发布后状态（2026-12-28 已回读）**：git 提交 `99a1873`（`release: prepare v1.0.1 maintenance release`）已推送 `origin/main`；附注 tag `v1.0.1` 已推送；GitHub Release `v1.0.1` 已创建（Latest，非 pre-release）。crates.io 四库 `1.0.1` 按序发布成功并回读均未 yank：`pakt-spec`（07:22:34 UTC）→ `pakt-crypto`（07:22:53 UTC）→ `pakt-filters`（07:23:02 UTC）→ `pakt-engine`（07:23:22 UTC）。
- **范围与兼容性**：本轮只改提取写侧 I/O 调度与 PaktLZ FAST 编码器匹配查找。PAKT-1 字节格式、冻结黄金向量（`vectors/v0..v9`）、22 个错误码、公开 API 签名、默认 `threads=1`、默认 CLI `paktlz` 与默认库 `Store` 均不变；全量提取“校验通过前只写临时文件、通过后按清单顺序发布；失败/取消清理临时文件与本次新建目录”的安全契约不变。PAKT-1 冻结向量与解码器未动，但 PaktLZ FAST 默认输出字节因匹配策略变化而改变（PZL1 位流语法与解码器不变，属 E-M2-11 允许范围），oracle 摘要更新为 `348165ba5fd4725793cca9ea1fe7ca40bac88bc4aed85b314b7c1e79d0e30369`（旧 `3fdf1938…00abd6`）。
- **全量提取第四批：并行临时文件写入线程池（`crates/pakt-engine/src/extract.rs`）**：
  - 融合扫描把每个成员的 `Start/Bytes/Finish` 事件交给新增内部 `WriterPool`：`FusedFullSink` 按常规文件数启动 `logical*2`（`available_parallelism` 缺省 4）并 clamp 到 2..=16、且不超过文件数的写线程（纯目录/空归档不建池），每线程独立有界队列深度 `WRITER_QUEUE_DEPTH=8`，按 `entry_index % workers` 分片保序执行同目录 `.pakt-tmp-*` 临时文件 create → write → mtime → fsync → close（`AtomicFile::seal`），不 rename、不校验、不写报告；发布 rename、目标占用复查、mode/报告、`Extract` 进度事件与 `control.check()` 仍全部由协调线程严格按清单顺序执行（S4 第 k 个 `Extract` 取消前缀语义不变）。
  - 背压：新增全局 32 MiB 队列字节预算 `ByteBudget`/`BytePermit`（RAII，写线程写完或丢弃后释放并唤醒生产者；单块超过预算且当前无在途字节时仍放行，避免死锁）。写线程报错/中止时置 abort 并经字节预算唤醒阻塞等待的生产者（`reserve` 返回错误），丢弃未封存临时文件；`Drop` 清理与 `CreatedDirs` 回滚保持原语义。提取峰值内存仍受一份解码窗口 + 有界队列约束。
  - 并行目录准备：`prepare()` 先并行做全部目标占用预检（结果按清单顺序折叠，错误确定性保持），再按 `(深度, 路径)` 排序逐层并行 `create_dir` 并记录本次新建目录；目录元数据回填按深度层逐层并行（同层并行且父子跨层严格子先父后）并保持告警保序；Windows 新建非只读文件仍跳过恒为 no-op 的权限写。写线程池是 I/O 辅助线程，独立于 `ReadOptions.threads`，默认单线程 CLI 提取同样受益，输出确定性不变。
  - 回归测试：`tests/fused_extract.rs` 新增 2 项（多文件跨多砖并行写入的顺序/内容/无残留；发布阶段取消只保留清单前缀），该文件共 7 项通过；`extract.rs` 单元测试新增 3 项（写线程数界限、字节预算超限首块放行与释放、阻塞预算等待可被 abort 唤醒）。
- **PaktLZ FAST v3：5 字节哈希链 + 浅链 lazy（`crates/pakt-engine/src/paktlz.rs`）**：
  - FAST 主查找从 4 字节哈希改为 5 字节哈希（`fast_hash5`/`fast_hash_insert5`：低位 u32 与第 5 字节拼成 40 位后乘黄金比例常数取高位；剩余不足 5 字节的位置不插入），lazy lookahead 查找链深降为 `PAKTLZ_FAST_LAZY_CHAIN=4`、lazy 阈值 48→16，主查找链上限保持 `PAKTLZ_FAST_MAX_CHAIN=64`；HC 编码器继续用 4 字节哈希不变。PZL1 位流、共享解码器与 HC 输出均未改。
  - 编解码微基准（`pakt bench codec --codec paktlz`，Windows x64 release 热缓存）：wmp.dll 11,456,000 B **1,632.9→942.6 ms（-42.3%）**、ratio 0.4260→0.4250（-0.3%）；text4m.bin 4,194,304 B **204.8→134.5 ms（-34.3%）**、ratio 0.1564→0.1561；nt_msg.db 90.6→88.0 ms（ratio 0.8602 持平）；qq-log 171→177 ms（噪声）。参数扫描还覆盖 hash4/hash5、chain 16–48、lazy 8–48、lazy_chain 2–24 与 skip_shift 5/6；skip_shift 5/6 使不可压数据体积 +1.5%，放弃。
  - 真实打包 A/B（基线 `34eb797` release，热缓存）：10 个系统 DLL/EXE 共 315,510,664 B `--codec paktlz --threads 4` **12,586→7,655.5 ms（-39.2%）**、`--threads 1` **30,890→20,086 ms（-35.0%）**，归档 106,050,415→105,927,535 B（-0.12%）；1,200 个文本文件（源 39,937,219 B，均值约 32.5 KiB）`--coalesce --codec paktlz --threads 4` **870.1→694.2 ms（-20.2%）**，归档 6,399,567→6,362,703 B（-0.58%）；QQ 目录 2,197 文件 `--codec paktlz --threads 4` **2,871.5→2,633.7 ms（-8.3%）**，归档 237,122,607→237,196,335 B（**+0.03%，如实记录，语料相关**）。t1/t4 输出逐字节一致，双方 `verify` 退出码 0。
- **全量提取并行写入 A/B（Windows x64 release，本机热页缓存，`--plaintext --no-progress`，基线二进制 `34eb797`，最终二进制复测 5 轮中位，同轮先基线后新版）**：
  - QQ 归档（`qq-paktlz-nofec.pakt`，237,098,031 B，2,197 文件）`--threads 4` 提取 **6,446.9→3,352.3 ms（-48.0%，1.92×）**；默认线程 **7,415.4→3,336.3 ms（-55.0%，2.22×）**；微信归档（74,878,723 B，437 文件）`--threads 4` **1,315.1→604.1 ms（-54.1%，2.18×）**；1,200 个文本文件（源 39,937,219 B）`--coalesce` 归档 `--threads 4` **2,548.7→1,280.2 ms（-49.8%，1.99×）**。新二进制单轮波动明显（QQ t4 3,014–3,834 ms、小文件 1,128.9–2,313.2 ms，前一轮复测 QQ t4 中位 3,567.4 ms），基线单轮相对稳定（QQ 6,324–6,598 ms、默认线程 7,370.6–7,742.7 ms）；`verify` 路径未改（QQ t4 482.9→514.1 ms 为噪声）。输出树逐文件内容 SHA-256/size/mtime/只读属性与基线及源一致，CLI stdout 1,231 行与基线逐行一致。
  - 说明：严格按清单顺序的发布 rename 仍是主要串行成本（本机 Windows 约 0.52 ms/文件）；并行写入与并行目录准备消除了其余大部分墙钟；并行 I/O 在本机对系统负载敏感，因此以同轮 A/B 为准并如实记录波动。默认单线程 CLI 提取也启用内部 I/O 写线程（不改变 `threads=1` 的 pack 逐字节一致与读解码 worker 语义）。
- **全量提取写线程池旋钮 `PAKT_EXTRACT_WRITE_THREADS`（`crates/pakt-engine/src/extract.rs`，2026-12-28）**：
  - 新增进程级环境变量覆盖写线程数（每次全量提取在 `FusedFullSink::prepare()` 读取一次）：未设/空/`auto` 保持 `logical*2` clamp 2..=16 自动；`off`/`0`/`1` 关闭写线程池，由协调线程内联写临时文件且不派生辅助线程（原先不可达的非池路径正式生效）；`2..=16` 指定 worker 数（仍受常规文件数限制，超过 16 截到 16）；无法识别的值回退 `auto`，不会让提取失败。规则统一为 `workers <= 1` 不建池：仅 0/1 个常规文件的归档不再派生单 worker，改为协调线程直写。只改变解码字节落盘的调度方式，不改公开 API、`ExtractOptions` 字段、归档字节、校验与发布结果。
  - 回归测试：`extract.rs` 单元测试 6→7 项（新增解析保守性用例，`writer_worker_count` 用例改为按模式断言），新增 `tests/extract_writer_threads.rs` 1 项（默认/`1`/`off`/`0`/`2`/`3`/`24`/`auto`/`banana` 各取值的输出树、报告顺序与字节内容一致，且无 `.pakt-tmp-*` 残留）。
- **门禁与边界**：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --offline -- -D warnings`、`cargo test --workspace --offline`、`python tools/check_architecture_guards.py`、`cargo build --release -p pakt-cli --offline` 均通过。未测 WSL、Windows 冷缓存、真实 HDD/网络盘/移动盘、带口令 KDF 的提取与跨进程并发写入。

## v1.0.1（续）：压缩率 opt-in 开关与全量提取按砖共享解码（不改 PAKT-1 字节格式）

- **范围与兼容性**：正式化压缩率探索方案中可无损落地的三项 opt-in 写侧开关与全量提取共享解码。PAKT-1 字节格式、冻结黄金向量（`vectors/v0..v9`）、22 个错误码、`PackOptions` 字段、默认 `PackStrategy`（默认打包字节与未改动基线完全一致，固定 meta/DEK/salt 单测证明）、默认 `threads=1` 与默认 `paktlz` 均不变。所有新开关输出的都是标准 PAKT-1 帧、普通 EXTENTS 与标准 `0x11` XZ/Zstd/PaktLZ 码流，官方旧 1.0 二进制可直接 `verify` 与 `extract`。
- **引擎 API 与 CLI**：
  - `ZstdProfile`（`Fast`/`Balanced`/`Max` 对应 Zstd L3/L7/L13，`Default` 为 `Fast`，`Fast` 编码级别与历史一致）；CLI 新增 `--zstd-profile <fast|balanced|max>`（仅 `--codec zstd` 可用）。
  - `--coalesce`：非固实文件按输入/路径字典序连续写入共享缓冲（上限 `max_raw`），满帧或 `finish` 前封尾帧；成员通过普通 `EXTENTS` 切片记录帧内区间，不写 SOLID/DICT 表、不写 `dict_ref`。共帧编码在带滤器全帧编码与整帧 STORE 之间取严格更小者（PaktLZ/XZ 沿用各自 STORE 偏好阈值），不做 64 KiB 前缀否决。共帧帧走哨兵 tag + 成员切片队列接入原有序帧窗口，支持 `--threads N` 且同固定元数据下 `threads=1` 与 `threads>1` 输出逐字节一致。与 `--compete`、`--dict auto` 互斥；搭配自适应 FEC（`FecProfile`）时共帧非固实数据砖数按字节 `div_ceil(max_raw)` 精确估算。代价：随机单文件读取需解码所在整帧。
  - `--auto-filter`：每帧取 128 KiB 四点分层样本（4×32 KiB），用 PaktLZ FAST 对 5 候选池（`none`、`bcj-x86`、`delta`(`param=2`)+`shuffle`(`param=2`)、`delta`(`param=2`)、`shuffle`(`param=2`)，其中 `param=2` 对应步长 4）打分，最优候选比 `none` 节省 ≥2% 才选用（整数判定）；进入正常编码流程后若带滤器结果未胜过 STORE 或超出预算，回退无滤器编码再回退 STORE。与显式 `--filter`、`--compete` 互斥。
  - 公开库入口：`pack_paths_with_strategy`、`PackStrategy`（含 `coalesce`、`auto_filter`、`zstd_profile`、`fec_profile`）；原有 `pack_paths*` 入口签名与行为不变。公开 API 对齐补齐：`pack_paths_with_context_and_strategy`（`OperationContext`/`ExecutionRecorder` 组合入口）、`PushArchiveWriter::set_frame_strategy`（公开推式入口在首次 `begin_file` 前设置 `FrameStrategy`，`M1StreamingArchive` 本身保持不对外导出）与 `pack_paths_with_strategy_async`（`async` feature 下的异步对应入口，`PackStrategy` 按值传入 `spawn_blocking`）。引擎层与 CLI 一致：非 Zstd 编码器搭配非 `Fast` 的 `zstd_profile` 返回 `E_ARG` 且不落正式输出（CLI 与 `pack_paths_*` / `set_frame_strategy` 行为一致）。
- **全量提取按砖一次解码分发**：不传成员名的全量解包在先做全包 Merkle 认证后，预扫描所选文件的 `extents` 砖号是否单调（任一文件非单调则直接返回 `false` 且不发出任何事件，调用方回退原逐成员路径）；将 extents 按 `(brick_index, 成员位置, extent 位置)` 排序聚合后用 `for_each_ordered` 并行解码每砖一次，经 `SharedExtractEvent::{Start,Bytes,Finish}` 写入各文件 `AtomicFile` 临时文件并流式更新 `content_hash`。写齐并校验 `size`/`content_hash` 后标记 ready，由提交循环**严格按所选成员顺序**依次原子 rename 提交，每提交一个立即发出一次 `ProgressPhase::Extract` 并在前后执行 `control.check()?`：保持既有 S4 契约，在第 k 个 `Extract` 事件取消时仅前 k 个文件落盘、`failure.error == EngineError::Cancelled`，部分报告按 `selected` 顺序且截断到首个未提交文件位置。按成员选择提取与 `stream_file` 随机读取保持原路径。
- **全量解包落盘与进度细节收口（第一批低风险优化）**：
  - `extract_files_shared` 提交阶段只保留每提交一个文件发出一次的 `ProgressPhase::Extract` 事件，不再在每砖末尾交替发出 `StreamFile`（避免 CLI `ProgressTracker` 因 `phase != event.phase` 频繁重置起点与速率窗口，落盘期间 ETA/速率更稳定），尾部提交循环取消检查统一为 `control.check()?`；每文件一次的 `Extract` 事件序列与 S4 取消契约不变。
  - 引擎落盘缓存已确认存在的父目录路径（含清单显式目录与首个文件自动创建的父目录），跳过每文件重复的 `create_dir_all` 目录链 stat；`host::apply_new_file_archive_mode` 在 Windows 下对本次新建（`AtomicFile` 保证不覆盖既有文件）的非只读目标文件跳过恒为 no-op 的 `metadata`+`set_permissions`（只读属性仍恢复；Unix 仍全量恢复 mode）。
  - CLI `extract` 报告（stdout 条目列表与 stderr 告警）改用 `BufWriter` 聚合写出，文本格式与行序完全不变。
  - 短 A/B（Windows x64 release，`%TEMP%` 热页缓存，PaktLZ，1,200 个约 50 KB 文件跨 30 子目录，`--threads 4 --plaintext --no-progress`，5 次中位）：基线中位 4,563 ms（4,563/4,554/4,450/4,582/4,844），新中位 3,994 ms（3,994/3,938/3,883/4,638/4,083），-12.5%；stdout 报告 1,231 行逐行一致。
- **全量解包第二批：SHUFFLE 分块转置（未改 PAKT-1 格式/公开签名/预算公式）**：
  - `pakt-filters`：SHUFFLE(0x02) 正/逆向转置由逐元素置换环改为 64×64 分块外置转置（`transpose_blocked`，行主序 `rows×cols → cols×rows`，临时 scratch 为 `data.len()` 字节，尾部不足整宽字节仍原样保留）；`apply`/`invert`/`apply_chain`/`invert_chain` 默认走快速路径。保留历史原地环置换（`data.len()/8` 字节访问位图）为 `invert_bounded` / `invert_chain_bounded`，新增 `invert_scratch_bytes(chain, data_len)`（含 SHUFFLE 时返回 `data_len`，否则 0）。微基准（Windows x64 release，4 MiB 缓冲，5 次均值，往返断言通过）：`shuffle:2`（width=4）快速正向 3.79 ms、快速逆向 4.23 ms，`invert_bounded`（原地位图环置换）36.97 ms（逆向约 8.8×）；`shuffle:1/3/4` 快速正向 3.62/3.66/3.78 ms、快速逆向 5.47/3.98/4.26 ms，`invert_bounded` 39.22/39.80/37.32 ms。旧正向实现与 `invert_bounded` 共用同一 `transpose_in_place`，未单独计时。
  - `pakt-engine`：`decode_single_frame_raw` 与 `parse_brick_frames_parallel_observed` 的顺序路径在声明的解码预算余量足够（`need_kib + scratch ≤ effective_mem_limit`；单帧与多帧同一口径，多帧砖的 `total_raw + max_raw` 预留只覆盖逻辑缓冲 + 一个解码帧，反滤时解码帧与整帧 scratch 叠加其上）时调用快速 `invert_chain`，否则回退 `invert_chain_bounded`；并行帧解码 worker 保持 `invert_chain_bounded`（`select_frame_workers` 未为每 worker 预留整帧 scratch）。解码预算公式 `filter_workspace_kib` 仍为 SHUFFLE 位图 `raw_len/8`，写侧分砖/默认字节与旧归档受理不变；快速路径只在真实余量覆盖整帧 scratch 时启用，实际峰值仍 ≤ 声明预算。
  - 实测 A/B（Windows x64 release，本机热页缓存，`--plaintext --threads 4 --no-progress`，48×2 MiB 结构化 u32 语料，`--filter shuffle:2`，基线二进制打包，5 轮交替）：全量提取中位 **839→398 ms（2.11×，-52.6%）**；整档 verify 416→179 ms（约 2.3×）；解出目录树 SHA-256 与源完全一致（48 文件）。旧基线二进制打包的 `--codec store --filter shuffle:2`（8 MiB 帧）归档由新版 verify/extract 通过且 SHA-256 一致；同形状单帧 8 MiB STORE+shuffle 在默认 24 MiB 预算下整帧 scratch 放不下，新增引擎单元测试断言其走有界回退（另有双帧紧预算回退与宽松预算快速路径断言）。
  - 当时未做：并行帧解码（`frame_workers > 1`）仍走有界路径；未测 WSL/冷缓存/非 Windows。单遍融合提取见下方第三批条目。
- **全量解包第三批：单遍融合提取（安全契约更新；未改 PAKT-1 格式/公开 API 签名/22 错误码/默认字节/冻结向量）**：
  - 契约更新：全量提取（`members` 为空）由「先整档 verify 再创建输出目录/写任何文件」改为「校验通过前只在目标目录内写原子临时文件、整档校验通过后按清单顺序 rename 发布；校验失败或取消清理临时文件与本次新建目录，预存在条目不变；发布阶段取消保留已发布条目并写入部分报告」。按成员选择提取不变；逐文件 extent 砖号非单调（非官方写入布局）的归档回退为旧路径（先整档 verify 再逐成员提取）。
  - `host::AtomicFile`：拆分 `commit` 为 `pub(crate) seal`（best-effort mtime → `sync_all` → 关闭文件，保留临时文件守卫）与 `pub(crate) publish`（rename 前再次 `symlink_metadata` 确认目标不存在，避免扫描期间目标被创建后覆盖，冲突返回 `E_PATH` 且删除临时文件）；新增 `pub(crate) AtomicFile::create_pending` 供融合扫描创建临时文件；公开 `commit` 行为保持。
  - `stream/verify.rs`：抽出通用 `scan_archive_bricks`（顺序/并行路由、`Verify` 进度、recorder 与取消边界不变，协调线程按砖升序把已校验砖投递给 `on_brick`）与 `validate_manifest_ranges`（EXTENTS 形状/SOLID/重叠校验共享）；新增 `verify_and_extract_full`：一次解锁/清单/字典准备，数据砖只解码一次（FEC PARITY 砖不整砖解码，仍按旧逻辑流式读两次：Merkle 叶与 `parity_mac` 复查），数据砖字节交给 `SharedFileAssembler`（`stream/read.rs`，替代已移除的 `extract_files_shared`）按清单 extent 顺序单遍更新每文件 `KeyedHasher` 并校验 `size`/`content_hash`（零长度文件在扫描前校验）；融合模式跳过 `VerifyScan` 的重复哈希通道；取消哨兵在提取边界归一为 `EngineError::Cancelled`。
  - `extract.rs`：新增 `FusedFullSink`（实现内部 `FusedExtractSink`）与 `CreatedDirs`：`prepare` 校验归档路径组件、Windows loose 碰撞与全部目标占用（文件/目录占位冲突 `E_PATH` 在任何发布或临时写入前失败）；扫描期在目标目录内创建同目录 `.pakt-tmp-*` 写入并在 `Finish` 封存（mtime+fsync+关闭，不 rename）；整档校验通过后按清单顺序发布（每文件 `control.check` → `publish`（复查+rename）→ mode → 报告 → 发 `Extract` 进度 → `control.check`；目录条目创建后登记不被回滚），随后逆深度回填目录元数据；任何失败/取消清理临时文件与本次新建目录（Drop 兜底），已发布目录条目不被回滚。
  - 测试：新增 `crates/pakt-engine/tests/fused_extract.rs` 5 项（Verify 期间目标目录仅临时文件且按清单顺序逐个发布；篡改第二个数据砖后临时文件与本次新建目录回滚、预存在目录与哨兵文件不变；仅目录归档提取与最后一个 Verify 事件取消回滚（新建目录删除/预存在空目录保留）；发布阶段取消保留已发布空目录条目并仅清理未发布临时文件；扫描期间目标被创建时发布前复查拒绝 `E_PATH` 且保留占用内容）；`stream.rs` 单元测试 2 项（融合校验+投递的聚合读取字节数/调用数与纯 verify 完全一致，验证数据砖不被二次读取/解码且交付字节与空文件正确；非单调 extent 回退判定）；`strategy_and_shared_extract.rs` 覆写冲突断言更新为 `E_PATH` + 空报告 + 仅预存在目录。
  - 实测（Windows x64 release，本机热页缓存，`--plaintext --threads 4 --no-progress`，基线二进制打包，7 轮交替、每次间隔 100 ms，最终二进制）：96 MiB 48×2 MiB `--filter shuffle:2` 归档全量提取墙钟中位 **355.4→298.1 ms（-16.1%）**；59.1 MiB 1,200×约 50 KiB `--codec paktlz --coalesce` 归档 **2,600.8→2,839.6 ms（+9.2%）**——后者由每文件 create/fsync/rename 主导（同形 1,200×50 KiB 文件 create+write+fsync+rename 的独立 Python 微基准复测约 2.4–2.7 s、fsync 波动 1.15–1.7 s，仅作量级参考不构成下限证明），并叠加发布前目标复查与预检共 2 次 stat/文件（约 33 ms/1200 文件），如实记录未宣称改善；u32 归档不同轮次在 -16%～-25% 间（波动来自 I/O）。最终二进制复验两份输出树 SHA-256 均与源一致；最终二进制进程 CPU 时间中位（3 轮交替）：u32 578.1→343.8 ms、小文件 1,484.4→1,390.6 ms，均下降。未测 WSL/冷缓存/非 Windows。
- **门禁**：`cargo test --workspace --offline` 全工作区通过（`test_exit=0`；含 `pakt-engine` lib 190 项、`pakt-conformance` 29 项冻结向量、`s4_public_api` 8 项取消/进度契约、新增引擎集成测试 `fused_extract.rs` 5 项与 `strategy_and_shared_extract.rs` 7 项、CLI 集成测试 `strategy_pack.rs` 1 项）；`cargo clippy --workspace --all-targets --offline -- -D warnings` 0 警告、`cargo fmt --all --check`、`python tools/check_architecture_guards.py`、`cargo build --release -p pakt-cli --offline` 全部通过。
- **交叉验证（官方旧二进制直接可读）**：下表全部新归档均通过新二进制 `verify` 与 `fab595d` 基线二进制 `verify`；基线二进制对基线归档与 `--coalesce` 归档的实际全量 `extract` 均逐文件通过全部文件数核对与 SHA-256 内容比对（源目录文件数完全一致、无多余文件）；新版共享提取的全量解包树哈希同样全部一致。
- **真实语料 A/B（Windows x64 release，本机页缓存热数据，`--plaintext` 免 KDF）**：除标注外打包（`--threads 4`）与提取（`--threads 4`）取 5 次中位；`extract_new` 为新二进制全量解包，随机单文件为 `pakt extract <arc> -C <dir> <member>` 中位数。基线二进制全量解包（逐成员重解码砖）因单轮 7–38s，取 3 次中位单独标注。语料匿名描述：
  - QQ 目录：2,197 文件，源 311,592,547 B（297.14 MiB）；随机读样本为 124,622 B PNG。

    | 配置 | 归档字节（MiB） | 相对对照体积 | 相对源 | pack 中位 | extract_new 中位 |
    | --- | --- | --- | --- | --- | --- |
    | 基线 PaktLZ（基线二进制，`--codec paktlz`） | 237,098,031（226.11 MiB） | 对照 | -23.91% | 3,637.8 ms | 10,823.6 ms（基线二进制解同一包：35,596.4 ms，3 次中位） |
    | `--coalesce --codec paktlz` | 221,770,367（211.50 MiB） | -6.46%（-15.33 MB） | -28.83% | 3,402.0 ms（-6.5%） | 10,792.4 ms（基线二进制解：37,934.6 ms，3 次） |
    | `--auto-filter --codec paktlz`（非共帧） | 237,085,743（226.10 MiB） | -0.01%（几乎不变） | -23.91% | 6,668.0 ms（+83.3%） | 17,505.4 ms（+61.7%） |
    | `--coalesce --auto-filter --codec paktlz` | 221,926,015（211.65 MiB） | -6.40% | -28.78% | 3,858.8 ms | 17,773.0 ms |

    Zstd（同语料，相对默认 Zstd L3 基线 227,988,527 B / pack 2,839.5 ms）：

    | 配置 | 归档字节（MiB） | 相对默认 Zstd L3 | pack 中位 | extract_new 中位 | 随机单文件（新版/基线） |
    | --- | --- | --- | --- | --- | --- |
    | 基线 Zstd L3（基线二进制） | 227,988,527（217.43 MiB） | 对照 | 2,839.5 ms | 17,674.2 ms（基线二进制解：35,640.4 ms，3 次） | 166.9 / 165.9 ms |
    | `--coalesce --codec zstd`（L3） | 222,089,855（211.80 MiB） | -2.59% | 3,118.2 ms | 17,809.2 ms | 170.8 / 169.4 ms |
    | `--codec zstd --zstd-profile balanced`（L7 非共帧） | 226,743,343（216.24 MiB） | -0.55% | 3,453.9 ms | 18,128.1 ms | 167.9 / 174.5 ms |
    | `--coalesce --codec zstd --zstd-profile balanced`（共帧 L7） | 220,545,663（210.33 MiB） | -3.26% | 3,177.2 ms（较基线 L3 +11.9%） | 17,899.0 ms | 162.9 / 162.2 ms |
    | `--coalesce --codec zstd --zstd-profile max`（共帧 L13，3 次中位） | 221,319,807（211.07 MiB） | -2.93% | 4,906.8 ms（3 次） | 18,163.1 ms（3 次） | 162.7 / 161.2 ms |

  - 微信目录：437 文件，源 73,889,326 B（70.46 MiB）；随机读样本为 262,144 B 文件。

    | 配置 | 归档字节（MiB） | 相对各自对照 | pack 中位 | extract_new 中位 | 随机单文件（新版/基线） |
    | --- | --- | --- | --- | --- | --- |
    | 基线 PaktLZ（默认 `threads=4`） | 73,672,799（70.26 MiB） | 对照 | 792.7 ms | 3,622.1 ms（基线二进制解：7,369.9 ms，3 次） | 78.0 / 75.6 ms |
    | 共帧 PaktLZ（`--threads 4`） | 71,641,039（68.32 MiB） | -2.76% | 960.5 ms | 3,649.2 ms（基线二进制解：9,192.2 ms，3 次） | 79.5 / 82.6 ms |
    | 默认 PaktLZ（`threads=1`） | 73,672,799 | 对照 | 730.4 ms | 未测 | — |
    | 共帧 PaktLZ（`threads=1`） | 71,641,039（与 t4 逐字节同大小） | -2.76% | 873.4 ms（+19.6%） | 未测 | — |
    | `--auto-filter` PaktLZ | 73,672,799（未选出任何滤器） | 0.00% | 1,288.1 ms（+62.5%） | 3,605.4 ms | 76.6 / 78.0 ms |
    | 基线 Zstd L3 | 73,013,343（69.63 MiB） | 对照（vs PaktLZ -0.89%） | 800.9 ms | 3,588.4 ms | 78.5 / 78.1 ms |
    | 共帧 Zstd L7 | 71,116,751（67.82 MiB） | vs Zstd L3 -2.60%；vs PaktLZ -3.47% | 741.5 ms（比基线 PaktLZ 与 Zstd L3 都快） | 3,715.3 ms | 74.3 / 73.4 ms |
    | 基线 XZ Max（3 次中位） | 73,201,375（69.81 MiB） | 对照 | 2,616.6 ms | 3,720.6 ms | 94.8 / 92.8 ms |
    | 共帧 XZ Max（3 次中位） | 69,219,871（66.01 MiB） | vs XZ Max -5.44%；vs 默认 PaktLZ -6.04% | 15,361.2 ms（基线 XZ Max 的 5.87 倍） | 3,696.5 ms | 103.7 / 104.9 ms |

  - 纯二进制目录（本机系统目录挑选 30 个 >2 MiB 的 EXE/DLL，源共 466,251,168 B = 444.59 MiB；pack/extract 均 3 次中位，只测新版提取）：

    | 配置 | 归档字节（MiB） | 相对各自基线 | pack 中位 | extract_new 中位 |
    | --- | --- | --- | --- | --- |
    | 基线 PaktLZ | 165,239,679（157.58 MiB） | 对照 | 17,660.0 ms | 2,751.8 ms |
    | PaktLZ + `--auto-filter` | 156,199,807（148.96 MiB） | -5.47% | 17,257.3 ms（未变慢） | 3,106.7 ms（+12.9%） |
    | 基线 Zstd L3 | 170,376,063（162.48 MiB） | 对照 | 1,559.7 ms | 3,187.8 ms |
    | Zstd L3 + `--auto-filter` | 162,356,095（154.83 MiB） | -4.71% | 2,437.9 ms（+56.3%） | 3,454.5 ms（+8.4%） |

- **结论与使用建议（基于以上实测，不改默认）**：
  - **想要“免费”的全量解包提速**：无需任何新开关，新版直接对既有归档全量解包即提速 **2.0×–3.3×**（QQ PaktLZ 35.6s→10.8s、QQ Zstd 35.6s→17.7s、微信 PaktLZ 7.37s→3.62s）。剩余耗时主要是数千个小文件的原子临时文件创建/rename/fsync 与落盘，不再是重复砖解码。
  - **混合目录/大量小文件首选共帧**：QQ 共帧 PaktLZ -6.46% 且打包更快；速度敏感时 `--coalesce --codec zstd --zstd-profile balanced` 在 QQ 比默认 PaktLZ 小 6.98%（220,545,663 vs 237,098,031 B）、打包约 3.18s，在微信也比默认 PaktLZ 小 3.47% 且打包相当。L13 在本语料不划算（QQ 共帧 L13 反而略大于 L7 且打包 1.55 倍慢）。
  - **冷归档极限体积**：`--coalesce --codec xz --xz-profile max` 微信最小（69.22 MB，比默认 PaktLZ 小 6.04%），但打包时间是基线 XZ Max 的 5.87 倍（共帧跳过 64 KiB 前缀预检、满帧全部跑完整 preset 6），只适合“一次打包长期保存”场景。
  - **自动滤器只对程序/二进制语料推荐**：在 EXE/DLL 上 PaktLZ 省 5.47% 且不增加打包时间；但在图片/数据库为主的 QQ/微信目录上收益为 0（或 -0.01%）而打包开销显著增加。因此明确保持 opt-in，不建议设为默认，也不建议在已知纯图片/多媒体/已压缩数据目录开启。
  - **随机单文件读取代价**：上述中小成员（124–256 KiB）样本上共帧随机读仅慢 0–10 ms（单帧 4 MiB 解码快于每命令固定的清单/认证开销）；但理论上大文件跨帧且帧内无用字节多时仍需解码所在整帧（最坏放大数倍于文件大小），以随机抽取小文件为主的场景不建议开共帧。
- **未验证项与边界**：本轮未测 Windows 冷缓存（清页缓存）、真实 HDD/网络盘/移动盘、非 Windows 平台、带口令 KDF（非 `--plaintext`）端到端时间、最坏大文件跨帧随机读放大、10 GiB 级大归档、WSL 与 coverage fuzz；`PackOptions` 未加字段，Opakt 仓库与其 `pakt-engine = "=1.0.0"` pin 本轮未改动。

## v1.0.1（续）：自动分条带 FEC 档位与自适应砖目标（不改 PAKT-1 字节格式）

- **背景**：排查确认 Pakt 1.0 归档比源文件平均大约 20% 的根因不是 `--compete`，而是旧固定 FEC（尤其 4:2 在小/中等归档上写入约 50% 校验砖）。本次不改 PAKT-1 读取兼容性和冻结向量，仅新增自动分条带 FEC 档位、为 `light`/`balanced` 增加 FEC 感知的自适应砖目标，并调整 Opakt 界面档位。
- **引擎与 CLI**：
  - 新增公开 `pakt_engine::FecProfile`（`Light` / `Balanced` / `Strong`）与入口 `pack_paths_with_fec_profile`、`pack_paths_with_context_and_fec_profile`；CLI 新增 `--fec-profile <light|balanced|strong>`，与 `--fec` 互斥。
  - `light`（r=1）和 `balanced`（r=2）按每个连续数据砖段自动均分条带（k≤64、覆盖尾砖、不足 4 砖的段跳过；若整包没有可建条带的段仍返回 `E_ARG` 且不落盘）；`strong` 等价固定 16,2，沿用旧 `--fec` 的固定条带参数与布局语义。旧 `--fec` / `--fec=K,R` 行为、归档字节与冻结向量不变。
  - **自适应砖目标（仅 `light`/`balanced`）**：在写侧预扫描输入大小/砖数，对候选帧/砖 raw 上限（256 KiB 起至默认上限）估算“校验上界 `r × Σ条带数 × cap` + 元数据增长（128 B/砖 + 64 B/条带）”，选总代价最低且能形成至少一条条带的候选；代价相同时保留较粗粒度。大归档设下限避免砖数爆炸：逻辑输入 ≥256 MiB→1.5 MiB、≥64 MiB→1 MiB、≥16 MiB→512 KiB、其余→256 KiB；因此 3 砖左右无法建条带的小归档可自动细分为 ≥4 砖并启用 FEC。
  - **压缩率保护**：当候选目标小于默认帧上限时，对 >候选上限的大文件最多抽 4 个（按大小分布）读取中部 64 KiB，用当前 codec/`--compete`/过滤器选项试编码；任一抽样帧小于对应 STORE 帧即判定可压缩，放弃自适应并保持默认上限。纯 STORE 非竞争模式无需探测。含字典/固实组计划时直接保持默认上限，不改固实帧与字典压缩行为。`strong` 与显式 `--fec` 不参与自适应。
  - 读取/校验/修复端无需修改：PAKT-1 的 FEC 表本就支持每条带不同 k，旧读取端可校验自动档位归档；自适应只改写侧帧/砖分块与目录，不新增格式字段。
- **Opakt**：
  - 打包界面「纠错保护（FEC）」改为 关闭（默认）/ 轻量 / 均衡 / 强化，并保留 4:2 作为明确提示“高冗余高级选项、预计体积开销 ≥50%”的选项；移除“4:2 适合较小归档”的旧误导文案。
  - `opakt-pakt` 新增 `PackConfig.fec_profile`（与旧 `fec` 互斥），`opakt-bridge` 支持 `off`/`light`/`balanced`/`strong` 并兼容旧 `16,2`/`4,2`；同步更新界面底部提示、README 与 UI mock 文案。Opakt 侧尚未随自适应改动重新验证或重新打包（其 `pakt-engine = "=1.0.0"` pin 仍待发布版本与 pin 同步决策）。
- **实测体积（release CLI，`--plaintext --compete`，verify 均通过；改造前数据来自同一 release 基线）**：
  - 微信目录（源 73,889,326 B）：关闭 FEC 73,197,663 B（-0.94%）；自动轻量 77,396,179 B → **自适应 74,878,723 B**（-2,517,456 B / -3.25%，相对源 +4.75% → **+1.34%**，1.5 MiB 砖）；自动均衡 81,594,627 B → **76,455,731 B**（-5,138,896 B / -6.30%，相对源 +10.43% → **+3.47%**）；原 4:2 为 114,748,291 B（+55.30%）。
  - QQ 目录（源 311,592,547 B）：关闭 FEC 231,162,927 B（-25.81%）；自动轻量 239,559,955 B → **237,120,515 B**（-2,439,440 B / -1.02%，相对源 -23.12% → **-23.90%**，2.75 MiB 砖）；自动均衡 247,956,851 B → **242,895,971 B**（-5,060,880 B / -2.04%，相对源 -20.42% → **-22.05%**）；原 4:2 为 378,179,923 B（+21.37%）。
  - 可压缩日志语料（12×2 MiB 重复日志，24 MiB）：改造前后轻量归档均 34,307 B、`max_frame_raw` 均 4 MiB、总砖数均 8（抽样保护生效，未改布局）；STORE 模式微信目录轻量归档 82,409,203 B → **75,718,403 B**（-6,690,800 B / -8.12%，`max_frame_raw` 8 MiB → 1.5 MiB）。
- **验证**：`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-cli --all-targets --offline -- -D warnings`、`cargo test --workspace --all-targets --offline`、`cargo build --release -p pakt-cli --offline`、`python tools/check_architecture_guards.py` 全部通过（含 `fec_pack` 8 项：新增不可压自适应、可压保护与旧 `--fec=4,2` 不回归；`pakt-conformance` 29 项冻结向量；`pakt-engine` 186 项）。四个自适应实测归档与 STORE 对照均 `verify --plaintext --threads 2` 通过；Opakt 侧本轮未重新验证或打包（上一轮使用临时本地 path patch 编译测试；不改变仓库 `pakt-engine = "=1.0.0"` pin）。
- **边界**：可压缩保护是 64 KiB 抽样启发式（最多 4 个超过候选上限的大文件），不是全量压缩率证明；字典/固实组计划不启用自适应；极端帧开销导致实际砖数多于预测时，多出的尾砖保持合法归档但不被 FEC 覆盖（不改 FEC 表/不产生坏包）。自适应会改变砖/帧粒度：小归档可到 256 KiB，会升高目录/清单条目与随机访问粒度，代价模型只按保守元数据估算，不承诺所有语料都更小。真实大归档 A.pakt 仅做基线核对，未重打 10 GiB 样本；未重跑 WSL/fuzz/性能矩阵。

## v1.0.0（2026-12-27，首个稳定版；退出预览阶段）

- **版本与发布目标**：workspace 版本 `0.0.0-preview.3` → `1.0.0`（内部依赖精确 pin 同步）；四个库 crate 按序发布 `1.0.0` 到 crates.io：`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine`；GitHub 创建 `v1.0.0` 源码发行 tag/Release（非 pre-release，不附二进制）。`pakt-scheduler 0.0.0-preview.3` 为历史预览包，保留在 crates.io、不 yank，不再独立发布。
- **内容**：与 `v0.0.0-preview.3` 之后的 `main` 一致（含调度内核合并回 `pakt-engine` 内部 `scheduler` 模块、`docs/ADR-0001` 架构边界收口）；不改变 PAKT-1 字节格式、冻结向量、22 个错误码、默认 `threads = 1` 与库默认 `Codec::Store`。
- **负责人决定（2026-12-27）**：跳过尚未闭合的预览版退出条件，直接退出预览版并发布 `v1.0.0`。以下项目保持**未完成 / 未验证**，按已知风险接受并公开披露，不计为通过：
  - 安全审查：`ml-dsa 0.1.3` 及 Pakt 集成未完成独立审查，风险接受记录未签署；
  - 解析稳健性：coverage-guided fuzz 只有一次 91 秒结构解析冒烟，24 小时 fuzz 未运行；
  - 性能与资源：`A5-WIN-STARTUP`（Windows 启动/短命令变慢）未修复、未判 PASS；10 GiB 与多帧性能矩阵未随本版复跑；真实 HDD/网络盘硬件、Windows 冷缓存与 extract 多阶段聚合未实测；
  - 平台与发布：仅验证 Windows x64 MSVC 与 WSL Ubuntu-26.04 x86_64 GNU；Windows ARM64、Linux musl、Android、macOS/iOS 未验证；不附桌面二进制；未做发布回滚演练与漏洞报告邮箱端到端验证。
- **发布后状态（2026-12-27 已回读）**：git 提交 `1142fd0`（`release: prepare v1.0.0 stable release`）已推送 `origin/main`，附注 tag `v1.0.0` 已推送；GitHub Release `v1.0.0` 已创建（Latest，非 pre-release，无二进制资产）；四个 crate 已按序发布并回读 `crates.io` API，`1.0.0` 均已上线：`pakt-spec`（00:04:42）→ `pakt-crypto`（00:05:01）→ `pakt-filters`（00:05:14）→ `pakt-engine`（00:06:24，UTC+8 记录；首次上传遇 schannel 握手失败，重试成功）；独立临时消费者项目仅依赖 `pakt-engine = "=1.0.0"`（crates.io）编译并运行输出 `consumer-ok`。
- **稳定版承诺**：自 `1.0.0` 起遵守 PAKT-1 的 `1.x` 向后兼容承诺（`1.x` 读取既有归档；不兼容变更需提升主版本号）；安全修复按维护者能力在 CHANGELOG / SECURITY 披露，不构成 SLA。
- **边界**：`v1.0.0` 由预览线直接转正，不表示上述未完成项已闭合；决定记录见 `docs/路线图与预览版退出条件-v1.md#v100-exit`，已知限制见 `docs/预览版功能与风险报告-v1.md`。

## 调度内核合并回 `pakt-engine` 内部模块（2026-12-26，`main`，未发版）

- **范围**：把 `pakt-scheduler` 独立 crate 合并回 `pakt-engine/src/scheduler/` 私有模块（`mod.rs` / `ordered.rs` / `scoped.rs` / `limits.rs`），保留统一 `Core<J, O>`、`OrderedWindow`、`for_each_ordered` 与 `effective_slot_cap` 抽象及全部实现/测试；不改变公开 `pakt-engine` API、CLI、归档字节、冻结格式/向量、错误码、默认 `threads=1` 与并发行为；不 bump 版本。
- **变更**：`Cargo.toml` workspace 移除 `crates/pakt-scheduler` 成员，`pakt-engine/Cargo.toml` 移除对 `pakt-scheduler` 的精确依赖，`Cargo.lock` 清理 `pakt-scheduler` 包；`lib.rs` 增加私有 `mod scheduler;`，引擎 6 处引用改为 `crate::scheduler::*`，模块内公开项收为 `pub(crate)`；删除 `crates/pakt-scheduler` 目录。`pakt-scheduler 0.0.0-preview.3` 已发布包保留在 crates.io、不 yank，避免破坏 `pakt-engine 0.0.0-preview.3` 的精确依赖解析；下一预览版起发布集合恢复为四个 crate（`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine`）。
- **工具与文档**：`tools/check_publish_metadata.py` 发布集合改为四个 crate；`tools/check_architecture_guards.py` 改为检查内部 `scheduler` 模块文件存在、私有模块声明、仅使用 `std` + `pakt-spec` 错误类型、不引用 archive/codec/I/O 内部模块，并禁止重新引入 `pakt-scheduler` 依赖或目录；同步 README、`docs/ADR-0001-长期架构边界.md`、`docs/pakt-engine-开发指南-v1.md`（v1.30）、`docs/三编码器统一多线程设计草案-v1.md`、`docs/路线图与预览版退出条件-v1.md`、`docs/预览版功能与风险报告-v1.md`。上方 `v0.0.0-preview.3` 历史条目保留当时的五库发布事实。
- **验证**：`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-cli --all-targets --offline -- -D warnings`、`cargo check --workspace --all-targets --offline`、`python tools/check_architecture_guards.py`、`python tools/check_publish_metadata.py --allow-dirty`（四库元数据与打包清单：pakt-spec 23 / pakt-crypto 19 / pakt-filters 9 / pakt-engine 67 个文件）、`cargo test -p pakt-engine --lib`（184 项，含原 `pakt-scheduler` 11 项）、`write_options_public_api`（2）、`tuning_public_api`（6）、`storage_scenarios`（2）、`execution_report_public_api`（3）、`pakt-conformance`（29）均通过；按控制时长未跑 workspace 全量、WSL、fuzz、rustdoc 与性能复测。

## v0.0.0-preview.3（2026-12-26，公开仓库源码预览 + crates.io 五库）

- **版本与发布目标**：workspace 与五个库 crate 版本升至 `0.0.0-preview.3`（内部依赖精确 pin 同步、`Cargo.lock` 同步）；`pakt-spec` → `pakt-crypto` → `pakt-filters` → **`pakt-scheduler`（首次发布）** → `pakt-engine` 按序发布到 crates.io；GitHub 创建 `v0.0.0-preview.3` 源码预览 tag/Release（pre-release，无二进制）。
- **合入内容**：原 `experiment/xz-tuning` 的 18 个提交已合入 `main`（`744a48f`），本预览版主要包含 XZ 档位/预检回退、写侧并发 P1、P0 预留冻结、P2 `tuning` 规划 API、P3 纯 STORE 封砖流水线、P4 单砖多帧并行解码与慢存储读并发上限、调度内核抽离为 `pakt-scheduler`、资源/编码策略收口与 `stream` 子模块拆分、P5 可选 `ExecutionReport`/`OperationContext`、P5b 多帧峰值校准矩阵与 PaktLZ/PaktLZ-HC 预留重校准、P6 默认关闭的 std-only `async` feature、CLI 进度速率/耗时/ETA；逐项细节见下方对应条目。
- **文档同步**：README、SECURITY、`docs/pakt-engine-开发指南-v1.md`（v1.29，含 §2.2/§8 五库发布表与命令）、`docs/三编码器统一多线程设计草案-v1.md`、`docs/路线图与预览版退出条件-v1.md` 与 `docs/预览版功能与风险报告-v1.md` 同步至 `v0.0.0-preview.3`，移除当前状态中的“本地实验分支/尚未发布”表述；历史条目保留当时记录。
- **发布预检与验证**：`tools/check_publish_metadata.py`、`tools/check_architecture_guards.py`（`pakt-scheduler` pin 检查改为跟随 workspace 版本）、`cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked --offline` 与五 crate `cargo publish --dry-run --locked --registry crates-io` 按序执行；合入前 `main@744a48f` 的 GitHub CI（run 51951013585）6 项全部成功。
- **发布后状态（2026-12-26 已回读）**：五个 crate 已按序发布并回读 `crates.io` API，`0.0.0-preview.3` 均为最新且未 yank：`pakt-spec`（13:11:03）→ `pakt-crypto`（13:11:29）→ `pakt-filters`（13:11:44）→ `pakt-scheduler`（13:12:31，首次发布）→ `pakt-engine`（13:13:25，UTC+8 记录）；独立临时消费者项目仅依赖 `pakt-engine = "=0.0.0-preview.3"` + `features = ["async"]` 构建并运行输出 `consumer-ok`（覆盖 `pakt-scheduler` 传递依赖、`tuning::plan_execution` 与 `future::spawn_blocking`）；Opakt 继续 pin `0.0.0-preview.2` 不受影响，是否升级另行确认。
- **边界**：仍为 preview 阶段，不新增稳定版承诺；多帧 3 轮中位是校准而非正式 5 轮基线，真实 HDD/网络盘硬件、fuzz/10 GiB/24h 等长期门禁与完整性能复测未随本预览重跑，既有风险边界见 `docs/预览版功能与风险报告-v1.md`。

## 多帧峰值校准矩阵扩展与 PaktLZ/PaktLZ-HC 预留重校准（P5b，2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与约束**：承接 P5 校准记录列出的未覆盖边界，扩展探针与脚本并实际跑 full 矩阵，覆盖 XZ Max/Balanced/Fast、`--compete`、非空过滤链、PaktLZ-HC、真实壁纸+随机+数值+结构化 mixed 语料、Windows 暖 / WSL2 Linux 暖 / WSL ext4 页缓存冷与 3 轮中位；不改归档字节/冻结格式/`vectors/v0..v9`/22 错误码/默认 `threads=1`/CLI 参数/既有公开 API 签名，无新依赖、无 `unsafe`，未推送/未发版。
- **探针与脚本**：
  - `crates/pakt-cli/examples/pack_peak_probe.rs`：`--codec` 新增 `paktlz-hc`；`--filter` 可重复，支持 `delta:N`/`shuffle:N`/`bcj-x86`/`bcj-arm64`；`PackOptions.filters` 传入；峰值捕获后执行 `verify_archive_source_with_options`（不计入 pack 峰值），输出保留旧字段并增加 `filters`/`verified`/`verified_entries`；拒绝 `paktlz-hc + --compete`。
  - `tools/run_pack_peak_calibration.py`：保留 `--suite basic` 原 8 组，新增 `--suite full`（19 用例）、`--rounds`、`--fixture-dir`、`--media-dir`、`--fixture structured|mixed|all`、`--cases`、`--cold-cache`（仅 Linux，`os.sync()` + `os.posix_fadvise(POSIX_FADV_DONTNEED)` 每个输入文件）、`--probe`、`--target-dir`、`--no-build`；fixture 根目录持久化，structured（8×4 MiB，33,554,432 B，digest `564b1aa8…f4c01c62cda`）与 mixed（15 文件，43,798,886 B，digest `295f67fe…e4006d597a8`：9 张 Windows 自带壁纸 JPEG 共 18,633,062 B + 2×4 MiB SHAKE-256 随机 + 2×4 MiB LCG u32 数值 + 2×4 MiB 结构化文本）在 Windows/WSL digest 一致。
- **实跑结果**：Windows 10 x64 暖、WSL2 Ubuntu-26.04 暖、WSL 同 ext4 fixture 页缓存冷三套 `suite=full, rounds=3`，各 19 用例，共 171 次独立 probe 运行；全部 `within_planned_peak=true`、`verified=true`。最终单轮 WS Δ 最高 95.5%（WSL 冷 `mixed-paktlz-t4` 112,316/117,584 KiB），3 轮中位最高 93.0%（WSL 冷 `compete-zstd-t4` 227,492/244,584 KiB）；Windows 暖中位最高 77.9%。覆盖路线：XZ Max t4 2 槽、XZ Balanced/Fast 与 mixed-xz-balanced 3 槽、compete 4 槽、过滤 XZ Fast 2 槽、PaktLZ-HC 2 槽、纯 STORE 封砖 4 槽（`store_seal_parallel`）。
- **预留重校准与影响**：
  - PaktLZ 旧工作集 `3×raw_kib+1024`（4 MiB 单任务 22,228 KiB，4 槽计划 88,912 KiB）在 mixed 语料中 WS 中位曾达 90,112–103,596 KiB（WSL 暖/冷约超计划 14–17%，heap 请求峰值 105,298 KiB）；改为 `4×raw_kib+4096`：workspace 20,480 KiB、单任务 **29,396 KiB**、4 槽计划 117,584 KiB；最终 mixed-paktlz-t4 WS 中位 89,688–104,628 KiB、单轮最高 112,316 KiB 全部低于计划。默认 256 MiB 下 4 线程仍 4 槽、8 线程仍 8 槽（235,168 KiB ≤ 262,144），9 槽起被预算夹取；自定义 50 MiB 预算对 PaktLZ 从 2 槽变为 1 槽，规划返回 `DisabledByMemory` + `Sequential`（`tuning_public_api` 已更新）。
  - PaktLZ-HC 原先直接复用 PaktLZ 公式，未计 `MatchIndex` 哈希链索引（头表 `2^hash_bits × u32` 最大 16,384 KiB + links `(8 MiB window + 4 MiB 帧) × 4 B` 49,152 KiB + 可选字典拼接副本 12,288 KiB = 77,824 KiB），初版矩阵 4 槽 WS 达 175,740–192,604 KiB（约原计划 88,912 KiB 的 2 倍）；`codec.rs::encoder_workspace_upper_kib` 现仅对 `PaktLzHc` 叠加索引工作集：4 MiB workspace 98,304 KiB、单任务 **107,220 KiB**（非空过滤 111,317 KiB），256 MiB 下 2 槽（计划峰值 214,440 KiB）；最终 mixed HC WS 中位 104,692–118,080 KiB 均低于计划；HC t4 比初版 4 槽（~1.0–1.07 s）变慢到 ~1.39–1.45 s，是内存安全换来的真实取舍。`paktlz.rs` 的 `PAKTLZ_FAST_MIN/MAX_HASH_BITS` 改为 `pub(crate)` 供公式复用。
  - 其他预留未变：Zstd 4 MiB 23,252、XZ Max 112,858、XZ Balanced/Fast 80,090、`--compete` 4 MiB 61,146、STORE 封砖 43,600 KiB。`resources.rs` 新增 `hc_reserve_accounts_hash_chain_index_workspace` 测试锁定 107,220 KiB，更新模块头注释；`schedule.rs`/`tuning.rs`/`execution_report_public_api`/`tuning_public_api` 断言同步。
- **证据与原始数据**：新增 `docs/Pack-多帧峰值校准记录-v2.md`（覆盖矩阵、19 行三平台中位表、发现与修复、剩余边界、复现命令）与 `docs/pack-peak-calibration-matrix-2026-12-26-{windows-warm,wsl-warm,wsl-cold}.json`；`docs/Pack-多帧峰值校准记录-v1.md` 顶部标注历史（旧 22,228 值已重校准，旧数据未改写）；旧 `docs/pack-peak-calibration-2026-12-26.json` 保留不动。
- **文档同步**：`docs/pakt-engine-开发指南-v1.md`（v1.28：状态/§6.4/§6.12/§9 #27 注记/#29/§10.1/修订记录）、`docs/三编码器统一多线程设计草案-v1.md`（日期/状态/实施进展 P5b/尚未完成项/§5.4.1 表与推导/§10 P5b/§15）、`docs/ADR-0001-长期架构边界.md`（决策 3 值、P5b 边界）、`README.md`、本 CHANGELOG。
- **验证（短门禁）**：`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-scheduler -p pakt-cli --all-targets --offline -- -D warnings`、`python tools/check_architecture_guards.py`、`cargo check --workspace --all-targets --offline`、`cargo test -p pakt-engine --lib`（173）、`execution_report_public_api`（3）、`tuning_public_api`（6）、`storage_scenarios`（2）、`pakt-conformance`（29）、`pakt-scheduler`（11）通过；未跑 workspace 全量长测试、WSL 全量、fuzz、rustdoc。
- **边界**：真实 HDD/网络盘/移动盘硬件未实测（本机只有 NVMe/SSD；规则仍仅由 P4 `tests/storage_scenarios.rs` 慢源/慢 sink 模拟锁定）；冷缓存仅 WSL ext4 页缓存冷读（非 HDD/网络盘，未做 Windows 冷缓存）；字典/固实组、口令/收件人/签名/FEC 写侧峰值、mixed 上的 XZ Max 与 `--compete`、extract 多阶段报告聚合未覆盖；3 轮中位是短校准而非正式 5 轮性能基线；WSL2 非 Linux 裸机；`within_planned_peak` 仍是调度记账口径，探针 WS Δ/heap 请求字节不能当 RSS 上限。

## 可选异步接口 `async` feature（P6，2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与约束**：按用户“async 接口现在能做就直接做”的要求，在不引入 async runtime 依赖/全局线程池/动态 Permit 账本/第三方依赖的前提下提供 std-only、runtime-agnostic 的异步卸载适配层；默认关闭 `async` feature，不改归档字节/冻结格式/`vectors/v0..v9`/22 错误码/默认 `threads=1`/CLI 参数/既有同步公开 API/`Cargo.lock`，未推送/未发版。
- **公共 API（`pakt-engine`，仅 `features = ["async"]` 时编译/导出）**：
  - 新增 `pakt_engine::future` 模块与根导出：`spawn_blocking<F, T>(f) -> Result<BlockingTask<T>, JoinError>`（每次调用启动名为 `pakt-async` 的 OS 线程、自实现 `Mutex + Waker` 唤醒、`catch_unwind` 捕获 panic）、`BlockingTask<T>: Future<Output = Result<T, JoinError>>`、`#[non_exhaustive] JoinError { Spawn(io::Error), Panicked }`、`#[non_exhaustive] AsyncError<E> { Operation(E), Join(JoinError) }`（`From<JoinError>`、`Display`/`Error`）。
  - `OwnedSecret`：`'static` 所有权凭据，构造器 `plaintext()`/`password(impl Into<String>)`/`recipient_public_keys(Vec<[u8; 32]>)`/`identity(Identity)` 与 `as_secret() -> Secret<'_>`；口令存于 `Zeroizing<String>`，`Debug` 脱敏且不输出密钥材料；`Identity` 装箱以控制枚举大小；因 `Identity` 不可 `Clone`，`OwnedSecret` 不实现 `Clone`。
  - `AsyncOperationControl`（`Clone + Default + Debug`）：`new()`、`with_progress(Fn(ProgressEvent) + Send + Sync + 'static)`、`with_progress_arc(Arc<dyn ProgressObserver>)`、`with_cancel_token(CancelToken)`、`with_recorder(ExecutionRecorder)`；内部转借用型 `OperationContext`。
  - `pack_paths_async`（`pack_paths_with_context` 的 owned 输入版，错误 `AsyncError<EngineError>`）、`verify_archive_file_async`（线程内打开 `FileSource` 后调用 `verify_archive_source_with_context`，错误 `AsyncError<EngineError>`）、`extract_archive_async`（`extract_archive_with_control` 的 owned 输入版，错误 `AsyncError<ExtractFailure>`）；三者均为 `async fn`，首次 poll 时启动 `pakt-async` 线程。
- **语义**：
  - 每次异步调用占一个协调 OS 线程，不维护隐藏共享线程池/队列；调用方负责限制并发；内部 worker 并行仍由 `ReadOptions`/`WriteOptions`/`tuning` 控制。
  - Future 被 poll 后 drop 不会终止/join 后台线程，操作会在后台完成；需要中止时用外部克隆的 `CancelToken::cancel()` 做协作取消，再等待 Future/后台线程结束；未 poll 就 drop 的 `async fn` Future 不启动线程。`BlockingTask` 只 await 一次。
  - `JoinError::Panicked` 表示后台闭包 panic 被捕获（panic hook 仍运行）；`JoinError::Spawn` 表示系统拒绝创建线程。两者均不毒化调用方执行器。
  - 进度、取消与 `ExecutionRecorder`：`pack_paths_async`/`verify_archive_file_async` 转发三者；`extract_archive_async` 当前无聚合 `ExecutionReport`，仅转发进度/取消，挂在 control 上的 recorder 被忽略（rustdoc/文档已注明）。自定义源、push、签名、repair、rekey 等用 `spawn_blocking` 直接组合同步入口。
- **架构与守卫**：`future.rs` 仅在 `#[cfg(feature = "async")]` 编译，默认构建公开面不变；纯 std/无 `unsafe`/无新依赖；`tools/check_architecture_guards.py` 新增断言确保 `future` 模块仍被 `async` feature 门控且不引入运行时依赖。
- **验证（短门禁）**：`future::tests` 2 项（脱敏/借用、控制 Debug）、`tests/async_public_api.rs` 3 项（线程卸载 + panic 捕获 + drop 后完成、pack→verify→extract 异步闭环与进度/取消/执行报告、公共类型线程 trait）通过；`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine --features async --all-targets --offline -- -D warnings`、`cargo clippy -p pakt-engine --all-targets --offline -- -D warnings`、`cargo check --workspace --all-targets --offline`、`python tools/check_architecture_guards.py`、`python tools/check_publish_metadata.py --allow-dirty` 通过；按用户要求只跑短门禁，未跑 workspace 全量测试/WSL/fuzz/rustdoc/真实异步运行时集成测试/性能基准。
- **文档同步**：`docs/pakt-engine-开发指南-v1.md`（v1.27：状态/§1/§2.2/§6.13/§9 #7/#20/#28/§10.1/修订记录）、`docs/ADR-0001-长期架构边界.md`（决策 #9、守卫与触发条件、P6 边界）、`docs/三编码器统一多线程设计草案-v1.md`（实施进展、P6 小节、§15）、`README.md`、本 CHANGELOG。

## 可选执行报告 `ExecutionReport`/`OperationContext` 与多帧峰值短校准（P5，2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与约束**：承接“是否有必要引入异步运行时和内存账本”的结论，不引入 async runtime/动态 Permit 账本，而是落地显式可选的 `ExecutionReport`（计划值 vs 调度记账峰值）与多帧实测峰值短校准；不改归档字节/冻结格式/`vectors/v0..v9`/错误码/默认 `threads=1`/CLI 参数/既有公开 API，未推送/未发版。
- **公共 API（pakt-engine）**：
  - 新增 `pakt_engine::report`：公开 `ExecutionRecorder`（`Clone + Default + Debug`，内部 `Mutex<Option<ReportSpec>>` + 在途/峰值/完成计数原子）与 `#[non_exhaustive] ExecutionReport`（只读 getter：操作、路线、请求线程、计划槽位、单任务预留、窗口预算、计划峰值预留、完成任务数、峰值在途槽位、记账峰值预留；`within_planned_peak()`、`budget_headroom_kib()`）；根导出 `ExecutionRecorder`/`ExecutionReport`。无 recorder 时不触碰热路径；同一 recorder 同一时间挂一个操作，下一次 `begin` 重置计数。
  - `control.rs` 新增 `#[non_exhaustive] OperationContext<'a>`（`OperationControl` + 可选 `&ExecutionRecorder`，`new`/`from_control`/`with_control`/`with_recorder`/`control`/`recorder`），作为未来每操作观察者的统一扩展点，避免继续堆 `_with_*` 组合函数；`OperationControl` 及其既有入口不变。
  - 新增 `pack_paths_with_context`、`verify_archive_source_with_context`、`PushArchiveWriter::new_with_context`；旧入口全部保持签名并转发默认上下文。push 由调用方驱动，`context.control()` 在 push 构造器不生效，`context.recorder()` 生效（rustdoc 已注明）。
  - 口径边界：`peak_reserved_kib` 是**调度器预留记账峰值**（峰值在途工作单元 × 单任务预留 KiB），不是 OS RSS/Rust 堆峰值，不驱动动态调参；写侧按帧编码/纯 STORE 封砖/同步工作单元计数，verify 顺序按解码砖 guard 计数、并行按并发解码砖计峰值（单砖帧并行时计划峰值为一个砖预留而非 `slots × reserve`）。extract 多阶段聚合本轮未接入记录器。
- **多帧峰值短校准**：
  - 新增 `crates/pakt-cli/examples/pack_peak_probe.rs`：独立进程运行一次 pack，输出 `ExecutionReport`、Windows `PeakWorkingSetSize`（Linux `/proc/self/status`）与自定义 `GlobalAlloc` 请求字节峰值（example 内 `unsafe`；`pakt-cli` lib 仍 `forbid(unsafe_code)`）；新增 `tools/run_pack_peak_calibration.py` 生成 8×4 MiB 确定性可压 fixture 并运行 8 组 `store/paktlz/zstd/xz-fast × t1/t4`。
  - 结果落盘 `docs/pack-peak-calibration-2026-12-26.json` 与易读记录 `docs/Pack-多帧峰值校准记录-v1.md`：8 组 `within_planned_peak=true`；多用例达到计划槽位（xz-fast-t4 受 256 MiB/80,090 KiB 夹取为 3 槽，峰值在途 3）；WS 增量峰值均低于计划（最高 store-t1 34,832/43,600 KiB=79.9%，多线程最高 xz-fast-t4 79,136/240,270 KiB=32.9%），没有依据调整冻结预留常数。PaktLZ 的分配器请求字节峰值（42,762/43,794 KiB）高于 WS（7,212/8,656 KiB），因编码器最坏情况输出容量分配后未全部触碰驻留；文档已明确三套口径（调度记账/WS/分配器请求）不可混用。
  - 短校准边界：单 fixture、单次、空过滤、无加密、未覆盖 XZ Max/Balanced、`--compete`、PaktLZ-HC、真实媒体/随机混合语料、冷盘/HDD/网络盘、Linux/WSL 与多轮中位，不能据此关闭完整 P0 矩阵。
- **验证（短门禁）**：`report::tests` 4 项、`tests/execution_report_public_api.rs` 3 项、`pakt-conformance` 29 项、`tuning_public_api` 6 项、`storage_scenarios` 2 项通过；`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-scheduler -p pakt-cli --all-targets --offline -- -D warnings`、`cargo check --workspace --all-targets --offline`、`python tools/check_architecture_guards.py` 通过；clippy 将 `verify_archive_core` 的 8 参数收口为 `OperationContext` 传参消除 too_many_arguments。按控制时长要求未跑 workspace 全量测试/WSL/fuzz/rustdoc/性能复测。
- **文档同步**：`docs/pakt-engine-开发指南-v1.md`（v1.26：状态/§6.12/§9 #27/§10.1/修订记录）、`docs/ADR-0001-长期架构边界.md`（记账边界与不成默认/全局单例）、`docs/三编码器统一多线程设计草案-v1.md`（实施进展、§5.4.1 多帧短校准引用、§10 P5、§15 可观测性）、`docs/Pack-多帧峰值校准记录-v1.md`、`README.md`、本 CHANGELOG。

## 长期架构收口第一批：资源描述、编码策略、计划路线与流式子模块（2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与边界**：按 `docs/ADR-0001-长期架构边界.md` 执行“一次交付、内部小步”的长期架构收口。不改归档字节/冻结格式/`vectors/v0..v9`/错误码/默认 `threads=1`/CLI 参数/既有公开 API；不拆 `pakt-codec`/`pakt-io` 新 crate，不引入异步运行时/动态插件/异质任务 Permit 账本，未推送/未发版。
- **资源单一来源**：新增内部 `crates/pakt-engine/src/resources.rs::CodecDescriptor`，统一默认帧上限、显式帧上限收口、编码器工作集与单任务预留公式（冻结值不变：XZ Max 8 MiB 112,858 KiB、XZ Balanced/Fast 80,090 KiB、compete 4 MiB 61,146 KiB、PaktLZ 22,228 KiB、Zstd 23,252 KiB、STORE 封砖 43,600 KiB）；`tuning.rs`、`schedule.rs`、`frame_window.rs`、`archive.rs` 改为消费该描述，删除重复公式。
- **编码策略分离**：新增内部 `codec_policy.rs`，承接非竞争 PaktLZ/XZ 64 KiB 预检与 STORE 回退、`--compete` 候选生成/样本快速退出/确定性排序/整砖与回读适配验证；`archive.rs` 只保留容器组装与纯编解码调用，`codec.rs`/`paktlz.rs` 不感知归档模式。
- **规划与执行路线一致**：`schedule.rs` 新增 `WriteSchedule` 与 `write_schedule_from_parts`，`plan_write` 与 `tuning` 共用同一纯 STORE 分类/预留/槽位/预算算术；公开 `ExecutionPlan` 增量新增只读 `route()`、`planned_slots()`、`task_reserve_kib()`、`window_budget_kib()` 与 `ExecutionRoute`（`Sequential`/`FrameParallel`/`StoreSealParallel`/`ReadBrickParallel`/`ReadFrameParallel`），既有字段、`explain()` 与默认行为不变；裸 `ExecutionPlan::sequential` 预留/预算为 0，`plan_execution` 生成的禁用计划也填入该负载的预留/预算。
- **流式模块拆分**：`stream.rs` 拆出 `stream/manifest.rs`（owned 清单解析/FEC 交叉校验/字典表加载）、`stream/unlock.rs`（解锁/repair 前缀）、`stream/verify.rs`（按序校验核心/FEC/整砖校验）、`stream/read.rs`（`ArchiveReader`/成员流读取/inspect/open）；公共路径仍经 `stream` re-export，`M1StreamingArchive` 写侧状态机留在 `stream.rs` 保持单写者协调。
- **工程底座**：新增 `docs/ADR-0001-长期架构边界.md` 与 `tools/check_architecture_guards.py`（检查无 `unsafe`、`pakt-scheduler` 仅依赖 `pakt-spec`、默认单线程、`stream` 子模块声明、资源/策略文件存在）。
- **验证（精简短测）**：`resources` 2 项、`schedule` 3 项、`tuning` 3 项、`frame_window` 4 项、`pakt-scheduler` 11 项、`archive` 编码策略 3 项、`stream` 字节一致/单砖多帧并行 2 项、`tuning_public_api` 6 项、`pakt-conformance` 29 项通过；`cargo fmt --all -- --check`、`cargo clippy -p pakt-engine -p pakt-scheduler --all-targets --offline -- -D warnings`、`python tools/check_architecture_guards.py` 通过。按控制时长要求，未跑 workspace 全量、WSL、fuzz、rustdoc 与性能复测。

## 调度服务整理：抽离 `pakt-scheduler` 统一有序窗口与执行路线（2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与目标**：解决此前“读写各一套有序窗口实现、执行路线决策分散在 `stream.rs`/`layout.rs`/`pipeline.rs`”的问题。本轮仅整理调度架构与测试，不改冻结格式/`vectors/v0..v9`/错误码/默认 codec 档位过滤加密/CLI 默认 `--threads`/公开 `pakt-engine` API；未推送/未发版。
- **新增 `crates/pakt-scheduler` 库 crate**（仅依赖 `pakt-spec`，`#![forbid(unsafe_code)]`）：
  - 一套 `Core<J, O>` 有序窗口状态机（队列、固定槽位、`Condvar`、按提交顺序消费、错误顺序、槽位 Drop 守卫、worker panic→`E_FORMAT`、线程拉起失败→`E_LOCAL_BUDGET`）同时支撑两个适配器：`OrderedWindow<J, O>`（owned 持久 worker，写侧 `frame_window`/`seal_window`）与 `for_each_ordered`（scoped 借用并行，读侧 `stream` 与砖内帧解码 `layout`）。
  - 统一槽位收敛公式 `effective_slot_cap` 迁入本 crate；`ReadOptions`/`WriteOptions`、默认预算与公开访问器仍留在 `pakt-engine::pipeline`，模块路径和公共 API 不变。
  - crate 内单测 11 项覆盖有序/有界并发、scoped 错误顺序、inline 路径、worker panic、consume 错误停止、拉起失败清理、满/关闭窗口拒绝。
- **引擎侧整理**：
  - 删除 `crates/pakt-engine/src/ordered_window.rs`；`frame_window.rs`/`seal_window.rs` 改为 `pakt_scheduler::OrderedWindow` 薄封装；`tuning.rs` 槽位公式改引 `pakt_scheduler::effective_slot_cap`。
  - 新增内部 `crates/pakt-engine/src/schedule.rs`：`plan_write` 唯一输出 `Sync`/`FrameParallel{slots}`/`StoreSealParallel{slots}`，`plan_read` 唯一输出砖级槽位与砖内帧 worker 并避免嵌套超订阅；`stream.rs` 改为持有/消费 `WriteRoute`/`ReadSchedule`，删除原先分散的 `pure_store_bypass`/`should_parallelize`/`should_parallel_seal` 等判定方法；`layout.rs` 改调 `pakt_scheduler::for_each_ordered`。
  - `layout.rs` 测试计数器 `PARALLEL_FRAME_DECODES` 改为 `#[cfg(test)]` thread-local，修复并行单测间计数竞态（本次全量单测曾复现，单跑通过，改造后全量通过）。
- **发布元数据**：`tools/check_publish_metadata.py` 与 README/开发指南已登记 `pakt-scheduler` 为第五个库 crate 及未来发布顺序（`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-scheduler` → `pakt-engine`）；本分支仅本地 path 依赖并更新 `Cargo.lock`，尚未发布到 crates.io。
- **验证（精简短测）**：`cargo test -p pakt-scheduler` 11 项通过；`cargo test -p pakt-engine --lib` 165 项通过；`cargo test -p pakt-engine --test write_options_public_api` 2 项、`tuning_public_api` 6 项、`storage_scenarios` 2 项通过；`cargo fmt --all` 与 `cargo clippy -p pakt-scheduler -p pakt-engine --all-targets --offline -- -D warnings` 通过。按控制时长要求，未跑 workspace 全量、CLI 长测、WSL、fuzz、rustdoc 与性能复测。
- **文档同步**：`README.md`、`docs/pakt-engine-开发指南-v1.md`（v1.24：§1 状态、§9 #25、§10.1 模块表、修订记录）、`docs/三编码器统一多线程设计草案-v1.md`（实施进展/模块边界更新）与本 CHANGELOG。

## CLI 进度条补齐速率/耗时/ETA（2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与改动**：仅在 `crates/pakt-cli/src/progress.rs` 显示层新增 `ProgressTracker`，依据进度回调的增量与墙钟时间做指数平滑（100 ms 采样阈值、系数 0.4），在原有 ASCII 进度条后追加 `rate … | elapsed … | eta …`。字节阶段显示 `B/s`–`TiB/s`，`verify` 按 `bricks/s`、`repair` stripe 阶段按 `stripes/s`；`eta` 按当前阶段剩余量向上取整到秒，未知显示 `--`。不改 `ProgressEvent`、引擎 API、归档字节、默认 `--threads` 或 `Cargo.lock`，无新依赖/无 `unsafe`。
- **验证**：`cargo test -p pakt-cli --lib progress` 8 项通过（新增速率/ETA/阶段切换/单次观测测试）；`progress_cancel` 集成测试的 `progress_is_tty_auto_for_pipes_and_progress_flag_draws_on_stderr_only` 通过，并断言 stderr 出现 `rate`/`elapsed`/`eta` 且 stdout 不变。未跑 workspace 全量、WSL、fuzz；未推送/未发版。
- **文档同步**：`README.md`、`docs/pakt-engine-开发指南-v1.md`（§7.1、修订记录 v1.23）。

## P4 单砖多帧并行解码 + 冷盘/HDD/网络盘/移动盘读并发自适应（2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与背景**：承接 P3 后用户要求继续推进 P4，并把冷盘、HDD、网络盘、移动盘等慢存储场景纳入 `tuning` Auto 规划。本轮只改读侧解码调度与 `tuning` 规则，不改冻结格式/`vectors/v0..v9`/22 错误码/默认 `threads=1`/CLI 参数/默认 codec 档位过滤加密/`Cargo.lock`，无新依赖/无 `unsafe`；未推送/未发版，Opakt 仍 pin crates.io `0.0.0-preview.2`。
- **P4 单砖多帧并行解码**：
  - `crates/pakt-engine/src/layout.rs`：抽出 `parse_brick_frames_inner(..., max_frame_workers, observe)`；原 `parse_brick_frames_observed` 保持 1 个帧 worker；新增 `parse_brick_frames_parallel_observed`，在砖内通过 `pipeline::for_each_ordered` 并行解码/反过滤多个帧再按帧序聚合逻辑字节流与 `FrameSpan`。新增 `select_frame_workers` 按声明 `effective_mem_limit(sb.max_decoder_mem_kib)` 预算估算并发：先以原顺序整砖预算通过为前提，逐帧累加 `ceil(raw/1024) + max(workspace_kib, filter_kib)` 工作集；`MIN_FRAME_PARALLEL_BYTES = 512 KiB`；纯 STORE 且过滤链为空的帧保持顺序（`frame_workers = 1`）避免线程启动开销；`#[cfg(test)] PARALLEL_FRAME_DECODES` 原子计数用于断言真正走并行分支。
  - `crates/pakt-engine/src/stream.rs`：`decode_brick_verified`、`decode_reader_brick` 增加 `frame_workers`；抽出 `BrickReadContext` 携带 `dict_table_bytes`（避免参数过多）。`verify_archive_source_core` 统计非 PARITY/非 manifest 的 `heavy_brick_count`，只有 1 个有效数据砖或有效窗口退化到 1 时把 `options.threads` 用于帧级并行，多砖仍砖级并行且 `frame_workers=1`，避免嵌套超订阅；`ArchiveReader::stream_file_core` 在单个砖 run 时用 `options.threads` 做帧级并行，多砖 run 用砖级并行；`extract_archive` 全量校验/成员流写出与指定成员提取复用这些入口。
  - **边界**：单砖 raw 受 `max_frame_raw` 限制；默认 `max_decoder_mem_kib = 24 MiB` 下 XZ（8 MiB 字典单帧解码约 8.3 MiB 工作集）或 Zstd 多帧常无法容纳 2 个并发工作区，`select_frame_workers` 按预算回退为 1；当前实际主要受益于 PaktLZ 单砖多帧或显式抬高解码预算的归档。`Auto` 对 `< 8 MiB` 任务仍禁用并发。
- **冷盘/慢存储自适应**：
  - `crates/pakt-engine/src/tuning.rs`：`DeviceProfile` 新增 `cold_storage: bool`（默认 false）、`with_cold_storage(bool)`、`cold_storage()`；`PlanReason` 新增 `DisabledByStorage`（`explain()` 为 `sequential: storage class limits parallel I/O`）。
  - `auto_read_storage_cap` 仅对 Auto 读操作（`Verify`/`Extract`/`List`）生效：`Hdd`/`Removable` 热缓存上限 2、冷缓存上限 1（→`DisabledByStorage`）；`Network` 热 4/冷 2；`Unknown` 热不额外限流、冷 2；`SataSsd`/`Nvme` 冷热均不限流；`Pack` 返回无上限。上限与后续 CPU/内存/硬上限取最小；纯 STORE 的 `DisabledByStorePack` 检查仍先于该规则；`Fixed` 完全绕过该启发式。规则为静态启发式，未用真实 HDD/网络盘硬件标定。
  - `crates/pakt-engine/examples/developer_integration.rs`：补充 `StorageClass` 导入与 `with_cold_storage(false)` 示例注释，读侧示例不再假设 `Codec::Store`。
- **验证（精简，定向短测）**：
  - `layout::tests::parallel_multi_frame_parser_matches_sequential_for_compressed_frames`（4×256 KiB PaktLZ 压缩帧并行/顺序一致且计数器递增）、`layout::tests::plain_store_multi_frame_parser_stays_sequential_and_parallel_budget_is_clamped`（纯 STORE 不并行、预算把 2×3 MiB 帧 + 3 MiB workspace 在 24 MiB 预算压回 1）通过；
  - `stream::tests::single_brick_multi_frame_verify_and_stream_use_parallel_decoder`（单数据砖 4×256 KiB PaktLZ 帧：verify 顺序不触发、显式 4 线程触发且 Merkle 相同、成员 `stream_file_with_options` 输出一致且触发）通过；
  - 新增 `crates/pakt-engine/tests/storage_scenarios.rs` 2 项通过：慢源 `SlowSource` 注入 15 ms/read 延迟，覆盖 HDD/Removable/Network/Unknown 热冷 8 组 Auto 计划，核对 `PlanReason`/`plan.read().threads`、verify 输出一致并断言最大并发源读等于计划线程（冷 HDD/Removable 为 1/`DisabledByStorage`）；慢 sink `SlowSink` 1 ms/write 验证单线程与 `Fixed(4)` 的 `PushArchiveWriter` 归档均可 verify 且逐成员解包内容一致；
  - `tests/tuning_public_api.rs` 6 项通过（默认 `!cold_storage()`、SATA/NVMe 冷热 4、HDD/Removable 热 2 冷 `DisabledByStorage`、Network 热 4/冷 2、Unknown 热 4/冷 2、Fixed 冷 HDD 仍 4、HDD 上 PaktLZ pack 仍 8、explain 含 `storage`）；`tuning::` 3 项通过；`cargo clippy -p pakt-engine --all-targets --locked --offline -- -D warnings` 通过；
  - release CLI 短 A/B：Windows i5-10400、单数据砖 8×1 MiB XZ Fast 归档（2.26 MB）verify `--threads 1` vs `--threads 8` 各 9 轮中位 166.2 ms vs 166.6 ms（含进程启动，无差异；该语料单帧 XZ 解码工作集 ~8.3 MiB，24 MiB 预算仅够 1 个帧工作区，按设计回退顺序）。未取得 P4 端到端加速比，不宣称性能提升。
- **未覆盖/边界**：真实 HDD/网络盘/移动盘硬件、真实媒体矩阵、P4 多帧峰值内存未实测；慢源/慢 sink 为进程内可控延迟模拟，不是硬件实测；未跑 workspace 全量、WSL、fuzz、rustdoc。默认 `threads=1` 与 CLI `--threads N` 不变，未新增 `--threads auto`。
- **文档同步**：`README.md`、`docs/pakt-engine-开发指南-v1.md`（v1.22：§6.4/§6.11/§9 #24/§10.1/修订记录）、`docs/三编码器统一多线程设计草案-v1.md`（状态/实施进展/§6/§7/§9.2/§9.3/§10 P4）与本 CHANGELOG。

## P3 纯 STORE 封砖并行流水线 + `tuning` 自适应同步（2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与背景**：承接顶部下方 P3 短时剖析记录——纯 STORE 128 MiB 写侧 `seal` 约占 31% wall，是唯一较明显优化候选。本轮落地纯 STORE（`codec == Store && !compete`）写侧封砖流水线，并把 `tuning` 对纯 STORE pack 的规则从“始终禁用”改为与封砖能力一致；本条目取代下方 P1/P2/P3 条目中“纯 STORE 旁路、STORE 封砖流水线未实现、纯 STORE pack 自动规划始终 `DisabledByStorePack`、Fixed 唯一例外纯 STORE”等旧表述。不改变冻结格式/`vectors/v0..v9`/22 错误码/默认 codec 档位过滤加密/`Cargo.lock`，无新依赖/无 `unsafe`；未推送/未发版。
- **通用有序窗口**：新增私有 `crates/pakt-engine/src/ordered_window.rs`，把 P1 `frame_window` 中的有界动态有序调度抽为 `OrderedWindow<J, O>`（`Mutex`/`Condvar` 只保护队列/槽位状态、`SlotGuard` Drop 守卫发布固定错误、worker panic→`E_FORMAT`、拉起失败清理→`E_LOCAL_BUDGET`、Drop 关闭并 join）；`frame_window.rs` 改为其薄封装，既有帧编码行为、测试注入与公开 API 不变。
- **STORE 封砖窗口**：新增私有 `crates/pakt-engine/src/seal_window.rs`。纯 STORE 且 `threads > 1` 且写预算至少 2 槽时，`M1StreamingArchive` 使用 `SealWindow` 而非 `FrameWindow`；worker 接收按序的 `Vec<Vec<u8>>` 帧，构建 padded brick 明文后立即释放帧缓冲，调用 `seal_brick`、释放明文并计算 `leaf_hash`，返回 `SealedDataBrick { header, payload, leaf }`。workers 持有 `Arc<Zeroizing<[u8;32]>>` DEK 副本并 `Drop` 时清零，不接触 writer/归档状态；协调线程仍独占 writer、目录/Merkle、extent、进度与 FEC，按提交顺序 append 数据砖并在 append 后按序 `fec.observe_data_brick`。`next_data_brick_index()` 计入在途封砖，`fec_end_segment()` 先 drain 全部在途，`finish()` 在 flush 后 drain 并关闭窗口再计算 `data_bricks`/FEC 表/manifest。`threads = 1` 或预算不足 2 槽保持原同步路径；压缩 codec 与 `--compete` 仍用 `FrameWindow`。
- **内存预留与 `tuning`**：`store_seal_task_reserve_kib(max_brick_plain) = 2 × 20,480 + ceil(20,480/8) + 16 + 64 = 43,600 KiB`（帧+明文/密文/叶哈希工作集 + allocator 余量 + 固定开销），256 MiB 写窗口→6 槽，单测锁定精确值。`tuning` Auto 规则：纯 STORE pack 与纯 STORE 非竞争读一样，仅在 `SataSsd`/`Nvme` 提示时允许启用，`Unknown`/`Hdd`/`Removable`/`Network` 返回 `DisabledByStorePack`；单任务判定改用预计砖数（`estimated_bricks` 优先，否则 `ceil(input_bytes / (MAX_BRICK_STORED − 16))` ≤ 1 → `DisabledBySingleTask`），写预留改用 `store_seal_task_reserve_kib`；Fixed 显式模式不再对纯 STORE 特判，受线程/64 槽/预算/设备内存上限约束（预算不足 2 槽→`DisabledByMemory`）。Auto 优先级与 `PlanReason` 枚举不变，读侧纯 STORE 规则不变。
- **短 A/B（Windows i5-10400 6C/12T、16 GiB、Rust 1.100.1、release CLI、`--plaintext --no-progress --codec store`、128 MiB 随机单文件、热缓存、预热后 5 轮交错 t1/t4 次序）**：`--threads 1` 中位 **607.9 ms**（min 592.5/max 632.4），`--threads 4` 中位 **385.4 ms**（min 375.8/max 398.4），耗时约 **-36.6%**（约 **1.58×**）；归档均 **134,289,263 B**，双方 `pakt verify --plaintext` 通过。边界：单机热缓存 5 轮短测、含进程启动，不代表冷盘/HDD/网络盘；CLI 每次运行容器的 salt/uuid/时间元数据不同，故未比较两归档逐字节相等，固定 `M1StreamMeta` 的字节一致由单测证明。
- **验证（精简）**：`frame_window::tests` 5 项通过（含 `store_seal_task_reserve_is_frozen`、乱序/panic/拉起失败/满关闭窗口）；`stream::tests::store_seal_window_output_is_byte_identical_for_multiple_bricks` 通过（21 MiB 2 砖 STORE `threads=1` vs `4` 字节一致并全量 verify；追加 4 个显式 flush 的小砖 + `FecParams(4,1)` 的顺序/并行字节一致与全量 verify，覆盖 FEC 按提交序观察）；`pure_store_uses_seal_window_but_not_frame_window_when_parallel` 通过；`tuning::` 3 项单测通过（含新增 `pure_store_pack_uses_brick_reserve_and_storage_policy`）；`tuning_public_api` 6 项通过（Auto 存储分支/单砖/6 槽预算、Fixed 纯 STORE 启用与内存不足分支，以及既有 Extract 端到端）；`cargo clippy -p pakt-engine --all-targets --locked --offline -- -D warnings` 通过。按控制测试时长要求，未跑 workspace 全量、WSL、fuzz、rustdoc 与正式 5 次多机矩阵。
- **文档同步**：`lib.rs` crate 文档、`tuning.rs` 文案、CLI `pack` USAGE、README、开发指南 v1.21（§6.4/§6.11/§7/§9 #20/#21/#22 追加/§10.1/修订记录）、设计草案（状态/实施进展/§7/§9.3/§10 P3/§11.3/§12/§13）与本 CHANGELOG。仍不自动启用：CLI 未新增 `--threads auto`，纯 STORE 封砖仅在显式 `--threads > 1` 或宿主采用 `tuning` 规划结果时生效。

## P3 短时阶段剖析与提取自适应集成测试（2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与结论**：按《三编码器统一多线程设计草案 v1》推进 P3 剖析（临时 `PAKT_PROFILE_STAGES` 埋点，已还原、未提交）。Windows 本机 release CLI 短测显示：PaktLZ/Zstd/XZ 写侧由编码主导，协调线程 `seal/write/accept` 占比很小（如 XZ Balanced 3 线程 32 MiB 随机词日志 wall 5647 ms 中 `wait` 5529 ms、`encode_sum` 11472 ms，`seal` 10 ms/`write` 4 ms/`accept` 16 ms）；纯 STORE 128 MiB 随机数据 t4 wall 566.2 ms 中 `seal` 176.0 ms（约 31%）、`write` 70.2 ms，是唯一较明显候选；读侧 verify 32 MiB 归档 t1→t4：PaktLZ 166.7→84.6 ms、STORE 131.5→80.7 ms（含启动）。据此本轮**不落地**封砖流水线/scratch 复用/feeder 预读/统计快照，STORE 封砖流水线需单独立项设计后再评估；P4 单砖多帧并行仍不启动。
- **代码与测试**：无生产逻辑改动；`crates/pakt-engine/tests/tuning_public_api.rs` 新增 `extract_plan_drives_parallel_extract_with_identical_bytes`：构造 21 MiB（2 砖）STORE 归档，Auto `WorkloadOperation::Extract` + NVMe/4 核/4 GiB 画像得到 4 线程计划，以 `ExtractOptions { read: plan.read() }` 与默认顺序各提取一次并断言输出字节一致；`tuning_public_api` 共 6 项通过（debug 约 17 s，仅定向运行）。
- **边界**：P3 剖析为单次/极短跑、带埋点开销，不是 5 次中位基准；P0 多帧并行峰值/真实媒体矩阵仍待补；不改冻结格式/向量/22 错误码/默认 codec 档位过滤加密/`Cargo.lock`，无新依赖/无 `unsafe`，未推送/未发版。解压自适应仍为库 API 能力（`plan.read()` 传入 `ExtractOptions`/verify 入口），CLI 未增加 `--threads auto`。
- **文档同步**：设计草案顶部状态/实施进展/P3 小节剖析记录；开发指南 v1.20（§6.11 测试口径、§9 #22、修订记录）；本 CHANGELOG。

## P0 单帧峰值冻结 + P2 `tuning` 设备自适应 API（2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **范围与背景**：按《三编码器统一多线程设计草案 v1》推进 P0（单帧峰值实测并冻结写侧预留常数）与 P2（公共 `pakt_engine::tuning` 纯函数设备自适应规划 API）。本条目取代下方 P1 条目中“预算暂定/常数未冻结/P2 未实现”的表述；P3 封砖流水线/scratch 复用/feeder 预读/统计快照与 P4 单砖多帧并行仍未实现。不改冻结格式/向量/22 错误码/默认 codec 档位过滤加密/`Cargo.lock`，无新依赖/无 `unsafe`，未推送/未发版。
- **P0 实测结论（短测，2 次采样）**：Windows i5-10400、Rust 1.100.1、release `pakt.exe`、`--plaintext --no-progress --threads 1`，约 8.4 MB 结构化可压文本 fixture（8,417,906 B），用 `GetProcessMemoryInfo.PeakWorkingSetSize` 测峰值工作集（KiB）：`store` 32,078（8 MiB 帧）、`paktlz` 24,212（4 MiB 帧）、`zstd` 12,912、`xz max` 91,528（8 MiB）、`xz balanced` 58,706、`xz fast` 58,504、`--compete` 54,956（4 MiB）。**关键发现**：`lzma2_get_memory_usage(dict)` 是**解码器**内存口径（1/4/8/16/32 MiB 字典仅 1,128/4,200/8,296/16,488/32,872 KiB），不含 XZ 编码器 BT4/HC4 匹配查找表，旧预留严重低估 XZ Max。
- **P0 实现改动**：
  - `crates/pakt-engine/src/codec.rs`：新增内部 `xz_hash4_entries` / `xz_encoder_workspace_upper_kib(dict_size, xz_profile)`，按 `lzma-rust2` 编码器窗口缓冲 + `Hash234` + BT4（Max，约 8 B/dict）/HC4（Balanced/Fast，约 4 B/dict）+ 512 KiB 余量估算；`encoder_workspace_upper_kib` 签名增加 `xz_profile`，PaktLZ 保持 `3×raw_kib+1024`、Zstd `3×raw_kib+2048`、Store 非竞争 0、`compete` 取最大；`lzma2_get_memory_usage` 仅保留解码路径。
  - `crates/pakt-engine/src/frame_window.rs`：抽出 `write_task_reserve_kib_parts(codec, max_frame_raw, xz_profile, compete, has_filters)` 作为写侧预算单一事实来源，`write_task_reserve_kib` 转发；冻结 `PROBE_SCRATCH_KIB=128`、`FIXED_FRAME_TASK_OVERHEAD_KIB=64`、过滤追加 `raw+1`、输出峰值非竞争 `raw+4`/竞争 `2*raw+4`、allocator `ceil(raw_kib/8)+16`。
  - `crates/pakt-engine/src/pipeline.rs`：新增内部 `effective_slot_cap` 统一读写槽位收敛；冻结 `DESKTOP_WRITE_WINDOW_BUDGET_KIB=262_144`（256 MiB，非进程 RSS 上限）、`DESKTOP_READ_WINDOW_BUDGET_KIB=98_304`（96 MiB）、读单砖预留 24,576 KiB。
  - 冻结后的单任务预留：XZ Max 8 MiB **112,858 KiB**（256 MiB→2 槽）、XZ Balanced/Fast **80,090 KiB**（→3 槽）、`--compete` 4 MiB **61,146 KiB**（→4 槽）、PaktLZ 4 MiB **22,228 KiB**、Zstd 4 MiB **23,252 KiB**；写入单测锁定精确值与槽位结果。
- **P2 公共 API**：新增 `crates/pakt-engine/src/tuning.rs`，`lib.rs` 加 `pub mod tuning` 并根导出 `plan_execution`、`ConcurrencyMode`、`DeviceProfile`、`ExecutionPlan`、`ExecutionPolicy`、`PlanReason`、`StorageClass`、`WorkloadHint`、`WorkloadOperation`。全部 `#[non_exhaustive]` + 私有字段 + 构造器/只读 getter、`Clone + Copy + Debug + PartialEq + Eq + Send + Sync`。
  - `DeviceProfile::new/basic/with_physical_cpus/with_available_memory/with_reserve_cores/with_power_saver/with_thermal_limited/with_storage_class`；`WorkloadHint::new/for_pack/with_codec/with_compete/with_xz_profile/with_filters/with_input_bytes/with_estimated_frames/with_estimated_bricks`；`ExecutionPolicy::auto/off/fixed/fixed_with_memory/with_max_threads/with_max_memory_bytes/with_allow_encoder_tradeoff`；`ExecutionPlan::{sequential,multithreading,read,write,reason,suggested_xz_profile,explain}`。
  - `plan_execution` 纯函数，非法参数（`logical_cpus=0`、`physical_cpus=Some(0)`、`Fixed{threads:0}`、`Fixed max_inflight_mem_kib=Some(0)`、`max_threads=Some(0)`、`max_memory_bytes=Some(0)`）返回 `E_ARG`；优先级 `InvalidArg → Off/Policy（含任意模式 max_threads=Some(1)）→ Fixed → Auto(PowerOrThermal → Cpu → SingleTask → WorkloadSize → StorePack → Memory → Enabled)`。Auto 当前口径：`AUTO_MIN_INPUT_BYTES=8 MiB`、未知可用内存用操作默认窗口、已知时上限为可用内存 1/4（`AUTO_MEMORY_DIVISOR=4`）、读侧纯 STORE 仅 `SataSsd`/`Nvme` 允许自动并发；Fixed 覆盖电源/热/CPU/大小启发式但唯一例外 Pack 纯 STORE，仍受 64 槽、硬上限、预算与设备 1/4 内存上限约束。`suggested_xz_profile` 仅在 `allow_encoder_tradeoff=true`、Pack、XZ 且 Hint 档位为 `None`/`Max` 时建议 `Balanced`，不自动改写 `PackOptions`/归档字节；未新增 CLI `--threads auto`，默认 `threads=1`。
- **验证（精简）**：`tuning` 模块 2 项单测（预留表精确值/顺序/profile 感知/槽位）、`tests/tuning_public_api.rs` 5 项公共 API 集成测试（默认值与构造/getter、`E_ARG`、Auto 优先级与禁用分支、全 codec 与上限夹取、Fixed 覆盖/硬上限/存储例外）、`stream` 新增 Off/Auto/Fixed 归档字节一致单测（PaktLZ 固定 meta）与既有 pipeline 7 项均通过；已 `cargo fmt --all`。按控制测试时长要求，未跑 workspace 全量、CLI 长 fixture 测试、WSL、fuzz、rustdoc 与 MSRV；P0 仅单帧短测，不含多帧并行峰值/阶段耗时拆分/真实媒体矩阵。
- **文档同步**：README、开发指南 v1.19（§6.4/§6.6/§6.11/§9 #20/#21/§10.1 与修订记录）、设计草案（顶部状态/实施进展/§5.4 XZ 口径修正/§5.4.1 P0 实测与冻结表/§8.3 实际 API 说明/§9.3 读侧 STORE 当前口径/P0/P2 阶段标注）、本 CHANGELOG。未来需补 P0 多帧并行峰值、阶段耗时拆分、真实媒体/非空过滤/HC 矩阵并校准 Auto 启发式。

## 写侧统一多线程 P1（2026-12-26，本地实验分支 `experiment/xz-tuning`）

- **背景与范围**：按《三编码器统一多线程设计草案 v1》推进 P1：为写侧提供一套统一、有界、有序的帧并行机制，覆盖 PaktLZ FAST/HC、Zstd、XZ 与 `--compete`；纯 STORE 旁路；保留 `threads=1` 原同步路径。不改变冻结格式/向量/22 个错误码，不改默认 codec/档位/过滤/加密参数，无新依赖/无 `unsafe`/不改 `Cargo.lock`。
- **公开 API 与 CLI**：
  - 根导出 `WriteOptions`（`#[non_exhaustive]`，私有字段，`Default`/`sequential`/`with_threads`/`new`/`threads`/`max_inflight_mem_kib`/`validate`/`effective_slots`）与 `DEFAULT_WRITE_THREADS=1`、`MAX_WRITE_SLOTS=64`、`DESKTOP_WRITE_WINDOW_BUDGET_KIB=262_144`（暂定预算）；`threads == 0` 报 `E_ARG`，实际槽数受线程请求、64 槽与预算限制，预算只够 1 槽时自动走同步路径。
  - 新增 `pack_paths_with_write_options`、`pack_paths_with_control_and_write_options`、`PushArchiveWriter::new_with_write_options`；既有 `pack_paths`/`pack_paths_with_control`/`PushArchiveWriter::new` 保持签名并转发到 `WriteOptions::sequential()`。CLI `pakt pack [--threads N]` 为薄封装，缺省/1 原路径，非法值/重复/缺值报 `E_ARG`。
- **实现结构**：
  - 新增内部 `crates/pakt-engine/src/frame_window.rs`：有界动态有序窗口（`Mutex`/`Condvar` 只保护队列/槽位状态）、`Arc<dyn FrameEncoder>` 纯帧编码、`pakt-pack-worker` 线程、`SlotGuard` Drop 守卫在异常退出时发布固定错误；worker panic 映射 `E_FORMAT`，线程拉起失败标记关闭并 join 已建线程、返回 `E_LOCAL_BUDGET`，`Drop` 置 closed、清空队列并 join，不 detach。
  - `stream.rs`：`M1StreamingArchive` 新增 `write_options` 与懒创建 `frame_window`；`finalize_frame` 拆为同步编码 `finalize_frame_sync` 与统一结果接纳 `accept_encoded_frame`（原砖边界/预算/extent 逻辑原样移入，协调线程仍是唯一归档状态写者）；`submit_or_finalize_frame` 窗口满先排空最老帧，`finish` 先 drain 全部在途帧并关闭窗口。worker 只调用 `encode_data_frame`，不接触 writer/DEK/目录/Merkle/FEC/清单。
  - 纯 STORE（`codec == Store && !compete`）有效并发 1、不创建 worker；`--compete` 不属于纯 STORE，仍进窗口。
  - `archive.rs`：`encode_m1_frame_with_dict_profile` 增加空过滤链零拷贝快路径（直接借用 `raw` 作为编码输入），字节与原路径一致。
  - 暂定内存口径：`encoder_workspace_upper_kib`（PaktLZ `2×raw+1024 KiB`、ZSTD `2×raw+2048 KiB`、XZ 按 `lzma2_get_memory_usage(字典)` 与字典取大 +2048 KiB，`compete` 取三者最大）与 `write_task_reserve_kib`（raw + 过滤峰值 + 输出/最佳候选峰值 + 编码器工作集 + 128 KiB 探测 scratch + 分配余量 + 固定开销）。**P0 峰值实测未做，常数表尚未冻结**；预算不是严格 RSS 上限。
- **兼容与边界**：固定元数据/清单下 `threads > 1` 与 `threads = 1` 输出逐字节一致（单测覆盖 PaktLZ/Zstd/Xz Fast/`Store+compete`）；`vectors/v0..v9` 不变；P2 `tuning` 设备自适应、P3 STORE 封砖流水线/scratch 复用/feeder 预读/统计快照、P4 单砖多帧并行均未实现。本轮仅本地提交，未推送/未发版；Opakt 精确 pin crates.io `0.0.0-preview.2` 不受影响。
- **验证（精简）**：新增 `frame_window` 4 项单测（乱序完成仍按序、worker panic 隔离、拉起失败清理、满/关窗口拒绝）、`stream` 2 项单测（四模式 `threads=1` vs `2` 字节一致、纯 STORE 不建窗口/压缩与竞争建窗口）、`tests/write_options_public_api.rs` 2 项公共面测试（常量/构造/校验/槽位；pack + push 新入口与 `threads=0` 拒绝），并更新 CLI 测试 `cli_threads_validate_and_match_single_thread_outputs` 覆盖 `pack --threads 2` 正向与 0/非数字/重复/缺值负向（Windows 通过）。已同步 README、开发指南 v1.18、设计草案实施进展与 CLI USAGE；按控制测试时长要求，未重跑 workspace 全量、WSL、fuzz、rustdoc 与 P0 内存探针。

## XZ `Balanced` 档重定义为 Normal+HC4 中间档（2026-12-26，本地实验分支）

- **背景**：前两步已抽离 `XzProfile`/`--xz-profile` 并为显式 XZ 加上不可压帧 STORE 回退；但初版 `Balanced`=preset 3 实际走 Fast 模式 + HC4，与 `Max`（Normal BT4 nice_len 64）之间速度/压缩率跨度过大，且旧重复日志语料体积代价曾到 +78%，而 `Fast` 与旧 `Balanced` 又相距较近。需要补一个保持 Normal 最优解析、用更便宜匹配器的真正中间档。
- **实现改动（`crates/pakt-engine/src/codec.rs`）**：
  - `XzProfile::Balanced` 种子预设由 3 改为 5，并显式设置 `mode = EncodeMode::Normal`、`mf = MfType::Hc4`、`nice_len = 32`、`depth_limit = 0`（`lzma-rust2` 在 0 时按 `4 + nice_len/4 = 12` 计算自动深度）；字典仍由帧/样本 `max_frame_raw` 计算并覆盖。新增内部 `xz_encoder_options(profile, dict_size)` 统一构造 `XzOptions`（单 Block、CRC64、清空 filters、按帧/样本字典）并供单测断言字段。
  - `Max` 仍为 preset 6（Normal BT4 nice64，默认，历史字节不变）；`Fast` 仍为 preset 1（Fast HC4 nice128）；`XzProfile::preset()` 返回种子预设 6/5/1，文档明确 Balanced 会覆盖匹配器。`M1Codec::Xz`/`XzProfile` rustdoc、CLI `pakt pack` USAGE 同步；不新增公开字段、CLI 参数、依赖或错误码。
- **不变与兼容边界**：只改变显式 `--xz-profile balanced` 或 `PackOptions.xz_profile = XzProfile::Balanced` 的编码字节；所有档位仍输出标准单 Block、单 LZMA2、CRC64、无尾部填充 `.xz`，帧头/读取端/格式/`vectors/v0..v9`/22 个错误码均不变，`Max` 与 `Fast` 输出逐字节不变，`--compete` 默认仍 `Max`（仅显式 `--xz-profile balanced` 才改变其 XZ 候选）。Opakt 继续精确 pin crates.io `0.0.0-preview.2` 不受本地实验分支影响；未推送/未发版。
- **短基准**（本机 Windows i5-10400、release、`--plaintext --no-progress`、热缓存、新进程墙钟；每档 n=3 中位；8 MiB 切片，合成/仓库内语料，真实 108 文件媒体语料未复测）：

  | 语料 | `max`（preset 6） | 旧 `balanced`（preset 3） | 新 `balanced`（Normal HC4 nice32） | `fast`（preset 1） |
  | --- | --- | --- | --- | --- |
  | Rust 源码 | 2.456 s / 308,431 B | 0.330 s / 345,295 B | **0.502 s / 337,103 B** | 0.247 s / 369,871 B |
  | 文档/文本 | 2.308 s / 971,983 B | 0.683 s / 1,119,439 B | **1.131 s / 1,045,711 B** | 0.425 s / 1,176,783 B |
  | 变化日志 | 4.260 s / 1,418,399 B | 1.579 s / 1,741,983 B | **2.642 s / 1,471,647 B** | 0.634 s / 1,799,327 B |

  读表要点：新 `balanced` 相对 `max` 在源码/文档/日志上分别快 4.9×/2.0×/1.6×，归档仅 +9.3%/+7.6%/+3.8%；相对旧 preset3 在日志上小 15.5% 但慢约 1.67×；`fast` 保留最快档。三档形成有意义的梯度（`max` 最慢最小 → `balanced` 中档 → `fast` 最快最大）。新 `balanced` 归档 `pakt verify` 通过。此前探针还比较了 Normal+BT4 preset 5/4 与 Normal+HC4 nice64：preset 5 只比 max 快约 20% 且 M1 定位更接近 Max，nice64 在日志/PE 上仅快约 1.1×，最终选择 Normal+HC4 nice32。
- **验证（精简）**：更新 `codec::tests::xz_profiles_roundtrip_and_default_keeps_legacy_bytes` 覆盖三种档位种子 preset 与 `xz_encoder_options` 字段（Max Normal/BT4/nice64、Balanced Normal/HC4/nice32/depth0/8 MiB、Fast Fast/HC4/nice128），三档编码/解码往返通过；复跑 `archive::tests::xz_noncompete_store_probe_and_fallback_rules` 与 `s2_public_api::xz_profiles_pack_roundtrip_through_public_options`、`cli::cli_codec_store_zstd_xz_roundtrip_and_argument_errors`；Windows 上通过 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、release `pakt-cli`/`pakt-conformance` 重新构建、`pakt-vectors check vectors/v0`–`v9` 全过；`vectors/` 与 `Cargo.lock` 零改动。按控制测试时长要求，未重跑 workspace 全量测试、WSL、rustdoc、MSRV、独立 Python 与 fuzz；已同步 M1 勘误、M3 勘误 E-M3-01.2.4、开发指南 v1.17、README、预览报告与 CLI 帮助，并本地提交到 `experiment/xz-tuning`，未推送/未发版。

## 显式 `--codec xz` 的 64 KiB 预检与整帧 STORE 回退（2026-12-26，本地实验分支）

- **背景与范围**：上一小步抽出 `XzProfile`/`--xz-profile` 后确认，降低 preset 对视频/图片/随机等不可压数据几乎不提速也不减小体积；显式 `--codec xz` 仍对每帧整帧跑 XZ。本轮在分支 `experiment/xz-tuning` 落第二步：让非竞争显式 XZ 对 `>64 KiB` 数据帧先做 64 KiB 前缀预检，压不动就直接写标准 STORE 帧；不改变默认档位（`Max`）、不改变 `--compete`、不改格式/读取端/向量。
- **实现改动**（`crates/pakt-engine/src/archive.rs` 的 `encode_data_frame` 非竞争分支）：
  - 把原 PaktLZ 的预检阈值泛化为 `NONCOMPETE_STORE_PROBE_U32 = 64 KiB`；新增 `xz_probe_accepts`：对 `raw.len() <= 64 KiB` 返回放行；取前 64 KiB 应用 `options.filters`，以 `max_frame_raw = 64 KiB`（64 KiB 字典）和当前 `options.xz_profile` 编码 XZ 帧体，仅当帧体严格小于 65,536 B 才放行；预检过滤器/编码错误按放行处理，由完整编码给权威错误。
  - 预检不放行时直接写标准无过滤 STORE 帧（`codec_id=0x00`、空过滤链、`dict_ref=0`、`body_len == raw_len`），跳过整帧 XZ；预检通过则完整编码 XZ 帧，新增 `prefer_xz_over_store(xz_len, store_len) => xz_len < store_len`，仅完整 XZ 帧严格小于无过滤 STORE 帧才保留，平局/更大写 STORE。
  - `M1Codec::Xz` 与 `PackOptions::xz_profile` rustdoc、CLI `pakt pack` USAGE 注记同步；`PackOptions`/`M1PackOptions` 不新增字段，无新 CLI 参数/依赖，`Cargo.lock` 不变。
- **不变与兼容边界**：`raw.len() <= 65,536` 小帧仍直接走 XZ；`--compete` 自带候选/样本/预算逻辑、非竞争 PaktLZ 预检、`--codec store/zstd`、`PaktLzHc`、纯编码器函数与 `pakt bench codec` 均不变；PAKT-1 读取端按帧头 `codec_id` 分派，本就支持 `STORE`/`0x11` 混合帧，旧读取端可读，`vectors/v0..v9` 与 22 个错误码不变。`--xz-profile` 现在同时作用于显式 XZ 的预检与整帧编码（默认 `Max` 仍保持历史可压帧字节）。
- **短基准（本机 Windows i5-10400，release、`--plaintext --no-progress`、热缓存、新进程墙钟；合成语料，真实 108 文件媒体语料未复测）**：

  | 8 MiB 语料 | 模式 | n | 归档字节 | `pack` 中位 s [逐次] |
  | --- | --- | ---: | ---: | --- |
  | 随机不可压 | 改造前 `--codec xz max` | 1 | 8,397,983 | 3.391 |
  | 同上 | 新 `--codec xz max` | 3 | 8,397,983 | **0.095** [0.127, 0.093, 0.095] |
  | 同上 | 新 `--codec xz balanced` / `fast` | 2 / 2 | 8,397,983 / 8,397,983 | 0.091 [0.090, 0.092] / 0.104 [0.091, 0.118] |
  | 同上 | `--codec store` | 3 | 8,397,983 | 0.090 [0.090, 0.091, 0.088] |
  | Rust 源码切片 | 改造前 `--codec xz max` | 3 | 308,431 | 2.441 [2.441, 2.435, 2.469] |
  | 同上 | 新 `--codec xz max` | 3 | 308,431 | 2.466 [2.466, 2.517, 2.430] |

  读表要点：随机 8 MiB 此前整帧跑 XZ 约 3.39 s 且归档略大于 STORE；新逻辑三档都直接落 STORE，归档与 `--codec store` 完全等长（8,397,983 B，不再有 XZ 流头/尾/填充膨胀），耗时 0.09–0.10 s，与直接 STORE 的 0.090 s 同级，相对改造前约 35×；可压 Rust 源码仍保留完整 XZ，归档长度与改造前相同、耗时差在噪声内（预检只读前 64 KiB 并做一次小样本 XZ）。新归档 `pakt verify` 与 `pakt extract` 后源/解包 SHA-256 一致。
- **验证（精简）**：新增单元 `archive::tests::xz_noncompete_store_probe_and_fallback_rules` 与公开 API 测试 `s2_public_api::xz_incompressible_frames_fall_back_to_store_through_public_options`，并复跑 `archive::tests::paktlz_noncompete_store_probe_and_fallback_rules`、`archive::tests::compete_sample_fast_exit_and_compressible_competition`、`s2_public_api::xz_profiles_pack_roundtrip_through_public_options`、`cli::cli_codec_store_zstd_xz_roundtrip_and_argument_errors`，全过；Windows 上通过 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo build --release -p pakt-cli -p pakt-conformance --locked --offline` 与 `pakt-vectors check vectors/v0`–`v9`（全过）；`vectors/`、`Cargo.lock` 零改动。按控制测试时长要求，本轮未重跑 workspace 全量测试、WSL、rustdoc、MSRV、独立 Python 与 fuzz；已同步 README、开发指南 v1.16、M3 勘误 E-M3-01.2.3、预览报告、CLI USAGE/rustdoc 与本文件，并本地提交到 `experiment/xz-tuning`，未推送/未发版。

## XZ 编码档位抽离与 `--xz-profile` 实验入口（2026-12-26，本地实验分支）

- **背景与范围**：上一轮剖析确认 `0x11 XZ-PASSTHRU` 当前硬编码为 XZ preset 6（Normal + BT4）、单线程，慢主要来自编码器搜索策略而非 Pakt 容器。本轮在本地分支 `experiment/xz-tuning` 落“系统化改造”第一步：把 XZ 编码档位从函数内常量抽成可配置策略，但**不改变默认行为、不换依赖、不 fork/重写编码器、不启用多线程**。
- **实现改动**：
  - `pakt-engine` 根导出新增 `XzProfile`：`Max`（默认 → preset 6，历史逐字节输出不变）、`Balanced`（preset 3）、`Fast`（preset 1）；提供 `parse_cli`/`as_str`/`preset`。`codec.rs` 的 `encode_xz_with_dict_profile` 统一构造 `XzOptions`（单 Block、CRC64、清空 filters、按帧/样本字典），非 XZ codec 不受影响；纯编码器公开辅助函数保持 `XzProfile::Max`。
  - `PackOptions` / 内部 `M1PackOptions` 新增 `xz_profile: XzProfile`（默认 `Max`），经 `pack_paths`、`PushArchiveWriter`、竞争样本/整帧编码和显式 XZ 路径传递；`PackOptions` 的脱敏 `Debug` 输出新增 `xz_profile`。
  - CLI `pakt pack` 新增 `--xz-profile <max|balanced|fast>`，只允许与 `--codec xz` 或 `--compete` 同用；非法值、重复、缺值、无关 codec 均返回 `E_ARG`；`pakt pack --help` USAGE 同步。
- **不变与兼容边界**：所有档位仍写标准单 Block、单 LZMA2、CRC64、无尾部填充的 `.xz` 载荷，`0x11` 帧头/`codec_params`/字典与预算规则/读取端校验均不变；旧归档可读，旧读取端可读新档位归档（标准 XZ 解码）。不新增 codec ID、不改 PZL1 位流、加密、FEC、清单、结构或 `vectors/v0..v9`。默认 `Max` 与既有输出逐字节一致；`--compete` 默认仍是 `Max`，未默认切档；本轮未实现显式 XZ 的不可压样本 STORE 回退，留作后续独立改动。
- **A/B 实测摘要**（本机 Windows i5-10400，release 新 CLI，`--plaintext --no-progress` 子进程墙钟；每档预热 1 次后连续 3 次取中位，8 MiB 随机为每档单次；合成语料仅作档位筛查，**真实 108 文件媒体语料未复测**）：

  | 语料 / 模式 | `max`（preset 6） | `balanced`（preset 3） | `fast`（preset 1） |
  | --- | --- | --- | --- |
  | 16 MiB 源码切片，显式 `--codec xz` | 4.862 s / 595,151 B | 0.567 s / 677,071 B（+13.8%） | 0.389 s / 726,223 B（+22.0%） |
  | 16 MiB 源码切片，`--compete --xz-profile` | 5.235 s / 1,185,071 B | 0.973 s / 1,348,911 B（+13.8%） | 0.683 s / 1,447,215 B（+22.1%） |
  | 8 MiB 日志语料，显式 `--codec xz` | 5.429 s / 345,295 B | 0.671 s / 615,631 B（+78.3%） | 0.317 s / 623,823 B（+80.7%） |
  | 8 MiB 随机数据，显式 `--codec xz` | 3.382 s / 8,397,983 B | 3.400 s / 8,397,983 B | 3.369 s / 8,397,983 B |

  读表要点：可压文本上 preset 3 约 5–9 倍加速，但日志这类高重复语料体积代价可到 +78%，因此不把竞争默认切到快档；随机数据三档耗时与体积几乎相同且相对原始 8,388,608 B 有容器/流开销，再次证明调参不能解决视频/图片/随机等不可压输入，后续仍需靠样本 STORE 快速退出。`--compete` 源码组归档体积包含 4 MiB 帧与竞争帧头开销，均高于显式 XZ 的对应档位但差异比例一致。**注：本小节是第一步当时口径（`Balanced=preset 3`）；同日第三步已将 `Balanced` 重定义为 Normal+HC4 `nice_len=32` 中间档，当前档位语义以顶部小节与开发指南 #19 为准。**
- **验证（精简）**：Windows 上 `cargo fmt --all -- --check`、`cargo check --workspace --all-targets --locked --offline`、定向测试（`codec::tests::xz_profiles_roundtrip_and_default_keeps_legacy_bytes`、`s2_public_api::xz_profiles_pack_roundtrip_through_public_options`、`cli::cli_codec_store_zstd_xz_roundtrip_and_argument_errors`）、release `pakt-cli`/`pakt-conformance` 构建、`pakt-vectors check vectors/v0`–`v9` 全过；两个 fast 归档 `pakt verify` 通过。按控制测试时长要求，本轮**未重跑** workspace 全量测试、`clippy -D warnings`、WSL、rustdoc、MSRV、独立 Python 向量脚本与 fuzz；已本地提交到 `experiment/xz-tuning`，未推送/未发版。

## `--compete` 竞争编码统一 4 MiB 帧与 64 KiB 样本 STORE 快速退出（2026-12-26，本地开发）

- **问题背景**：旧 `--compete` 的帧上限为 8 MiB，而 PaktLZ FAST 契约限定整帧至多 4 MiB，导致 8 MiB 整帧里的 PaktLZ 候选被直接跳过，实际只有 STORE、Zstd（level 3）与 XZ（preset 6、8 MiB 字典、纯 Rust `lzma_rust2`）参与；并且 64 KiB 样本阶段即使已经看出所有非 STORE 候选都压不过 STORE，旧流程仍会对整帧运行 Zstd/XZ。对已编码的 H.264/HEVC 视频与 JPEG 这类高熵数据，整帧 XZ 代价最大：3 个视频小样（233,837,681 B ≈ 0.218 GiB）5 轮中位 `--compete` 为 92.53 s，而新逻辑非竞争 PaktLZ 为 1.57 s、直接 `--codec store` 为 1.00 s，竞争仅比旧 PaktLZ 多省约 0.61 MiB 却慢约 29 倍。这不算实现违反冻结契约的 bug，但属于竞争策略的设计遗留/体验缺陷。
- **方案选择（改竞争策略，不扩展 PaktLZ 到 8 MiB）**：将竞争归档有效帧上限收敛为 4 MiB，使 PaktLZ FAST 在每帧都成为合法候选；不扩展 PaktLZ FAST 到 8 MiB，因为 `E-M2-02` 已冻结 PZL1 FAST 单帧 1..=4 MiB 且编码器对 >4 MiB 硬拒绝，扩展会触及冻结契约、独立实现假设及编码器 hash 表内存（8 MiB 原始帧约为 4 MiB 帧两倍表内存）。改竞争帧上限不动线格式、编码器位流或读取端，旧读取端也能按超块 `max_frame_raw` 正常读取新的 4 MiB 竞争归档。
- **实现改动**：
  - `archive.rs` 的 `M1PackOptions::with_effective_frame_cap`（原 `with_hc_frame_cap` 扩展）对 `compete == true` 将 `max_frame_raw` 收敛为 `min(调用方上限, M2_FAST_MAX_FRAME_RAW)`（4 MiB）；`pack.rs` / `push.rs` 在 `compete` 或 `PaktLz`/`Zstd` 时显式设 4 MiB；`stream.rs` 与内存构建器走同一收敛函数。原有调用方 ≤8 MiB 与 24 MiB 预算校验保留。
  - `encode_data_frame` 竞争分支：对 `raw.len() > 64 KiB` 的帧，先编码各非 STORE 候选（含空过滤链与显式 `filters`，字典只给匹配 codec）的 64 KiB 样本帧并与无过滤 STORE 样帧比较完整帧字节长度（含帧头）；若所有非 STORE 候选都 **`>= STORE` 样帧长度**（没有任何候选严格更小，平局归 STORE），候选集直接收为 `[store]`，只对完整 `raw` 生成标准 STORE 帧并走原有预算检查/解码复验，不再整帧编码 PaktLZ/Zstd/XZ。若有候选样本严格胜出，仍按原规则取样本排名前两的非 STORE 候选 + STORE 做整帧对比与复验。样本编码错误按原错误上报，不吞成 STORE。
  - 样本探测阶段 XZ 使用按样本长度计算的 64 KiB 字典（传 `max_frame_raw = 65,536` 给样帧编码），避免为每帧探测分配 4 MiB 整帧字典；样本帧不写入归档，不影响最终归档帧参数。`raw.len() <= 64 KiB` 的帧仍全候选实测；`raw.len() > 4 MiB` 的 PaktLZ skip 守卫保留作低层兜底，正常竞争路径已不会产生 >4 MiB 帧。
- **明确边界与不变承诺**：非竞争路径（含同日的非竞争 PaktLZ 64 KiB 预检/整帧 STORE 回退）完全不变；`paktlz::encode_fast*`、`encode_frame_body*`、`encode_m1_frame*` 纯编码器函数、`pakt bench codec`、编码器 Oracle、PZL1 位流与 `vectors/v0..v9` 不变（无冻结向量依赖 `--compete`）；`META.tier_id=2`、候选集合、各帧 `codec_id`/`codec_params`/过滤链记录、`--dict auto` 归属、固实组、FEC、签名与加密容器布局不变；`PackOptions`/`M1PackOptions` 字段、公开函数签名、22 个冻结错误码与 `Cargo.lock` 不变。旧版 8 MiB 竞争归档仍可读，旧版读取端也能读取新版 4 MiB 竞争归档。**有意代价**：`tier_id=2` 竞争归档相对旧版布局/字节改变（同输入同 META/固定随机源下仍确定性可复现，但不再与旧版逐字节相同）；可压语料上 XZ 单帧上下文/字典范围由 8 MiB 降到 4 MiB；4 MiB 粒度使容器砖数略增。
- **测试覆盖**：新增 3 个测试函数并扩充 2 个既有 CLI 测试——`archive::tests::compete_sample_fast_exit_and_compressible_competition`（512 KiB PRNG 随机数据在显式 `delta` 过滤链下直接落标准无过滤 STORE 帧；860 KB 重复文本仍正常竞争选出压缩候选并可往返；32 KiB 小帧仍往返）、`s2_public_api::compete_pack_records_4_mib_frame_limit`（`pack_paths` + `inspect_archive_source` 校验 `max_frame_raw == 4 MiB`、逻辑字节与 verify）、`s4_public_api::push_compete_uses_4_mib_frame_limit`（`PushArchiveWriter` 流式同样 4 MiB 且 `ArchiveReader` 提取一致）、既有 CLI `cli_compete_with_shared_dictionary_roundtrip` 追加 `pakt inspect --all-fields` 中 `max_frame_raw: 4194304` 断言，以及既有 `cli_pack_defaults_to_paktlz_fast_and_preserves_overrides` 的竞争超块断言由旧 8 MiB 更新为 4 MiB。精确规范见 [M3 勘误](docs/Pakt-M3-勘误-v0.3.md) E-M3-01.2.2 与 [M2 勘误](docs/Pakt-M2-勘误-v0.2.md) E-M2-04.1 追加条目。
- **A/B 实测摘要**（Windows 本机 Intel Core i5-10400、15.8 GiB 内存、NVMe C:（NTFS）release 构建，`--plaintext` 排除口令 KDF 干扰，`pack` 子进程墙钟，先做一次预热后连续 5 次取中位；热缓存；合成数据仅验证快速退出路径与量级，**真实 108 文件 / 8.82 GiB 语料本轮未复测**）：

  | 64 MiB 合成语料 | 模式 | n | 归档字节 | `pack` 中位 s [逐次] |
  | --- | --- | ---: | ---: | --- |
  | 随机不可压（`RandomNumberGenerator` 填充） | `--compete` | 5 | 67,180,399 | **0.530** [0.507, 0.530, 0.545, 0.509, 0.539] |
  | 同上 | `--codec store` | 5 | 67,147,247 | 0.335 [0.311, 0.335, 0.349, 0.351, 0.328] |
  | 重复日志行文本 | `--compete` | 5 | 13,519 | **0.412** [0.401, 0.418, 0.413, 0.412, 0.409] |
  | 同上 | `--codec store` | 5 | 5,383,327 | 0.073 [0.088, 0.075, 0.073, 0.073, 0.071] |

  读表要点：随机数据 `--compete` 中位 0.530 s 相对 `--codec store` 的 0.335 s 多约 0.20 s（约 1.6×，主要是 16 个 4 MiB 帧各跑一次 64 KiB 样本探测，其中 XZ 样本占大头；已通过样本级 64 KiB 字典裁剪降低部分成本），不再出现旧版对每帧整帧运行 8 MiB 字典 XZ 的小时级耗时；归档仅比纯 STORE 多 33,152 B（多出的砖对齐/目录固定开销）。可压文本仍正常竞争，`--compete` 归档 13,519 B 远小于 `--codec store` 的 5,383,327 B。最终实现随机 64 MiB 归档 `pakt verify` 通过，`pakt extract` 后源/解包 SHA-256 一致，`pakt inspect` 显示 `max_frame_raw: 4194304`、`total_bricks: 17`。旧 3 视频小样（约 223 MiB）`--compete` 5 轮中位 92.53 s 的对照见本文件前一条非竞争 PaktLZ 记录；本轮因原始小样文件已移除，未重新在真实视频上测新旧竞争耗时。
- **门禁验证（Windows 精简门禁，实测通过）**：按控制测试时长要求，本轮在 Windows（Rust 1.100.1 MSVC）执行并通过 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`（4.5 s）、`cargo test --workspace --locked --offline`（232.2 s，**405 passed / 0 failed**，较上轮 402 项新增 3 个测试函数；首次运行发现既有 `cli_pack_defaults_to_paktlz_fast_and_preserves_overrides` 仍断言旧 8 MiB 竞争帧，已更新为 4 MiB 后全过）、`cargo build --release --workspace --locked --offline`（70.1 s）与 `pakt-vectors check vectors/v0`–`v9`（4.5 s，全过）；`vectors/` 与 `Cargo.lock` 零改动。最终 release 二进制新打的 8 MiB 随机竞争归档 `verify`、`extract` 与 SHA-256 核对通过。本轮未重跑 WSL Linux 全量、rustdoc `-D warnings`、MSRV Rust 1.92.0、独立 Python 向量脚本与 fuzz（改动在跨平台共享路径，未新增 `cfg` 分支/公开 API/依赖）；远端 GitHub Actions 需推送后另行确认。

## 非竞争 PaktLZ 自动 STORE 预检与整帧回退（2026-12-26，本地开发）

- **问题背景**：实测 108 个已编码媒体文件（43 个 H.264 MP4、4 个 HEVC MOV、61 张 JPEG，共 9,470,572,257 B ≈ 8.82 GiB）用普通 `pack`（默认 PaktLZ FAST）打包，归档体积只比输入小约 0.63%，却远比直接 `--codec store` 慢。原因是 H.264/HEVC 视频码流与 JPEG 本身已高度压缩，PaktLZ 在不可压帧上既产生少量 PZL1 表头/编码开销导致体积微胀，又白白消耗整帧匹配与 rANS 编码及后续解码时间。
- **改动内容（只动归档数据帧层 `encode_data_frame` 的非竞争 PaktLZ 分支）**：当 `!options.compete && codec == PaktLz && raw.len() > 65,536` 时：先用前 64 KiB（同样应用 `filters` 与 `dict`）做 PaktLZ 预检，样本压缩体不小于 64 KiB 则直接写 STORE 帧、跳过整帧 PaktLZ 编码；预检通过的，完整 PaktLZ 帧**严格小于**完整 STORE 帧才保留 PaktLZ，平局归 STORE。回退帧为标准 STORE 帧（`codec_id=0x00`、空过滤链、`dict_ref=0`），因此 STORE 回退帧字节与直接 STORE 编码完全相同。
- **明确边界与不变承诺**：`raw.len() <= 65,536` 小数据帧逐字节保持原 PaktLZ 编码（因此含小固实帧的冻结向量 `vectors/v3/V3.02` 等 `vectors/v0..v9` 全部无需修改、逐字节重生成一致）；库默认 `PackOptions` 仍为 `Codec::Store`；显式 `--codec store/zstd/xz`、`--compete`、`PaktLzHc`、纯编码器 `paktlz::encode_fast*` 与 `pakt bench codec`（编码器 Oracle 字节不变）均不变。`META.tier_id` 保持策略标签 `1`，读取端按每帧帧头 `codec_id` 分派，新旧版本双向读写兼容；CLI 默认 `pack` 与显式 `--codec paktlz` 产出一致；相同输入与相同 META（含创建时间戳）下归档逐字节可复现（CLI 每次独立运行写入新的创建时间戳，外层整档 SHA-256 随之不同，但数据帧编码序列确定一致）。公开 API 选项结构体不新增字段、无新 CLI 参数、无新第三方 crate、`Cargo.toml`/`Cargo.lock` 不变。
- **容器开销说明**：PaktLZ 模式 `max_frame_raw` 仍为 4 MiB（STORE 为 8 MiB），因此即使全部数据帧回退为 STORE，非竞争 PaktLZ 归档也会因砖数约为纯 STORE 两倍、多出少量砖头与 4096 B 对齐填充而比纯 `--codec store` 归档大万分之几（帧体零膨胀）；追求纯 STORE 最小容器开销可显式 `--codec store`。
- **口径与文档同步**：`pakt --help` / `pakt pack` USAGE 与 rustdoc（`M1Codec::PaktLz`、`PackOptions::codec`）、README、`docs/pakt-engine-开发指南-v1.md`（v1.13）、`docs/Pakt-M2-勘误-v0.2.md`（E-M2-11 补充）、`docs/Pakt-M3-勘误-v0.3.md`（新增 E-M3-01.2.1）、`docs/预览版功能与风险报告-v1.md` 已同步；精确规范见 E-M3-01.2.1。预检的 64 KiB 判据（不另设百分比阈值）来自真实视频内部样本与不同熵临界数据标定：纯随机与 HEVC 内部样本 100% 直接跳过完整编码，代码/日志/JSON/PE 与有真实约 3% 收益的临界文本 100% 放行到完整编码（其中临界文本再由第 2 步整帧比较决定是否保留 PaktLZ）。
- **A/B 实测摘要**（本机 Intel Core i5-10400、15.8 GiB 内存、NVMe C:（NTFS）release 构建，`--plaintext` 排除口令 KDF 干扰，`pack` 子进程墙钟中位数；非竞争各模式按 A/B/C 轮转交错，`pack` 次数 `n` 逐组标明（3 个小视频小样、纯代码与混合语料为 n=5，9 视频子集与 108 文件混排组为控制单次基准时长采用 n=3 轮转交错中位）；原始逐次记录与二进制 SHA-256 保存在本地内部基准目录，不随公开仓库提交）：

  | 语料（输入字节） | 模式 | n | 归档中位字节（相对输入） | `pack` 中位 s [最小–最大] | 相对旧 PaktLZ |
  | --- | --- | ---: | --- | ---: | --- |
  | 108 个媒体混排（43 H.264 MP4 + 4 HEVC MOV + 61 JPEG，共 9,470,572,257 B ≈ 8.820 GiB） | 旧 PaktLZ | 3 | 9,410,544,127（0.99366×） | 124.54 [122.56–126.53] | 基线 |
  | 同上 | **新 PaktLZ** | 3 | **9,468,314,111（0.99976×）** | **39.15 [38.89–42.10]** | **提速 3.18×**；体积 +55.09 MiB（相对旧归档 +0.61%） |
  | 同上 | `--codec store` | 3 | 9,475,251,311（1.00049×） | 37.71 [37.67–40.32] | — |
  | 9 个视频子集（1,658,489,689 B ≈ 1.545 GiB） | 旧 PaktLZ | 3 | 1,658,887,999（1.00024×） | 21.13 [20.96–21.15] | 基线 |
  | 同上 | **新 PaktLZ** | 3 | **1,658,781,503（1.00018×）** | **7.33 [7.26–7.34]** | **提速 2.88×，体积还小 0.10 MiB** |
  | 同上 | `--codec store` | 3 | 1,659,312,719（1.00050×） | 6.31 [6.23–6.33] | — |
  | 3 个小视频小样（233,837,681 B ≈ 0.218 GiB） | 旧 PaktLZ | 5 | 231,366,431（0.98943×） | 3.24 [3.20–3.31] | 基线 |
  | 同上 | **新 PaktLZ** | 5 | **233,008,927（0.99646×）** | **1.57 [1.52–1.58]** | **提速 2.06×**；体积 +1.57 MiB（+0.71%） |
  | 同上 | `--codec store` / `--compete`（基线二进制参考） | 5 / 5 | 233,957,855（1.00051×） / 230,726,111（0.98669×） | 1.00 [0.98–1.06] / 92.53 [91.73–93.39] | `--compete` 比旧 PaktLZ 仅多省 0.61 MiB，却慢约 29 倍、比新 PaktLZ 慢约 59 倍 |
  | 纯 Rust 源码切片（60×4 MiB = 251,658,240 B） | 旧 / 新 PaktLZ | 5 / 5 | **21,147,567 / 21,147,567（0.08403×，完全相等）** | 6.41 [6.34–6.58] / 6.59 [6.55–6.73]（最终代码三方轮次，见下方注） | 编码逐字节不变；`pack` 仅多 64 KiB 采样预检约 +0.18 s |
  | 代码+PE 动态库+视频混合（562,826,137 B ≈ 0.524 GiB） | 旧 / 新 PaktLZ | 5 / 5 | 299,724,367（0.53253×） / 301,366,863（0.53545×） | 21.56 [21.46–22.26] / 21.33 [21.24–21.57] | 区间重叠基本持平；比纯 STORE（563,114,383 B / 2.35 s）小约 46.5% |

  注：上表 `code-only`（纯 Rust 源码切片）一行更新为下方“STORE 候选零分配长度比较”三方拉丁方交错轮次的当前最终代码实测值（首个 STORE 回退版本在独立两轮制 A/B 中的 `pack` 中位曾为 6.42 s / 6.97 s，下文一并记录作前后对照）；其余行沿用首个 STORE 回退版本与基线的交错轮次，视频与压缩输出字节在后续长度比较优化中保持不变。

  读表要点（均为实测事实，不做夸大承诺）：
  - **视频打包提速显著且贴近直接存储**：108 个媒体混排组从 124.54 s 降到 39.15 s（单次省约 85.4 s，吞吐 72.5 → 230.7 MiB/s），仅比纯 STORE 的 37.71 s 慢约 3.8%；第 3 轮单轮整档 `verify` 参考耗时（n=1，读取端统一新版本二进制）由旧版 36.70 s 降到新版 22.17 s（纯 STORE 26.72 s），9 个视频子集组单轮 `verify` 由 6.45 s 降到 3.99 s。原因是新版 108 文件组 2,340 个数据帧里有 **2,264 帧直接写成 STORE**（覆盖 **97.9%** 原文，原文共 8,840.6 MiB），只剩 76 帧（191.2 MiB 原文）走 PaktLZ；9 个视频子集组 399 帧里 384 帧（96.5% 原文）走 STORE。
  - **消除体积膨胀的真实边界**：三组视频语料上**新 PaktLZ 归档都比纯 `--codec store` 更小**（保留的少量可压元数据帧省下的字节超过多出的砖/填充开销），相对原文件输入最大偏差仅 `+0.018%`（9 视频组 +291,814 B 纯容器填充），108 文件组和小样组甚至比原文件更小。代价是预检只看每帧前 64 KiB：前 64 KiB 像高熵码流、后半段略可压的少量帧被跳过完整 PaktLZ，因此小样组比旧 PaktLZ 大 1.57 MiB（+0.71%，小样组归档仍小于输入与 STORE）、108 文件混排组比旧 PaktLZ 大约 55.09 MiB（即旧版多花约 85 s 多压出的那部分尾部收益，但旧版相对输入也只省了 0.63%）。**对纯视频追求最小容器开销或最快打包，显式 `--codec store` 依然是直接选择**。
  - **可压数据零体积损失、仅有采样预检本身的小常数代价**：纯代码组 60 个数据帧 100% 保留 PaktLZ，新旧独立运行经独立 Python 按砖 AEAD 解密后，数据砖明文 SHA-256 与逐帧头参数/长度序列哈希**只有一个唯一值**（证明码流与帧头逐字节等于基线）。预检通过帧的长度比较采用零分配方式直接计算 STORE 精确帧长（见下节），不再每帧复制 4 MiB 构造 STORE 候选缓冲，因此纯代码 `pack` 相比无预检基线只多出 64 KiB 采样预检本身的时间（240 MiB 三方轮次中位 6.406 s vs 6.588 s，约 +0.18 s / +2.8%）。混合语料里代码与 DLL 占约 2/3 且正常保留 PaktLZ（92 帧 / 356.6 MiB 原文，另有 46 帧 / 180.2 MiB 视频落 STORE），所以总打包耗时基本持平（21.33 s vs 21.56 s，区间重叠），体积仍远小于纯 STORE。
  - **正确性核验**：所有计时运行产出的归档都通过 `pakt verify`；`new-paktlz` 在全部 5 个场景均做了完整 `extract` 并与源文件逐文件 SHA-256 比对一致（其中 108 文件组在第 3 轮把 8.82 GiB 全量解包核对 108/108 文件一致），`old-paktlz` 在前三个场景也做了同样核验；`--threads` 默认单线程口径。CLI 每次运行写入新的 `META.created_ns` 时间戳，因此整归档文件 SHA-256 每次不同属正常，编码确定性由上述解砖明文哈希与单元测试验证；页缓存因 15.8 GiB 内存容纳不下 8.82 GiB 全集而存在冷热混合，已用交错顺序抵消顺序漂移。

- **STORE 候选零分配长度比较优化（同日追加，当前最终代码）**：非竞争 PaktLZ 预检通过后，不再为每一帧构造并复制完整 STORE 候选帧缓冲，而是用栈上 32 字节缓冲编码 `FrameHeader::store(raw_len)` 得到精确 STORE 帧长（`encode_m1` 内部执行与真实编码一致的参数校验），与已编码 PaktLZ 帧长比较；平局归 STORE 与严格更小保留 PaktLZ 的规则不变，仅在 STORE 胜出时才生成 STORE 帧。单元测试覆盖 1 B 至 4 MiB 共 10 组边界长度的 `store_frame_encoded_len` 与真实 STORE 帧字节长度逐一相等，以及预检拦截与临界可压输入下与旧“构造候选比较”路径逐字节一致。
  - **三方 5 轮拉丁方轮转交错复测**（同机 release、`--plaintext`；old = 基线 `2738859`、prev = 首个 STORE 回退提交 `618b318`、new = 零分配长度比较版；每个模式在每轮位置轮换）：

    | 语料 | old `pack` 中位 s [区间] | prev（候选缓冲版）`pack` 中位 s [区间] | new（零分配长度比较）`pack` 中位 s [区间] | 归档字节（old / prev / new） |
    | --- | --- | --- | --- | --- |
    | 纯代码 240 MiB | 6.406 [6.335–6.584] | 7.004 [6.909–7.042] | **6.588 [6.546–6.728]** | 21,147,567 / 21,147,567 / 21,147,567（全同） |
    | 视频小样 223 MiB | 3.219 [3.159–3.242] | 1.577 [1.539–1.698] | **1.556 [1.536–1.601]** | 231,366,431 / 233,008,927 / 233,008,927 |

  - new 相比 prev 在纯代码上中位快 **0.416 s（约 5.9%）**，两者 min–max 区间完全不重叠（prev 最低 6.909 s > new 最高 6.728 s），消掉约七成候选缓冲常数开销；相对无预检基线 old 仅多 **0.182 s（+2.8%）**。视频小样 prev 与 new 区间重叠（纯实现优化不改变决策）。
  - 确定性与正确性：30/30 次归档 `verify` 通过；4 项完整解包（视频小样三方 + 纯代码 new）逐文件 SHA-256 一致；纯代码三方 15 次运行的独立 Python 解密数据砖明文 SHA-256、逐帧头序列 SHA-256 与归档字节数的唯一值个数均为 **1**，prev 与 new 在两个场景 5/5 轮的帧头序列哈希也完全一致。
- **门禁验证（按提交阶段如实记录）**：
  - **首个 STORE 回退提交（`618b318`）双平台全量门禁（当时源码实测）**：Windows（Rust 1.100.1 MSVC）与 WSL2 Ubuntu-26.04（Rust 1.100.1）的 `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked` 全部通过（`--list` 口径 Windows **401** 项、WSL **407** 项，较基线各新增 6 项，0 失败；两平台相差 6 项为既有 `cfg(unix)` 用例）；`RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --locked -p pakt-engine` 通过。`pakt-vectors check` 对 `vectors/v0`–`v9` 全部通过（`vectors/` 与 `Cargo.lock` 零改动，`paktlz_fast_encoder_output_is_byte_exact` 编码器 Oracle 字节不变）。干净 Python venv 下 10 个 `tools/verify_vectors*.py` 独立向量脚本、`--codec store` 归档的 `tools/verify_content_hash.py` 与 `tools/check_publish_metadata.py`（本地未提交工作区加 `--allow-dirty`）全部通过。WSL 下完整 CI smoke（CLI、外部 `pakt-engine-smoke` 消费端各 API smoke 与篡改负向、禁止依赖 `pakt-cli` 断言）以及 100,000 次 `fuzz-fec-table` / `fuzz-fec-repair` / `fuzz-rekey-history` 冒烟通过。MSRV Rust **1.92.0**：WSL `cargo +1.92.0 build --workspace --release --locked` 及 CI MSRV pack/verify/extract smoke 通过，Windows `cargo +1.92.0 check --workspace --all-targets --locked` 通过。新增 6 个测试函数覆盖内存构建器、`pack_paths`（含 `--dict auto` 混排）、流式 `PushArchiveWriter` 与 CLI 端到端，涵盖字典、固实组、FEC（含 PARITY 砖跳过）、口令加密、64 KiB 边界与双向兼容性。以上为 `618b318` 的本地门禁结果。
  - **零分配长度比较优化（最终提交源码）精简 Windows 门禁（实测通过）**：按精简测试时长要求，在本机热缓存上实测 `cargo fmt --all -- --check`（1.3 s）、`cargo clippy --workspace --all-targets --locked -- -D warnings`（9.3 s）、`cargo test --workspace --locked`（268.2 s，**402 passed / 0 failed**，含新增 1 个 `store_frame_encoded_len` 等价测试函数）、release `pakt-cli` + `pakt-conformance` 构建（65.7 s）与 `pakt-vectors check vectors/v0`–`v9`（9.9 s）全过，门禁合计约 5 分 55 秒；`Cargo.lock` 与 `vectors/` 零改动。本轮按控制测试时长要求**未重跑** WSL 全量测试、rustdoc `-D warnings`、MSRV、独立 Python 向量脚本与 fuzz（改动仅涉 `archive.rs` 纯跨平台算术/分支与单测，无 `cfg(unix/windows)` 差异、无新 API 或依赖）。以上均为本地门禁；远端 GitHub Actions 需推送后在干净环境中另行运行确认。


## 公开文档精简（2026-12-25）

- 公开仓库 `docs/` 仅保留对外核心文档：PAKT-1 格式规范、M1–M3 勘误、`pakt-engine` 开发指南、预览版功能与风险报告、路线图；内部过程文档（131 个文件，含实施与证据记录、工程质量标准、规划/进度/backlog、基准原始数据、fuzz/回归证据、里程碑冻结与签核记录等）已从当前公开版本移除，完整保留在 Git 历史提交中。
- 同步清理 README、开发指南、预览报告、路线图、格式勘误与本文件中指向已移除文档的链接；历史条目中的相关链接改为纯文本或保留原文描述。
- 代码、协议字节、向量、依赖、版本号、`v0.0.0-preview.2` tag/Release 与 crates.io 四个库 crate 均不变。

## 仓库开源（2026-12-25）

- **可见性**：`ashes68/pakt` 由私有仓库转为公开（开源）；`v0.0.0-preview.2` tag/Release、crates.io 四个库 crate 与当前代码不变。
- **许可**：参考实现、CLI、测试、工具与生成向量采用 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)，规范与项目文档采用 [CC BY 4.0](LICENSE-CC-BY-4.0)，归属声明见 [NOTICE](NOTICE)。
- **开源前检查**：按常见凭据模式扫描 HEAD 与历史未发现 token、私钥或云密钥内容；README、SECURITY、开发指南 v1.11、预览报告、路线图、backlog 与开发进度同步为公开仓库口径。
- **边界**：预览版未闭合项（`A5-WIN-STARTUP` 已知差异、10 GiB / 24h fuzz 等长期门禁、独立安全审计等）不因仓库公开视为通过，仍按[预览版功能与风险报告](docs/预览版功能与风险报告-v1.md)与[路线图](docs/路线图与预览版退出条件-v1.md)披露。

## v0.0.0-preview.2（2026-12-25，私有源码预览 + crates.io 四库）

- **版本与发布**：workspace 与六个内部包版本升至 `0.0.0-preview.2`（`Cargo.lock` 仅内部包版本同步，第三方锁定不变）；GitHub 创建 `v0.0.0-preview.2` 源码预览 tag/Release；四个库 crate `pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` 按顺序发布 `0.0.0-preview.2` 到 crates.io（同日早些时候已先行发布过 `0.0.0-preview.1`）。
- **本版包含**：自 `v0.0.0-preview.1` 以来的 pakt-engine API 化（S1 读侧、S2 写侧/提取、S3 签名/修复/换钥、API 补遗、S4 进度/取消与 push 写入器、CLI 进度条与取消）、PaktLZ FAST v2 / 三路复测、PaktLZ-HC 实验性边界、发布元数据与 crates.io 方案 A；各小节保留当天详细记录。
- **主页与安全文档**：README 主页文案按 `v0.0.0-preview.2` 与 crates.io 四库重写；SECURITY 报告范围更新为当前预览线 `v0.0.0-preview.2`。
- **验证**：Windows 395 项测试（`-- --list`），fmt/clippy/rustdoc/release/actionlint/发布预检通过；独立空目录消费者输出 `consumer-ok`、docs.rs 四 crate 构建成功；发布提交 `51b5410` 已推送，远端 CI run `51790736505` 六作业全绿。四个 `0.0.0-preview.2` 的 checksum、发布时间与验收细节见对外发布准备与证据记录 §6。

### crates.io 首次发布（0.0.0-preview.1）与对外发布准备（2026-12-25）

- **D-1 外部发布形态拍板为 crates.io 方案 A**：`pakt-spec` → `pakt-crypto` → `pakt-filters` → `pakt-engine` 四个库 crate 补齐 `description`/`documentation`/`keywords`/`categories`/`repository`/`readme` 元数据，内部依赖精确 pin `=0.0.0-preview.1` 并保留 workspace `path` 双写；每库附带字节一致的 `LICENSE-MIT`/`LICENSE-APACHE`/`NOTICE`；`pakt-cli`/`pakt-conformance`/`pakt-fuzz`/`pakt-engine-smoke` 显式 `publish = false`；`pakt-engine` 描述去掉 `(in progress)`。**2026-12-25 已按顺序发布 `0.0.0-preview.1` 到 crates.io**。
- **实际发布与验收**：四个 crate 均通过 `cargo publish --locked --registry crates-io -p <crate>` 完成打包 verify 并 `Published`（`pakt-spec` 23 文件 / 51.9 KiB 压缩、`pakt-crypto` 19 / 37.0 KiB、`pakt-filters` 9 / 12.6 KiB、`pakt-engine` 45 / 199.3 KiB）；crates.io API 可见四个版本；独立空目录消费者只依赖 `pakt-engine = "=0.0.0-preview.1"` 构建运行输出 `consumer-ok`；docs.rs 四个 crate 构建页均显示成功。
- 新增 `tools/check_publish_metadata.py` 与 CI "Publish metadata preflight (library crates)" 步骤：离线校验发布元数据、依赖精确版本、许可证副本，以及 `cargo package --list` 文件清单含 README/LICENSE 且不含 `vectors/`/`target/`。
- **PaktLZ-HC API 文档边界**：`Codec::PaktLzHc` 明确为实验性变体（CLI 隐藏、非默认、不推荐新归档、排除公开稳定性承诺）；`Codec::parse_cli("paktlz-hc")` 改为返回 `None`，与 CLI 隐藏口径一致；`from_codec_id(0x02)` 解码与库内显式打包能力保留，默认/竞速路径与归档字节不变。
- 文档同步：开发指南 v1.8 修复 §6.4 过期进度/取消表述与 §6.6 `Codec` 变体表、新增 §9 #14 与 §8 发布清单，v1.9 记录实际 crates.io 发布；参考方案、README、backlog、开发进度同步；新增 pakt-engine 对外发布准备与证据记录。Windows 395 / WSL 401 tests、fmt、clippy、rustdoc、actionlint 与发布预检通过；`50f2199`、`54b02dd` 已推送，CI run `51786499301` 六作业全绿。
- 修复远端 CI `actionlint` 的 ShellCheck SC2059：`Engine consumer smoke` 生成篡改字节改用常量格式 `printf '%b' "\0$octal"`（字节翻转语义不变）。

### PaktLZ / XZ 性能优化与三路 v2 基线复测（2026-12-24）

- PaktLZ FAST 复用 lazy 匹配、批量写入附加位并收紧 rANS 热循环；共享 PZL1 解码采用单符号直填、打包字面量查找表和紧凑序列表，保留所有终态、长度及预算校验。固定向量、编码 oracle 摘要、格式、依赖和公开接口不变。
- XZ 在 8 MiB 字典的首轮输出超过旧整砖预算门限后提前停止，按原规则回退 4 MiB 字典；最终 XZ 字节不变。Zstd 和 XZ 解码保留原实现。
- 以 `48e259e` 为基线：PaktLZ 4 MiB 帧的真实/日志/代码编码配对快 8.2%–12.7%，随机/混合慢 3.4%/3.7%，五份语料解码配对快 2.2%–12.0%；XZ 大帧回退编码耗时少 13.3%–49.6%。三路帧体字节不变，双向兼容通过。新增同条件帧及 CLI 配对实验、原始样本和语料生成工具。数据、复跑命令及平台边界见 PaktLZ v2 基线三种 codec 复测。

### PaktLZ FAST v2 编码器结构优化（2026-12-24，本地提交 `48e259e`）

- `pakt-engine::paktlz` FAST 编码器（`0x01`）做结构性解析与编码改造：哈希链 64 层但前 16 层发现 ≥16B 匹配即早停；哈希候选须比 rep 匹配长 1B 才替换（rep 优先）；最小匹配 5B；匹配起始处额外索引后续 24B（有界前缀索引，替代全量内部插入）；短匹配（<48B）1 步 lazy 增益 2B；长字面量跳过步长上限 256；rANS 频率除法改编译期倒数表（`ceil(2^48/d)`，`u128` 乘移，精确）；移除 C1 无用缓存预取与全部运行时实验开关。
- **位流格式与解码器未变**（PZL1/E-M2-11 冻结），旧解码器可解，`vectors/v0–v9` 与 `docs/spec-pakt-1.md` 未改，无新依赖、无 unsafe；`Cargo.toml`/`Cargo.lock` 未动。FAST 编码器输出字节允许变化，oracle 摘要更新为 `3fdf1938fa22ba8f03578c34d22d2b1dc3468b9bee540de4106939d10900abd6`（约 90 用例全部 round-trip 通过）。
- 实测（Windows，release `pakt bench codec` 3 次中位；D1C1 基线）：random 2083.8→158.0 ms（13.2×，dec 538 MB/s，体积 −0.21%）；logs 1297.2→459.0 ms（2.8×，dec 888 MB/s，−0.64%）；code 853.1→216.4 ms（3.9×，dec 1463 MB/s，−2.44%）；mixed 995.7→89.2 ms（11.2×，dec 990 MB/s，−0.21%）；真实语料 `m2-codec-v1`（13.65 MB，55 文件）1161.5→525.2 ms（2.2×，dec 571→546 MB/s，−4.4% 待复核，体积 5,662,132→5,659,913，−0.04%）。
- 验证与边界：`cargo fmt --all -- --check`、`pakt-engine` `paktlz` 22 单测、`paktlz_fast_oracle` 通过；本轮为收尾快速对比，**未做**正式 5 次同批 ABBA、全量 workspace 测试、WSL 复核、Rust/Python v0–v9 全量向量、smoke 与远端 CI；v2 随后落于本地 `48e259e`。详见 `docs/PaktLZ-FAST-v2优化实施与证据记录-v1.md`。

### CLI 进度条与 Ctrl+C 取消接入（2026-12-24，本地完成；未推送）

- `pakt` CLI 在 `pack`、`extract`、`verify`、`list`、`sign`、`rekey`、`repair` 上接入 S4 `*_with_control`：支持 `--progress` / `--no-progress`（重复或冲突报 `E_ARG` 退出 2），默认仅当 stderr 为 TTY 时自动绘制纯 ASCII 进度条（`\r` 原地刷新，100 ms 节流；管道下 `--progress` 以换行分隔快照、500 ms 节流）；进度只写 stderr，stdout 文案不变。`verify`/`list` 按砖数显示百分比（避免逻辑字节大于压缩归档字节），`list` 进度标签显示 `verify`（因其先做全档验证）。`inspect`/`keygen`/`sign-keygen`/`bench` 不接进度参数。
- 新增 `pakt_cli::cli::run_with_cancel(args, &CancelToken)` 与各命令 `run_with_cancel`；既有 `cli::run` / `cmd::*::run` 签名不变并委托新 `CancelToken`。
- 信号与取消：Unix 监听 `SIGINT`，Windows 同时监听 `SIGINT` 与 `SIGBREAK`（Ctrl+Break）。首次信号仅置位 `CancelToken` 由引擎在粗边界协作取消，输出 `pakt: cancelled`、退出 **130**（128+SIGINT 惯例；`pakt` CLI 的 `EngineError::Cancelled` 映射由上一轮暂定的 2 改为 130，22 个冻结错误码不变，`pakt-engine-smoke` 仍为 2）。第二次信号直接 `_exit(130)` 强制退出（绕过 Drop，可能遗留 `.pakt-tmp-*` 孤儿临时文件）。
- 取消清理语义沿用 engine：pack/sign/rekey 清理未发布临时文件且不创建目标，repair 在临时副本操作、取消不动原档，extract 保留已 rename 成员；Ctrl+C 不受 `--no-progress` 影响始终生效。零新增第三方依赖（`ctrlc` 镜像源 504 后改用 C 运行时 `signal`/`_exit`，unsafe 代码仅在 bin 目标专属 `src/signal_handler.rs`），`pakt-engine` 与 `pakt-cli` 库 `#![forbid(unsafe_code)]`、`Cargo.toml`/`Cargo.lock` 均未改。
- 测试与门禁：新增 `progress.rs` 5 单测、`error.rs` 1 单测、`signal_handler.rs` 2 单测与 `crates/pakt-cli/tests/progress_cancel.rs` 5 项集成测试（含 Unix `kill -INT` 与 Windows `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT)` 真实子进程取消与临时文件清理断言）。Windows **378 passed, 0 failed**、WSL **384 passed, 0 failed**；双端 fmt/clippy/release、Rust 与独立 Python v0–v9、release smoke、Windows `actionlint`（WSL 未装）、`cargo tree`、源约束扫描、`git diff --check` 通过；WSL `pty` 实测 TTY 默认 `
` 进度条渲染。
- 性能：CLI 非 TTY 默认路径交错 10 次中位 A/B（基线 `0ac41e9`，独立 target 目录并校验二进制身份）Windows pack/verify/extract 为 +0.38% / −0.71% / −1.43%，WSL 为 −0.55% / −0.64% / −2.01%，均无回退越线；`pakt-engine` 源码零改动。
- 文档与边界：开发指南升至 v1.5，新增 `docs/CLI进度条与取消接入实施与证据记录-v1.md` 并同步 README/参考方案/进度/backlog/计划。代码提交 `1654c60`。**未推送、无远端 CI**；第二次信号真实双信号进程测试与 Windows `CTRL_C_EVENT` 独立端到端测试未做（Windows 用同一 handler 的 `CTRL_BREAK_EVENT` 验证）；未重跑 deny/audit 与百万轮 fuzz；D-1 待拍板。

### pakt-engine S4 进度/取消与公开 push 流写入器（2026-12-24，本地完成；未推送）

- 新增公开 **push 式流写入器**：`PackEntry`（`path`/`kind`/`size`/`mode`/`mtime_ns`，`file`/`directory`/`with_mode`）与 `PushArchiveWriter<W: Write>`（`new`/`begin_file`/`push_chunk`/`end_file`/`push_file`/`input_bytes`/`emitted_brick_count`/`finish -> (W, PackSummary)`）。调用方预先声明按路径字节排序的清单，从任意 `Read` 或分块喂数据；拒绝空 entries、`Secret::Identity`、`dict_auto`（`E_ARG`），其余 `PackOptions` 能力（codec/compete/filters/FEC/内容哈希/名称策略/签名）沿用内部流式写入；sink 清理/原子发布由调用方负责，取消=停止 push 并丢弃 writer。
- 新增 **S4 进度与协作式取消**：`ProgressPhase`、`ProgressEvent`、`ProgressObserver`（`Fn` blanket impl）、`CancelToken`（粘性）、`OperationControl<'a>`（进度/取消均可选），以及新入口 `verify_archive_source_with_control`、`ArchiveReader::stream_file_with_control`、`extract_archive_with_control`、`pack_paths_with_control`、`sign_archive_with_control`、`rekey_archive_with_control`/`write_rekey_archive_with_control`、`repair_no_key_with_control`/`repair_keyed_with_control`。检查只在砖/stripe/条目/64 KiB 边界；取消返回新增 `EngineError::Cancelled`（`code() == None`、`is_cancelled()`，CLI 映射退出码 2），归档生成操作清理临时文件且不发布半成品；提取保留已 rename 成员并随 `ExtractFailure.report` 返回，stream_file 不回滚已写 `out`。既有函数签名保持，内部改调对应受控入口传 `OperationControl::default()`。
- 兼容与消费端：不新增/修改 22 个冻结 `ErrorCode`、不改规范/向量/`Cargo.toml`/`Cargo.lock`；更新 CLI/error、smoke、conformance `vectors_v9`、fuzz `fuzz_rekey_history` 的穷尽匹配。`pakt-engine-smoke` 新增 `--s4-ops INPUT_DIR WORK_DIR (--plaintext | --password PW)`（push 写入→受控 verify 进度→预取消返回 `Cancelled`），CI "Engine consumer smoke" 增加运行与 3 条 grep 断言。
- 测试与门禁：新增 `control.rs` 2 项单测与 `crates/pakt-engine/tests/s4_public_api.rs` 6 项仅根导出集成测试（push 多 entry/目录/短读/dict_auto 拒绝；verify 进度与预取消；stream/get extract 取消的部分输出与临时文件清理；pack 取消无目标；sign/rekey 取消不留目标；FEC 归档 repair 取消原档不变）。Windows **365 passed, 0 failed**、WSL Ubuntu-26.04 **371 passed, 0 failed**；双端 fmt/clippy `-D warnings`/release、Rust 与独立 Python v0–v9、`--s4-ops`/`--s3-ops` release smoke、Windows `actionlint`、`cargo tree`、源约束扫描、`git diff --check` 通过；WSL 未装 `actionlint`、未另跑 `cargo tree`。
- 同批 A/B（工具新增 `s4` phase，基线 `fbac484`，原始 JSON `docs/bench-results/pakt-engine/s4-ab-{windows,wsl}-20261224.json`）：Windows 中位 `--version` −0.66%、verify t1 −1.78%、verify t2 +1.23%、extract −6.78%、pack −0.32%；WSL 最大 +0.18%（`--version`），其余 −0.08%～−0.50%；两端无场景越线，归档均 5,674,287 B、跨版本 cross-verify rc=0、提取 SHA-256 一致。
- 文档与边界：开发指南升至 v1.4，新增 `docs/pakt-engine-S4与公开push写入器实施与证据记录-v1.md`，同步参考方案、README、进度、backlog 与实施计划 §6。CLI 尚未接进度条/取消；未推送、无远端 CI；未重跑 deny/audit 与百万轮 fuzz；D-1 发布形态仍待拍板。代码提交 `4261447`。

### pakt-engine API 化补遗：密钥与密钥文件（2026-12-24，本地完成；未推送）

- 查缺补漏审计 `pakt-cli` 全部源文件，确认剩余未 API 化的现有功能只有密钥生成/密钥文件写出（`keygen`/`sign-keygen`）与密钥文件加载；新增 `pakt-engine::keys` 并从 crate 根导出：`Identity`、`IdentityKeySummary { public_key }`、`keygen_identity`、`read_identity_key`、`SigningKeySummary { fingerprint }`、`keygen_signing_key`、`read_signing_key`。
- 语义：生成前检查全部输出路径（已存在/symlink/同路径 `E_ARG`，不覆盖）；私钥 `PAKTKEY1` 2448 B / `PAKSIGN1` 80 B 以独占 create-new + POSIX `0600` + `sync_all` 写出，可选侧文件 `0644`（公钥+换行 / 64 hex 指纹+换行），侧文件失败删除本次私钥；读取拒绝 symlink/非普通文件。摘要只含公钥/指纹，私钥缓冲 `Zeroizing`；不宣称 Windows ACL/KMS/跨文件事务。CLI `keygen`/`sign-keygen` 与 `cmd/mod.rs`/`pack`/`sign`/`rekey` 的密钥文件读取改调 engine，参数/stdout/stderr/退出码保持不变。
- 测试与 CI：新增 `crates/pakt-engine/tests/keys_public_api.rs`（Windows 4 项，Unix 另 1 项 symlink 用例）、`keys.rs` Unix 独占写单测 1 项（自 CLI 迁入）；`pakt-engine-smoke` 新增 `--key-ops INPUT_DIR WORK_DIR`（生成/加载密钥→收件人加密打包→身份解锁 verify→加载密钥签名→指纹验证），CI 增加运行与 5 条 grep 断言。`Cargo.toml`/`Cargo.lock` 无变化。
- 门禁：Windows **357 passed, 0 failed**、WSL Ubuntu-26.04 **363 passed, 0 failed**；双端 fmt/clippy `-D warnings`/release、Rust 与独立 Python v0–v9、`--key-ops` 与 `--s3-ops` release smoke、`cargo tree`（engine/smoke/fuzz 无 `pakt-cli`）、源约束扫描、`git diff --check` 通过；Windows `actionlint` 通过（WSL 未装）。未改归档热路径，不跑 A/B、不声明性能结论；不重跑 deny/audit/百万轮 fuzz。
- 文档与边界：开发指南升至 v1.3，新增 `docs/pakt-engine-API补遗实施与证据记录-v1.md`，同步参考方案、README、进度、backlog 与实施计划 §6。`bench`、`--trust`、口令文件/`PAKT_PASSWORD`、`--confirm` 安全闸有意留在 CLI；公开 push 式流写入器与 S4（进度/取消）仍未实现；未推送、无远端 CI；D-1 仍待拍板。代码提交 `151b90a`。

### pakt-engine S3 签名/修复/换钥与收回过渡缝（2026-12-24，本地完成；未推送）

- 新增签名写入公共 API：**`sign_archive`** / `SignOptions { read }` / `SignSummary { archive_len, key_fingerprint }`。先按 `ReadOptions` 完整验证输入，再复制并写入新 `SignatureBlock` 与双超块；同路径 `E_ARG`、目标已存在 `E_PATH`、re-sign 不改变归档长度；指纹不是信任判决。
- 新增原地 FEC 修复公共 API：**`repair_keyed`** / **`repair_no_key`** / `RepairOutcome { repaired, mode }` / `RepairMode { Keyed { verified }, NoKeyStructuralOnly }`。`repair` 从 `pakt-cli` 迁入 engine，`TempCopy` 复用 `host::TempGuard`/`create_temp_sibling`；保留 symlink 拒绝、Unix 权限保留、同目录临时副本、`sync_all`、原子 `rename`、失败原档不变与 keyed 修复后整档 verify。
- 新增换钥公共 API：**`rekey_archive`**（路径版，同目录临时文件 + `sync_all` + `hard_link` create-if-absent 无覆盖发布）与 **`write_rekey_archive`**（通用 `BrickSource` + `Write`），配套 `ShredOldSlots { Keep, Shred }`、`RekeyOptions { new_secret, signing_key, drop_signature, shred_old_slots }`、`RekeySummary { superblock, archive_len }`；`rekey` 从 `pakt-cli` 迁入 engine，host 迁入 `create_temp_sibling`/`write_new_no_replace_stream` 与 2 个无覆盖发布单测。
- 收回 S1 的 7 组 `#[doc(hidden)]` 过渡缝为 `pub(crate)`：`archive::{DEFAULT_ARGON2, secret_material, unlock_slots, SecretMaterial 字段}`、`signature::{seal_superblock, verify_signed_superblock}`、`stream::{RepairArchive, unlock_for_repair, verify_archive_source_with_options_unlocked}`、`source::is_source_io_error`；`EngineError::from(PaktError)` 改走 `from_source_pakt`，源 I/O 映射保持 CLI exit 2 无 `E_*`。`pakt-engine` 根导出新增 S3 全部选项/摘要类型与函数；`pakt-cli` 的 `sign`/`repair`/`rekey` 薄壳化，`fsutil.rs` 仅剩 `host` 兼容外壳，CLI 移除重复 `rekey`/`repair` 与 `testutil` re-export/dev-dependency。
- conformance/fuzz：`vectors_v8`、`vectors_v9`、`fuzz_rekey_history` 直接调用 engine API（`vectors_v9` 仅保留 `pakt_cli::cli::run` 做 missing-confirmation CLI 断言）；`pakt-fuzz` 移除 `pakt-cli` 依赖（`Cargo.lock` 仅此 1 行变化，无第三方依赖版本变化）。
- 测试与 CI：新增 `crates/pakt-engine/tests/s3_public_api.rs`（3 项只用根导出：签名/re-sign/错误、keyed+no-key 修复类型化结果、rekey/Shred/无覆盖与硬链接别名拒绝）与 `error.rs` 1 项 `From<PaktError>` 映射单测；`pakt-engine-smoke` 新增 `--s3-ops`（pack→sign→rekey→verify），CI "Engine consumer smoke" 增加运行与 `sign: ok `/`rekey: ok generation=2 `/`s3-verify: ok ` 断言。
- 门禁与性能：Windows **353 passed, 0 failed**（WSL **358 passed, 0 failed**），fmt/clippy `-D warnings`/release、Rust 与独立 Python v0–v9、双端 `--s3-ops` release smoke、Windows `actionlint`、`cargo tree`（engine/smoke/fuzz 均无 `pakt-cli`）、源约束扫描、`git diff --check` 均通过。同批 release A/B（`tools/bench_engine_s1_ab.py --phase s3`，基线 `03dbbe6`，原始 JSON `docs/bench-results/pakt-engine/s3-ab-{windows,wsl}-20261224.json`）：Windows 中位差 `--version` −0.21%、verify t1 +0.59%、verify t2 −7.16%、extract +3.77%、pack +0.44%；WSL `--version` +0.76%、verify t1 −1.35%、verify t2 +1.15%、extract −2.48%、pack +0.36%；无场景达到越线阈值（耗时 +5%/吞吐 −5%/体积 +3%），归档均 5,674,287 B、提取 SHA-256 `e44395c1…67bb92`、双向 cross-verify rc=0。
- 文档与边界：更新 [`pakt-engine 开发指南`](docs/pakt-engine-开发指南-v1.md) 至 v1.2（S3 API/语义/错误/过渡缝收回/债务/门禁）、`参考方案` 状态，新增 `docs/pakt-engine-S3实施与证据记录-v1.md`，同步 README、进度、backlog、实施计划 §6；公开 push 式流写入器与 S4 进度/取消未实现；未推送、无远端 CI；D-1 仍待拍板。CLI 边缘顺序差异（rekey shred 警告时机、输出已存在检查晚于凭据读取）见 S3 记录 §7。

### pakt-engine S2 写侧/目录提取与 host（2026-12-24，本地完成；未推送）

- 新增统一 **`EngineError::{Pakt, Io, Arg}`**：`Pakt` 透传 22 个冻结 `ErrorCode` 的 `PaktError`，`Io { context, source }` 区分宿主 I/O，`Arg(String)` 表示调用参数/前置条件错误；不新增或修改错误码。`pakt-cli::error` 增加 `From<EngineError> for CliError` 保持既有退出码映射。
- 新增 **`pakt-engine::host`**：时间/权限映射（`system_time_to_ns`/`now_ns`/`ns_to_system_time`、Unix/Windows mode 映射）、`random_bytes`（CSPRNG）、`TempGuard`、`AtomicFile` 与 `write_new_atomic*`（同目录 `.pakt-tmp-{pid}-{hex16}` 临时文件、不覆盖、mtime 尽力回填→`sync_all`→原子 `rename`）；不读环境变量、不打印、`#![forbid(unsafe_code)]`。`pakt-cli/src/fsutil.rs` 改为 `host` 兼容外壳，保留 `rekey` 无覆盖发布辅助。
- 新增写侧公共 API：**`pack_paths`**、`PackOptions`（库默认 `Store`；`compete`/`content_hash`/`filters`/`dict_auto`/`isolate`/`fec`/`name_policy`/`signing_key`）、`PackSummary`；CLI `pack` 迁入的遍历/排序/NFC、`dict auto` 训练与回退、FEC/签名、流式写入与原子输出均由引擎执行，CLI 只保留参数、默认 codec 策略（无 `--compete` 时 PaktLZ FAST）、fallback 打印与结果输出。
- 新增提取公共 API：**`extract_archive`**、`ExtractOptions`、`ExtractReport`、`ExtractedEntry`/`ExtractedKind`、`ExtractWarning`/`ExtractWarningKind`、`ExtractFailure`；全量先整档 `verify` 再触碰目标、选定成员局部校验、安全路径 join、Windows loose 大小写/NFC/祖先碰撞检查、默认不覆盖、同目录临时文件+原子 `rename`、文件/目录 mtime/mode 逐项告警、目录元数据深度逆序回填；CLI `extract` 只保留参数解析、报告打印/告警兼容映射（继续输出历史文案与历史目标路径）与退出码映射。
- 根导出新增 S2 公共面：`EngineError`、`Codec`（`M1Codec` 别名）、`FecParams`/`FEC_DEFAULT_K`/`FEC_DEFAULT_R`、`pack_paths`/`PackOptions`/`PackSummary`、`SigningKeyPair`/`FilterSpec`/`NAME_POLICY_LOOSE`/`NAME_POLICY_PORTABLE`、`extract_archive`/`ExtractOptions`/`ExtractReport`/`ExtractedEntry`/`ExtractedKind`/`ExtractWarning`/`ExtractWarningKind`/`ExtractFailure`；`pakt-engine` 仍不依赖 `pakt-cli`。
- 测试与 CI：新增 `crates/pakt-engine/tests/s2_public_api.rs`（6 项只用根导出）与 host/error/extract/pack 单测（共 12 项）；CLI 新增告警兼容单测 1 项；`pakt-engine-smoke` 新增 `--roundtrip`（打包→整档校验→提取→字节比对），CI "Engine consumer smoke" 增加 roundtrip 运行与 4 条断言。
- 门禁与性能：Windows **349 passed, 0 failed**（WSL **354 passed, 0 failed**），fmt/clippy `-D warnings`/release、Rust 与独立 Python v0–v9、release smoke 正向/单成员/中点篡改 → `E_BRICK_AUTH`、`actionlint`、`cargo tree` 无 `pakt-cli`、`git diff --check` 均通过。同批 release A/B（`tools/bench_engine_s1_ab.py --phase s2`，Windows + WSL，原始 JSON `docs/bench-results/pakt-engine/s2-ab-{windows,wsl}-20261224.json`）：`--version`、verify t1/t2、10 GiB STORE 单成员提取 t2、默认 PaktLZ FAST pack 中位差两端均在 ±1.4% 内，无稳定越线、无需 `#[inline]`/回退；归档字节 5,674,287 B 与提取产物 SHA-256 `e44395c1…67bb92` 双版本一致、双向 cross-verify rc=0。
- 文档与边界：更新 [`pakt-engine 开发指南`](docs/pakt-engine-开发指南-v1.md) 至 S2 状态，新增 `docs/pakt-engine-S2实施与证据记录-v1.md`，同步 README、进度、backlog、实施计划 §6 与参考方案状态；不改规范/向量/22 错误码/第三方依赖（`Cargo.lock` 无变化）；CLI 参数/默认 codec/stdout/退出码/归档字节保持不变；签名/repair/rekey（S3）与进度/取消（S4）未开工；未本地推送，无远端 CI run，D-1 仍待拍板。

### pakt-engine S1 读侧库化（2026-12-24，本地完成；已本地提交，未推送）

- 新增 workspace crate **`pakt-engine`**：原 `pakt-cli` 的 10 个内核文件（`archive`/`codec`/`fec_writer`/`hexutil`/`layout`/`paktlz`/`pipeline`/`signature`/`source`/`stream`，约 1.41 万行）与 `testutil`、`xz_dict_probe` 示例经 `git mv` 迁入；`#![forbid(unsafe_code)]`，依赖沿用精确 pin。crate 根 re-export **v0 读侧承诺面**：`Secret`、`InspectInfo`、`ReadOptions`/`DEFAULT_READ_THREADS`/`DESKTOP_READ_WINDOW_BUDGET_KIB`、`PaktError`/`ErrorCode`/`StreamError`、`BrickSource`/`MemorySource`/`FileSource`、`inspect_archive_source`、`verify_archive_source_with_options`/`verify_archive_source_full`、`ArchiveReader`/`ManifestFileMeta`、`VerifiedSummary`/`VerifiedSummaryEntry`。
- `pakt-cli` 薄壳化：只保留 `cli/cmd/error/fsutil/paths/rekey/repair`，`lib.rs` 以 `pub use pakt_engine::{...}` 保留 `pakt_cli::archive` 等旧路径；`open_archive_source` 移到 `paths.rs`、`From<StreamError> for CliError` 回到 `error.rs`；`pakt-conformance` 与 `pakt-fuzz` 改为依赖 `pakt-engine`（仅 `cli::run`/`repair`/`rekey` 保留 `pakt-cli`）。7 组 `#[doc(hidden)] pub` 过渡缝供 `rekey`/`repair`/`sign` 使用，S3 收回。
- 新增独立消费端 **`crates/pakt-engine-smoke`**（`publish = false`，`Cargo.toml` 只依赖 `pakt-engine`）与公共面集成测试 `crates/pakt-engine/tests/v0_public_api.rs`（3 项）；CI 新增 **"Engine consumer smoke (pakt-engine only, no pakt-cli)"** 步骤：正向 inspect/verify/open/list/extract + 字节比对、中点字节篡改 → `E_BRICK_AUTH`、`cargo tree` 两 crate 均不含 `pakt-cli`。
- 新增面向外部开发者与维护者的 **[`docs/pakt-engine-开发指南-v1.md`](docs/pakt-engine-开发指南-v1.md)**（v0 API 参考、安全四态、错误模型与 22 码、`ReadOptions`/预算、CLI 对应、D-1 发布形态、已知债务、增量扩展 checklist 与迁移纪律、测试门禁）与 `docs/pakt-engine-S1实施与证据记录-v1.md`；README、backlog、实施计划 §6 与参考方案状态同步。
- 兼容与边界：不改 `docs/spec-pakt-1.md`、`vectors/v0..v9`、22 个错误码、CLI 参数/默认 codec/输出/退出码与第三方依赖版本（`Cargo.lock` 仅内部包条目/依赖关系变化）；`FileSource` I/O 伪装 `E_TRUNCATED` 等已知债务保留到 S2/S3；写侧/提取/签名/repair/rekey 未进 v0 承诺；不做 C ABI/FFI、进度/取消、CLI `--json`；D-1（crates.io / git tag / path）待拍板，当前为本地 path 原型。
- 门禁与性能：Windows **332 tests**（基线 329 + 3）、WSL Ubuntu-26.04 **337 tests**（基线 334 + 3）全部通过，fmt/clippy/release、Rust 与独立 Python v0–v9、`verify_content_hash.py` 全过；Windows `actionlint` 通过（WSL 未装）。同批 release A/B（Windows + WSL，`tools/bench_engine_s1_ab.py`，5 轮交替，原始 JSON 在 `docs/bench-results/pakt-engine/`）：`--version`、`verify` t1/t2、10 GiB STORE 单成员提取 t2、`pack` 中位差两端均在 ±1.4% 内，无稳定越线、无需 `#[inline]`/回退。已本地提交（代码 `c8882ee` + 文档提交）、未推送，无远端 CI run。

## v0.0.0-preview.1（2026-12-24，私有源码预发行版）

- 现行发布阶段统一称为「预览版」；更新[路线图与退出条件](docs/路线图与预览版退出条件-v1.md)及[发布说明与检查表](docs/预览版功能与风险报告-v1.md)。本次更名不改变 PAKT-1 格式或兼容承诺。
- 首发范围为现有私有仓库的源码预发行版。workspace 与锁文件中的六个内部包版本同步为 `0.0.0-preview.1`；第三方依赖锁定不变，不附平台二进制。
- workspace 构建下限由 `1.89` 对齐到 `1.92`，不变更锁定依赖；开发和完整 CI 仍使用 `1.100.1`。Windows x64 MSVC 与 WSL Linux x86_64 GNU 已在 `1.92.0` 上完成本地锁定构建及冒烟；`214952d` 的 CI run `51512045275` 六作业全绿（含 Windows/Ubuntu MSRV）。
- 固定候选 `214952d`：GitHub 源码 ZIP 共 350 个文件、2,067,730 字节，逐文件与候选 Git 树一致，SHA-256 `82783005b552bd856df840c551097c4ea135dc05d6defd425a3e48053214686b`；WSL Rust `1.92.0` 锁定构建整个 workspace 与四 codec 小样本往返通过。它不是 Release 资产。
- 负责人 2026-12-24 决定：本次私有仓库仅源码预览将 A5 作为已知差异暂且搁置（不判 A5 PASS），漏洞报告邮箱端到端收件验证与发布回滚演练不做，均不作为发布阻塞项；相关限制仍在[预览版报告](docs/预览版功能与风险报告-v1.md)如实披露。
- 已发布私有源码预发行版 `v0.0.0-preview.1`：[GitHub Release](https://github.com/ashes68/pakt/releases/tag/v0.0.0-preview.1)（pre-release，无附加资产），标签指向固定候选 `214952d`；自动源码 ZIP 350 文件、2,067,730 字节、SHA-256 `82783005…53214686b`，`tar.gz` 与 ZIP 逐文件一致，仓库保持私有。

## M3（2026-12-23 ~ ）— 安全能力首批：签名 / FEC·repair / rekey

### M3-S4b 候选 CI 与签核（2026-12-24）

- Windows 本机短时 CLI 已知启动差异 `A5-WIN-STARTUP` 接受延期：当前本地 release 的 `--version` 配对中位相对 M2 约 +2.55 ms，未定位组件。保留原始证据，不记作修复或 A5 通过；不据此变更提取、同步或 codec。
- `e644967` 的 [CI #51499116064](https://github.com/ashes68/pakt/actions/runs/51499116064) 四作业通过；M3 首批签核按冻结范围收口，A6 闭合、A5 延期。本次不是预览版或 1.0 签核，不验证 Rust 最低支持版本。

### CLI 默认切换：PaktLZ FAST（2026-12-23，本地工作区）

- 普通 `pakt pack` 在未指定 `--codec` 且未启用 `--compete` 时默认采用 `0x01 PaktLZ FAST`；显式 `--codec store` 仍不压缩，显式 codec 行为不变。`--compete` 未指定 codec 时继续以 STORE 为内部基线并由逐帧竞争决定，不默认启用字典。
- 新增 CLI 回归覆盖默认/显式 PaktLZ、STORE、竞争回退与 verify/extract 往返；Windows fmt、workspace 329 tests、Clippy `-D warnings`、release 和 Rust v0–v9 均通过。`M1PackOptions::default()`、冻结格式/向量/错误码/依赖不变；未提交或推送。

### PaktLZ / Zstd / XZ CLI 横向实测（2026-12-23，本地 Windows）

- 同一 13,652,786 B 冻结语料、当前 release CLI、三种 codec 各 5 轮交替；pack / verify / extract 中位和完整样本见 `docs/bench-results/m3/m3-s4a-codec-compare-20261223.json`。PaktLZ FAST 归档 5,674,287 B、Zstd 5,764,399 B、XZ 5,280,975 B；PaktLZ pack 比 Zstd 慢约 14.6×，XZ 归档比 PaktLZ 小 6.93% 但 pack 慢约 2.81×。含启动和 I/O，只代表该语料/本机，不是纯 codec 吞吐或普遍排序。所有提取哈希与输入一致。
- 同步复查并标注 `docs/规划实现差异核查与处置-v1.md` 中被 E-M3-01.2 取代的旧 STORE 默认结论；旧测试隐含 STORE 帧大小的断言已改显式 STORE。

### M3-S3e `rekey` 一致性验证（2026-12-23）

- 新增 `vectors/v9`（V9.00–V9.06），Rust 逐字节生成与校验、独立 Python 复验多代归档和负向错误映射；不改变生产 rekey 写出或随机数路径。
- 新增 `fuzz-rekey-history` 确定性入口，覆盖整档及定向历史元数据输入，拒绝前不写出；CI 配置接入 Rust/Python v9 及 rekey 100,000 轮冒烟。

### M3-S3d `rekey` 历史槽清零（2026-12-23）

- 同时指定 `--shred-old-slot` 与 `--confirm-shred-old-slot`，才会在新 OUT 中清零全部祖先槽。先验证完整链、范围和相关元数据，再创建临时文件；不复制待清零的槽字节，不改变源或其他历史字节。
- 不保证物理擦除、不防回滚，也不补救已泄露的 DEK。v9、独立 rekey 复验和新入口 fuzz 留 S3e。

### M3-S3c `pakt rekey` CLI（2026-12-23）

- 通过显式旧/新凭据追加元数据世代，保留原砖、FEC 和历史字节；签名归档须重签或显式丢弃新代签名。不读取 `PAKT_PASSWORD`，不接受命令行明文口令。
- 同目录临时文件写完并同步后，原子创建新目标而不覆盖；要求目标文件系统支持硬链接。本条记录的 S3c 不含 shred 与 v9/独立复验/fuzz。

### M3-S3b 追加世代核心（2026-12-23，本地完成；未提交/推送）

- 新增内部 `append_generation` 核心，先完整验证来源，再写追加世代元数据；保留 DEK、UUID、砖和清单，复制目录/FEC，生成新槽与可选签名，并写入主/镜像超块。覆盖 generation 1→2→3、口令/收件人/明文轮换边界、签名新增/替换/丢弃、FEC 保留、镜像回退、溢出、损坏输入及读写失败。真实 brick-source I/O 错误沿用 CLI I/O exit 2，归档 EOF 为 `E_TRUNCATED`。
- Windows workspace 316 tests，WSL Ubuntu-26.04 workspace 321 tests；两端 fmt、Clippy `-D warnings`、release 和 Rust v0–v8 通过。独立 Python v0–v8 在 Windows 的 v2/v5 通过；WSL Python 校验未运行，缺少 `argon2` 模块。无远端 CI 结果、性能/体积结论或完整 rekey 签核。
- S3c CLI/无覆盖文件发布、S3d shred、S3e v9/Python/fuzz 仍待完成。

### M3-S3a rekey 设计冻结（仅文档）

- 冻结 E-M3-05 追加布局、凭据与保护模式约束、签名/FEC、原子无覆盖发布、OUT 内全部祖先槽区写零及双开关确认；同步范围、节奏、交接、backlog、README、错误码和开发进度。S3b 核心已另行实现并记录；CLI/发布、shred、v9 与完整验收仍待后续。

### M3-S2f FEC/repair 一致性验证（2026-12-23，Windows + WSL 本地；未提交/推送，远端 CI 未运行）

- 落盘 V8.00–V8.05；更正 V8.02 的未覆盖砖号为 `[4, 5]`，仅变更向量 JSON 元数据和清单 SHA-256，不改归档字节。独立 Python 从归档解析 FEC 表、目录、清单、校验砖、签名和 Merkle 根，重算 RS 与 `parity_mac`，覆盖修复后逐字节一致及负向错误码。
- 增加 `fuzz-fec-table` 与 `fuzz-fec-repair`，Windows 确定性运行各 1,000,000 轮（原始输出与可复现命令见 `docs/fuzz记录-m3-s2f.md`）；workflow 已接入 Rust/Python v8 检查，`actionlint` 通过但远端 CI 未触发。Windows/WSL Rust 与独立 Python v0–v8 均通过，workspace 304/309 tests；未改变默认打包字节、规范、旧向量、错误码或依赖。

### M3-S2e `pakt repair` 原地修复（2026-12-23，本地完成，未推送）

- CLI：新增 `pakt repair ARCHIVE` 与顶层帮助；有密钥模式接受显式 `--plaintext`/`-p|--password`/`--password-file`/`--identity`（任一即 keyed，禁止 `--missing`）；无密钥模式须至少一个 `--missing IDX` 且不读取 `PAKT_PASSWORD`（不自动切 keyed）。`--missing` 严格 ASCII 十进制 u64、拒绝重复/非数字/越界/不在任何条带/清单砖；不接受 `-o`/`--dry-run`/`--threads`/额外位置参数（`E_ARG`）。成功 stdout 固定为 `repaired <N> brick(s) in <ARCHIVE> (keyed; archive verified)` 或 `repaired <N> brick(s) in <ARCHIVE> (no-key: structural repair only; authenticity not verified)`。
- 有密钥修复：`unlock_for_repair` 复用 `unlock_source` 前置校验并要求 FEC 归档（非 FEC `E_ARG`）、校验清单 FEC 跨字段；逐条带按目录期望砖头用流式 `BrickAeadVerifier` 验证数据 payload 并比较实际 16 B 砖头定位损坏，`ParityMacHasher` 流式验 `parity_mac`；≤r 擦除按 `ErasurePlan` 64 KiB 列分块恢复并重建目录砖头，flush 后流式 AEAD 复验恢复数据、流式重算 parity 比对；`parity_mac` 失败且无数据擦除时由原数据重算 parity；全条带无损坏不改写；最后复用 `verify_archive_source_with_options_unlocked(..., ReadOptions::sequential())` 完整复验临时副本。
- 无密钥修复：只做结构性修复——校验路径/常规文件、非 symlink、签名先验签（signed 篡改 `E_SIGNATURE`）、`validate_offsets`、世代链、目录/FEC 表/槽区 hash、静态目录与 FEC 表布局；跳过显式 `--missing` 砖，对比未列出的砖头（不符 `E_BRICK_HEADER`）；按条带 `ErasurePlan` 64 KiB 分块恢复缺失数据/parity 头与 payload（数据按目录 `stored_len` 截断）；用 O(log N) 栈式 `MerkleAccumulator` 流式重算全部 N 砖根并要求等于 `sb.merkle_root`（否则 `E_MERKLE`）；**不读清单/不验 `sb_mac`/AEAD/`parity_mac`，不提供真实性，也不检测未列入 `--missing` 的静默损坏**。
- 安全写入/依赖：两模式均先 `ensure_archive_writable` 探活（不可写 I/O exit 2），在同目录 `.pakt-tmp-{pid}-{16hex}` 临时副本上修复；成功后 `sync_all` + rename 原子覆盖（Unix 保留源权限），任意失败原文件逐字节不变且 Drop 清理临时文件；不修改砖号/偏移/长度/目录/FEC 表/清单/超块。`pakt-crypto::brick` 新增流式 `BrickAeadVerifier`（不缓存整砖）；`pakt-crypto/Cargo.toml` 直接精确 pin 既有锁定版本 `chacha20 = "=0.9.1"`/`poly1305 = "=0.8.0"`（原经 `chacha20poly1305 0.10.1` 间接锁定，`Cargo.lock` 仅依赖列表 +2 行，未新增第三方 crate 版本）。
- 测试：新增 `crates/pakt-cli/tests/repair.rs` 6 项 Windows 用例（no-key 数据/parity/混合擦除逐字节恢复与严格 stdout、`PAKT_PASSWORD` 被忽略、错误 `--missing`→`E_MERKLE`/超 r→`E_FORMAT`/未列出坏头→`E_BRICK_HEADER`/参数与非 FEC/目录→`E_ARG`、失败原档不变；signed no-key 先验签与 `E_SIGNATURE`；keyed 数据 payload/数据头/parity payload/parity 头/同砖混合/多擦除+坏头/坏头+坏 parity 等 7 场景恢复原档并 `verify` OK、签名组合；keyed `E_FORMAT`/`E_BRICK_AUTH`/`E_HASH_MISMATCH`/`E_SIGNATURE`/Windows 只读目标 exit 2 且原档不变无临时；口令错 `E_UNLOCK_FAILED`/正确恢复；2 条带 + 未覆盖尾砖/清单拒绝）；`cfg(unix)` 另含 0640 权限保留与 symlink ARCHIVE 拒绝 1 项（Windows 未执行）；`pakt-crypto` 新增流式 tag 校验器对拍 1 项、`pakt-cli::repair` 新增 `MerkleAccumulator` 对拍 1 项。
- 门禁/边界：Windows workspace **292 tests**（284→292，新增 8）；`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo build --release --workspace --locked --offline`、`python tools\verify_vectors_v7.py`、`git diff --check` 通过；未改 `docs/spec-pakt-1.md`/`vectors/v0..v7`/22 错误码/默认无 FEC 打包字节；有密钥最终完整复验沿用既有 `verify_archive_source_with_options_unlocked`（其 Merkle 叶子向量保留行为沿用既有校验路径），修复阶段自身流式；未跑 WSL/云主机/Linux CI，`vectors/v8`/独立 Python/fuzz 留 S2f；未推送。

### M3-S2d FEC 读取/校验路径（2026-12-23，本地完成，未推送）

- 读取路径：`verify`/`list`/无 `MEMBER` 的 `extract`/`sign` 识别 FEC 标志、FEC 表与 PARITY 砖；`unlock_source` 校验目录→FEC 表/槽区邻接与 `fec_table_hash`（无 FEC 非零 hash 仍 `E_HASH_MISMATCH`）、`key_slots_hash`、静态目录、`FecTable::decode`/`validate_directory_layout`，并在清单解码后执行 `validate_manifest_fec_cross_fields`（EXTENTS/DICTS 不得引用 PARITY，SOLID 组不得覆盖 PARITY，条带数据区间不得部分/跨 SOLID 组）。
- PARITY 校验：`pakt-crypto::merkle` 新增公开流式 `LeafHasher`；PARITY 砖不加密、不打开 AEAD、不计入 `max_decoder_mem_kib`，以 `FEC_STREAM_CHUNK=65,536 B` 分块读取并校验砖头/目录与计算叶哈希；`verify_fec_parity_macs` 按条带流式校验 `parity_mac`（不符 `E_BRICK_AUTH`）并在 Merkle 根/`--expect-root` 前执行；`layout::validate_static_directory` 移除 FEC 标志 `E_SUITE_UNSUPPORTED` 占位，未知 flags `E_FORMAT`、无 FEC 时拒绝 PARITY 条目（`E_BRICK_HEADER`）；legacy `verify_and_open_source` 的 FEC 分支委托流式完整校验；`pakt sign` 对无签名/有签名 FEC 归档保留前缀（含 FEC 表）重签，口令/签名兼容。
- 测试：新增 `crates/pakt-cli/tests/fec_verify.rs` 2 项（FEC `verify`/`list`/全量及成员 `extract`/`sign` 重签/`--trust`/口令/`--threads` 1/2/4 正向；PARITY payload/砖头、FEC 表 hash、数据 payload 篡改的 `E_BRICK_AUTH`/`E_BRICK_HEADER`/`E_HASH_MISMATCH` 映射及无输出/临时文件）；`stream::tests` 新增 2 项（多线程正向+篡改；表 `E_CANON`/`block_len` `E_FORMAT`/跨字段负向）及 `LeafHasher` 1 项；`fec_pack.rs` 补齐 FEC `verify` 正向（签名/口令/尾砖/`--dict auto`）；`signature.rs` 历史 FEC 占位改断言 `E_FORMAT` exit 1。
- 门禁/边界：Windows workspace **284 tests**（279→284，新增 5）；`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo build --release --workspace --locked --offline`、`python tools\verify_vectors_v7.py`、`git diff --check` 通过；未改 `docs/spec-pakt-1.md`/`vectors/v0..v7`/22 错误码/依赖/默认无 FEC 字节；PARITY payload 完整校验分两遍 64 KiB 流式读取；`extract MEMBER` 沿用 M1-E10 局部校验；`inspect` 不解析 FEC 表；`vectors/v8` 未生成，未跑 WSL/云主机/CI，未推送；下一步 S2e `repair`。

### M3-S2c `pack --fec` 写出（2026-12-23，本地完成，未推送）

- CLI：`pakt pack`/`pakt --help` 新增 `--fec`（bare 默认 `16,2`）与 `--fec=K,R`；`k∈[4,64]`、`r∈[1,8]`、`k+r≤255`，恰好一个逗号/纯 ASCII 十进制无符号且不允许空格/正负号；重复（bare/value/混用）、非法或无完整条带返回 `E_ARG`（exit 2），失败不留输出/临时文件；`--fec` 不消费下一独立参数；默认关闭。
- 写出：新增内部 `crates/pakt-cli/src/fec_writer.rs`（`FecParams`/`FecWriter`/临时 `ParitySpool`；按段增量累积 `r×L` 奇偶，满 k 计算 `parity_mac` 与 FEC 表条目并落 spool，尾段丢弃）；`stream.rs` 按 SOLID 组/非 SOLID 连续段切条带（字典砖默认独立长度 1 段不覆盖、条带不跨组），数据砖→PARITY 砖（`flags=0x0001`、`stored_len=L`、裸奇偶）→清单砖（`manifest_brick=D+S*r`），FEC 表置于目录与槽区之间，超块填实 `flags.bit1`/`fec_table_offset`/`fec_table_len`/`fec_table_hash`/`key_slots_offset`，保持签名块与 `seal_superblock`/`validate_offsets`；不加 `--fec` 路径逐字节不变。
- 测试：新增 `crates/pakt-cli/tests/fec_pack.rs` 4 项（帮助两形式；非法/重复/无条带/不消费下一参数 `E_ARG` 无输出；4×4 MiB `--fec=4,2` 独立解析结构/目录/FEC 表/哈希/砖头/Merkle/`encode_parity`/`parity_mac` 与 `--sign-key`/口令组合；5 文件尾砖与 `--dict auto` 段边界/bare 默认 16,2）；新增 `fec_writer` 单测 2 项、`stream` 固实组段边界单测 1 项；Windows workspace **279 tests**（272→279）。
- 门禁/边界：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo build --release --workspace --locked --offline`、`python tools\verify_vectors_v7.py`、`git diff --check` 通过；未改 `docs/spec-pakt-1.md`/`vectors/v0..v7`/22 错误码/默认打包字节/依赖；读取路径对 FEC 仍 `E_SUITE_UNSUPPORTED`（S2d 才开放），`vectors/v8` 未生成，未跑 WSL/云主机/CI，未推送。

### M3-S2b 纯数学与格式层（2026-12-23，本地完成，未推送）

- `pakt-spec::fec`：GF(2^8)（`0x11D`/α=2）乘法/求逆与系统 RS(k+r,k) 系数矩阵/单字节向量/分块编码；`ErasurePlan` 与 `decode_erasures`（≤r 擦除恢复、>r/幸存不足 k 拒绝）；FEC 表 64 B 条目与 `4+64N` 编解码、`stripe_id` 严格升序（`E_CANON`）、目录↔FEC 表静态布局校验（块长范围/`block_len=max(数据砖 stored_len)`/边界/重叠/清单位置/PARITY flags 与数量/无未引用 PARITY）；PARITY 砖头辅助构造。
- `pakt-spec::superblock`：FEC 表长规则改为 `flags.bit1=1 → len>=68 && (len-4)%64==0`；同步旧 FEC 偏移/占位测试为合法 68 B 表长并补长度正负向单测。
- `pakt-crypto::fec`：`ParityMacHasher` 流式 keyed BLAKE3（`K_fec(stripe_id)` 派生后清零临时 key）、一次性 `parity_mac` 与常量时间 `verify_parity_mac`（形状/块长非法 `E_FORMAT`、MAC 不符 `E_BRICK_AUTH`）；独立 Python 固定向量锁定。
- 门禁：Windows workspace **272 tests**（255→272），`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`git diff --check` 通过；未改 CLI 行为/默认字节/`docs/spec-pakt-1.md`/`vectors/v0..v7`/22 错误码，未生成 `vectors/v8`，未跑 WSL/CI；下一步 **M3-S2c `pack --fec` 写出**。

### M3-S2a FEC/repair 设计冻结（E-M3-04）（2026-12-23，仅文档）

- 在 `docs/Pakt-M3-勘误-v0.3.md` 将 E-M3-04 由草案冻结为可执行规范：冻结 GF(2^8)（0x11D/α=2）系统 RS(k+r,k) 与 `k∈[4,64]`/`r∈[1,8]`、FEC 表 `u32 entry_count + entry_count×64B`（总长 `4+64N`，处置规格 v0.7 §4.10“64 的整数倍”冲突；bit1=1 要求 `entry_count≥1`、`len≥68` 且 `%64==4`）、`parity_mac` 计算、`stripe_id` 由 0 递增。
- 冻结 `pack --fec`/`--fec=K,R`（bare 默认 `16,2`）、条带按固实组/非固实连续段切分（不跨段、不足 k 的尾段不建条带、无任何条带报 `E_ARG`）、数据砖→PARITY 砖→清单砖布局（`manifest_brick=D+S×r`、`parity_start_brick=D+j×r`、PARITY 砖头 `flags=0x0001/stored_len=L`）、`pakt sign` 保留 FEC 表重签、签名+FEC 验签顺序沿用 E-M3-03.4。
- 冻结 `pakt repair ARCHIVE`：无密钥模式必须显式 `--missing IDX`（可重复、只修已定位擦除、不自动检测静默翻转、不验 `parity_mac`/AEAD、最终按超块 `merkle_root` 校验；带签名先验签）；有密钥模式禁止 `--missing`，以目录预期砖头 AEAD 定位数据损坏、`parity_mac` 校验 parity payload，覆盖数据/砖头/parity 损坏修复；同目录临时副本+完整复验后原子替换、失败原文件不变；成功 stdout 区分 `keyed; archive verified` 与 `no-key: structural repair only; authenticity not verified`；不支持 `--dry-run`/`--threads`，拒符号链接/非常规文件。
- 冻结校验顺序、`max_decoder_mem_kib` 口径（不变；PARITY 以 64 KiB 分块流式读取不计入）、`repair` 单线程 64 KiB 列分块工作内存上界 `fec_table_len + (k+r)×65,536 B`（≤4,608 KiB + 固定结构）、错误映射表（仅既有 22 码）及 `vectors/v8`（V8.00–V8.05 计划）、独立 Python `verify_vectors_v8.py`、`fuzz-fec-table`/`fuzz-fec-repair` 计划。
- 同步 `docs/M3范围冻结-v1.md`（S2 进行中：S2a 完成）、`docs/开发节奏与实施计划-v2.md`（S2a 完成，S2b 下一步）、`docs/错误码负向覆盖表-v2.md`、README、本文件、`docs/开发进度.md`；仅文档变更，未改源码/依赖/`docs/spec-pakt-1.md`/`vectors/v0..v7`/22 错误码，未生成 `vectors/v8`，E-M3-05 仍待 S3 冻结。尚未推送远程。

### 推送与后续开发节奏规划（2026-12-23）

- 已推送 `c905d5b`（规划—实现差异核查收口）至 `origin/main`；CI run `51242018610`（创建 03:54:56Z、完成 04:00:06Z）的 `gate (windows-latest)`、`gate (ubuntu-latest)`、`supply-chain` 三作业全部 `success`。
- 新增 `docs/开发节奏与实施计划-v2.md`：按 M3 范围冻结与规格 v0.7 将后续拆为 M3-S2（S2a 冻结 E-M3-04 → S2b 纯数学/格式 → S2c `pack --fec` → S2d 读校验 → S2e `repair` → S2f v8/Python/fuzz）、M3-S3（S3a 冻结 E-M3-05 → S3b 世代核心 → S3c 凭据/签名/FEC 组合 → S3d shred → S3e v9/Python/fuzz）、M3-S4（全量回归与签核交接）；M3 签核后再按规格路线图重新冻结下一里程碑，不自动堆叠暂缓项。M0 历史计划要点已并入 `docs/开发节奏与实施计划-v2.md` 的附录 A。

### 规划—实现差异核查与收口（2026-12-23，已推送 `c905d5b`）

- P0 权限映射：解包按清单 `mode` best-effort 映射——Unix `chmod(mode & 0o777)`（不查询 umask）、Windows 仅只读位（无 `0o200`），目录在子项完成且 mtime 设置后后序应用，失败逐条告警；官方打包端保持固定 `0o644/0o755` 规范缺省，不采集源权限位，以保持 v0–v7 归档字节与跨平台确定性。见 `docs/Pakt-M1-勘误-v0.1.md` E06.6、`docs/规划实现差异核查与处置-v1.md`。
- P0 64 位守卫：`pakt-spec/src/lib.rs` 新增 `compile_error!(...)`，所有 workspace crate 依赖它；实测 `cargo check -p pakt-spec --target wasm32-unknown-unknown` exit 101 并提示仅支持 64 位。
- P0 许可：新增 `LICENSE-CC-BY-4.0`、`LICENSE-APACHE`、`LICENSE-MIT`、`NOTICE`，README 补充许可章节。
- P1 版本：workspace 版本 `0.0.0-m3`，`pakt --version` 改为读取 `CARGO_PKG_VERSION`，输出 `pakt 0.0.0-m3 (PAKT-1)`；`Cargo.lock` 内部包版本同步；新增版本与帮助测试。
- 测试/门禁：Windows workspace **255 passed, 0 failed**（251→255：+2 fsutil 单测、+2 CLI 集成测试）；WSL Ubuntu-26.04 workspace **259 passed, 0 failed**（含 Unix `chmod` 权限断言）；fmt/clippy（`-D warnings`）/release/向量 v0–v7 全过；`wasm32-unknown-unknown` 编译按预期失败并打印 64 位提示；`cargo-deny check` 四类 ok（重复依赖仅 warning）、`cargo audit --deny warnings` 86 依赖 0 漏洞、`actionlint` 通过；无新增依赖、无冻结字节变更。已随 `c905d5b` 推送，CI run `51242018610` 三作业全绿。
- P1/P2 口径留痕：过滤器按内容自动检测明确不实现（仅显式 `--filter`，`--compete` 不猜链）；`--allow-links`、私有实验槽 `slot_kind 16..255`/`--allow-private` 登记 backlog；修正 backlog M3-S1“未推送”陈旧文案；顶层 `pakt --help` 补 `--filter`。未改冻结规范/向量/22 错误码，未开始 M3-S2/S3。

### M3-S1 SignatureBlock 与双算法签名（Ed25519 + ML-DSA-65）（2026-12-23，Windows 本地 + WSL/云主机 Linux 完成；已推送，CI run 51231463344 全绿）

- 先冻结后实现：按 `docs/Pakt-M3-勘误-v0.3.md` E-M3-03 落地 5405 B `SignatureBlock`（Ed25519 `[4,106)`、ML-DSA-65 `[106,5373)`、`BLAKE3(pk_ed‖pk_mldsa65)` 指纹 `[5373,5405)`；签名消息为选定超块 `[0,272)`；双签必须都通过）与 80 B `PAKSIGN1` 签名密钥文件；`sign-keygen`（不覆盖、Unix 0600/0644、拒符号链接、stdout 仅指纹）、`pack --sign-key`、`sign`（输出新文件原子落盘、同路径 `E_ARG`、重复签名逐字节一致、支持 generation≥1 无 FEC）、`verify --trust`（有签名输出 `key_fingerprint`/`signature_trusted`；`--trust` 仅身份信任判定）；`list`/`extract` 验签但输出不变，`inspect` 不验签；带 FEC 标志归档仍 `E_SUITE_UNSUPPORTED`（exit 7）。
- 依赖/错误映射：新增精确 pin `ed25519-dalek = "=3.0.0"`、`ml-dsa = "=0.1.3"`（`Cargo.lock` 82→86 crate；未手写密码原语）；校验顺序解锁→签名块结构→指纹/双签→`sb_mac`；`E_SIGNATURE=0x16` 进入运行时覆盖，错误码 **22/22**（有签名 T22→`E_SIGNATURE`，无签名 T22/有效签名但 MAC 错→`E_SB_MAC`；结构错→`E_FORMAT`；`PAKSIGN1` magic/version→`E_MAGIC`/`E_VERSION`）。
- 向量/独立实现：`vectors/v7/`（V7.00 合法签名归档 27,212 B、`signature_offset=20783`、flags 9、指纹 `6ac4905d…f6605`；V7.01–V7.03 双签/指纹单字节篡改；V7.04 结构与 `PAKSIGN1` 负向；V7.05 signed T22；V7.06 重签一致）；`tools/verify_vectors_v7.py` 以纯 Python 独立实现 Ed25519 RFC 8032 与 ML-DSA-65 FIPS 204 验签/指纹/结构检查 → `ALL 7 V7 VECTORS OK`；Rust `pakt-vectors check` v0–v7 全过，v0–v6 原样未改；独立 Python v0–v7 全通过。
- 测试/fuzz/门禁：新增 CLI 签名集成测试 7 项（Windows 实跑 6，`cfg(unix)` 的 `cli_sign_keygen_and_sign_input_reject_symlinks` 已由 WSL Ubuntu-26.04、云主机 Linux 与 ubuntu-latest CI 实跑）、`pakt-spec`/`pakt-crypto` 签名单测、`vectors_v7` 单测；新增 `fuzz-signature-block` 入口 `10^6` 次 `status=ok`（Windows elapsed 10,290 ms、WSL 10,572 ms、云主机 9,179 ms，max_len 5,405）；Windows workspace `cargo test --workspace --locked --offline` **251 passed, 0 failed**（较 M2 基线 239 +12），Linux workspace **255 passed, 0 failed**（含 `cfg(unix)` 用例；WSL Ubuntu-26.04 与云主机 Linux 一致）；fmt/clippy（`-D warnings`）/release workspace/release CLI 手工签名冒烟/`actionlint`/`git diff --check` 通过；`cargo-deny check` 四类 ok（`sha2 0.10.9`/`0.11.3` 重复依赖 warning，策略为 warn）；`cargo audit --deny warnings`（1,683 条 advisory、86 依赖、0 漏洞）。
- CI：`.github/workflows/ci.yml` Rust 向量扩展 v7、独立 Python 扩展 `verify_vectors_v7.py vectors/v7`、CLI smoke 增加 `sign-keygen`/`pack --sign-key`/`verify` 指纹与信任检查/`sign`/`verify --trust` 冒烟；`actionlint` 通过。已推送 `origin/main`（`19c800b` + `d6324db`），GitHub Actions run `51231463344` 三作业全绿：supply-chain（02:48:12Z）、gate (ubuntu-latest)（02:52:27Z）、gate (windows-latest)（02:55:09Z）。
- 文档：同步 `docs/Pakt-M3-勘误-v0.3.md`（E-M3-03.6 落实记录）、`docs/M3范围冻结-v1.md`、`docs/错误码负向覆盖表-v2.md`（22/22）、`docs/开发进度.md`、README、本文件、`docs/M3交接清单-v1.md`、`docs/backlog.md`。
- 边界：签名不防整档回滚/截断；`--trust` 不替代完整性验签；`verify`/`list`/`extract` 验签依赖 DEK 解锁；`pack --sign-key` 与独立 `pack` 后 `sign` 的归档字节不可直接比较（随机元数据不同）；Android/macOS/iOS 未编译未实机；M3-S2/S3 未开始。

### M3-S0 范围冻结、设计审查、勘误 v0.3 草案与 backlog 刷新（2026-12-23，已完成；已随 d6324db 推送）

- 范围冻结：新增 `docs/M3范围冻结-v1.md`（D-M3-01..08、M3-A1..A6、M3-S0..S4、字节冻结边界、非目标、设计审查发现、R-M3-01..10 风险、交付物）；新增 `docs/Pakt-M3-勘误-v0.3.md`（草案，E-M3-01..07）。M3 首批冻结为 **M3-S1 双算法签名（SignatureBlock）**、**M3-S2 FEC 表/RS 条带/原地 repair**、**M3-S3 rekey（含 `--shred-old-slot`）**，M3-S4 全量回归/签核；Shamir、硬件槽 `slot_kind=5`、CHUNKS/`--dedupe`、增量快照/历史世代视图、COVER、0x02 HC、suite 2、拆 crate、Android/JNI/SAF、coverage-guided fuzz/外部审计等全部暂缓并刷新 `docs/backlog.md`。M3 签核只覆盖本冻结首批，不宣称实现规格 v0.7 M3 全部功能。
- 设计审查关键边界：无密钥 FEC **不能检测静默密文位翻转**，只能修已知擦除（显式缺失/不可读），有密钥才用 AEAD 定位并验 `parity_mac`，无密钥修复不提供真实性；SignatureBlock 固定 5405 B（Ed25519+ML-DSA-65 双签、`BLAKE3(pk_ed‖pk_mldsa65)`、签名消息超块 `[0,272)`），签名私钥格式/`pakt sign`/`--trust`/错误映射待 E-M3-03 先冻结；rekey 无新数据砖时 `brick_dir_offset = prev_superblock+1024 = 旧文件末尾`，需新增 generation 写入器，`--shred-old-slot` 显式破坏旧槽且不可恢复，签名归档 rekey 不得沿用旧签名；签名新依赖须先 spike + 精确 pin + 许可证/deny/audit/MSRV，不通过即停码，禁止自研密码原语；22 个错误码不加不改，`E_SIGNATURE` 在 S1 补运行时触发。
- 文档同步：`docs/M3交接清单-v1.md` 基线更新并勾选 M3-S0、`docs/backlog.md` 重排、`README.md` 新增 M3 进展与当前状态、`docs/开发进度.md` 新增 M3-S0 记录、`docs/错误码负向覆盖表-v2.md` 追加 M3-S0 复核说明、本文件。补记纯文档提交 `3dd4fcd` 的 CI run `51218341102`（创建 01:26:19Z、完成 01:32:12Z）三作业全绿（supply-chain 01:26:56Z、ubuntu 01:30:17Z、windows 01:32:12Z）。
- 边界：M3-S0 **仅文档**，未改源码、`Cargo.toml`/`Cargo.lock`、`docs/spec-pakt-1.md`、`vectors/v0..v6` 或 22 个错误码集合；M3 新字节尚未冻结，不生成 v7–v9 向量、不提前实现；已随 `d6324db` 推送（远程推送经用户确认后执行）。

## M2（2026-12-22 ~ ）— 压缩竞争力 + 收件人路径

### M2-S8 全量回归、基准汇总、M2 签核与 M3 交接（2026-12-23，已推送 `f41d33f`；CI run `51217081319` 全绿，M2 关闭）

- 本地全量门禁（Windows 10 19045 / rustc 1.100.1 / `--locked --offline`）：fmt、workspace clippy `-D warnings`、workspace tests **239 passed, 0 failed**、release workspace、Rust 向量 v0–v6（13/1/3/3/2/3/2）、新建干净 venv 独立 Python v0–v6、`verify_content_hash.py` smoke（`OK 2 content hashes`）、`cargo deny check`、`cargo audit --deny warnings`（82 依赖 0 漏洞）、`actionlint` 全过；`docs/spec-pakt-1.md`、`vectors/v0`、`vectors/v1` 自 `33102e3` 无 diff；无源码/依赖/冻结字节变更。
- fuzz 全量复跑：`docs/fuzz-raw-m2.txt` 11 个入口（superblock/keyslot/brick-frame/manifest-directory/codec-passthrough/multiframe/paktlz/manifest-multibrick/dict-solid/recipient/filters）各 `10^6` 全部 `status=ok`，合计 11,000,000 输入 0 panic；`docs/fuzz记录-m2.md` 汇总；S7 多线程 10^5 记录保留在 `docs/fuzz记录-m2-s7.md`，不冒充 coverage-guided/24h。
- 字典/固实组补充基准：新增 `tools/bench_m2_s8_dict_solid.py` 与 `docs/bench-results/m2/m2-s8-dict-solid-20261223.json`；因重生成 `m2-codec-v1` 时发现 `structured/records.sqlite` 随 SQLite 版本变化（aggregate 不同、其它文件一致），改用纯确定性 64×125,000 B=`m2-dict-solid-v1`（8,000,000 B、aggregate `3ac85deb…443d0`）。5 对中位：PaktLZ isolate 1,467,599 B/pack 734.594/verify 67.819/extract 996.562 ms，`--dict auto` 1,467,647 B（1.000033×，+48 B）/1,782.070/60.962/810.481 ms；Zstd isolate 1,512,655 B/120.009/57.222/679.420 ms，`--dict auto` 1,725,695 B（1.140838×，+14.08%）/540.703/54.985/606.187 ms；每次提取逐文件聚合 SHA 与语料一致。结论：该同质语料无普遍压缩收益且 pack 变慢 2.4–4.5×，`--dict auto` 维持默认关闭，不替代冻结 G1。
- 文档产出：新增 `docs/M2签核记录-v1.md`（M2-A1..A11 PASS；后续 `f41d33f` 推送并由 CI run `51217081319` 三作业全绿闭合 A11，M2 已签核并关闭）、`docs/M2基准汇总-v1.md`（全部 M2 基准/资源证据与口径）、`docs/M3交接清单-v1.md`（遗留项/资产/候选范围/建议小步/风险/交接验收）、`docs/fuzz记录-m2.md`；同步 `docs/Pakt-M2-勘误-v0.2.md`（新增 E-M2-13：冻结 `m2-codec-v1` 复现边界与 S8 基准结论）、`docs/M2范围冻结-v1.md` S8 行、`docs/开发进度.md`、README、本文件。
- CI：`.github/workflows/ci.yml` Rust 向量步骤标题由 v0–v5 更正为 v0–v6（命令此前已跑 v6），CLI smoke 增加 `verify --threads 2`；`actionlint` 通过。
- 远程 CI 与关闭：`f41d33f`（及此前 `10a5b56..3377fce` 本地提交）已于 2026-12-23 推送 `origin/main`；GitHub Actions CI run **`51217081319`**（https://github.com/ashes68/pakt/actions/runs/51217081319，创建 01:18:41Z、完成 01:23:28Z）的 `gate (windows-latest)`、`gate (ubuntu-latest)`、`supply-chain` 三作业全部 `success`。Linux job 实际执行 `test cli_keygen_posix_permissions_and_symlink_refusal ... ok`（CLI 集成 25 passed），CLI smoke 含 `verify --threads 2`，Rust 与独立 Python v0–v6/content hashes 均通过；M2-A11 闭合，**M2 已签核并关闭**。
- 未闭合边界：Android/macOS/iOS 未编译未实机；10 GiB 回归仅明文 STORE 默认哈希，未重跑 10 GiB BALANCED/XZ/PaktLZ；0x02 HC 未实现、`--dedupe` M2 no-op；`extract MEMBER` 不重算整档 Merkle 根等 M1 E10 边界保持。以上均登记至签核记录 §5、backlog 与 M3 交接，不影响 M2-A11 关闭。

### M2-S7 多线程读取（`--threads`、有序槽位窗口、decode-run 预取）与 S7c 本地证据（含 10 GiB 五轮回归，2026-12-23，本地完成；未推送）

- 调度与预算：新增 `pakt-cli/src/pipeline.rs`，`ReadOptions { threads, max_inflight_mem_kib }` 默认/顺序为 `threads=1`；显式多线程 CLI 使用桌面 96 MiB 窗口预算（98,304 KiB）；`effective_slots = max(1, min(threads, total_bricks, 64, floor(budget / single_brick_limit_kib)))`，24 MiB 单砖下最多 4 槽。`for_each_ordered` 用 `VecDeque` 任务队列 + 槽位结果数组与短临界区 `Mutex`/`Condvar`，worker 写自有槽位、无阻塞结果 channel；`capacity<=1` 内联调用线程不建 worker。
- 取消与异常：出错/消费失败时关闭窗口、清队并等待 `thread::scope` 内全部 worker join 后返回；`catch_unwind` + `SlotGuard` 防槽位悬挂，worker panic/guard abort 映射 `E_FORMAT`（`brick worker panicked during decode` / `brick worker aborted before publishing a result`），`spawn_scoped` 创建失败（含部分启动）映射 `E_LOCAL_BUDGET`（`failed to spawn brick worker thread`），不新增错误码。worker 栈为平台默认未设置（`platform_default_unset`）。
- 校验与提取：`verify_archive_source_with_options` 按砖号递增消费并保持前置加载与后置 Merkle→extent/SOLID→`content_hash`→`--expect-root` 顺序；旧全档校验入口保持单线程包装。`ArchiveReader::stream_file_with_options` 按成员内最大连续同砖 extent 段（decode run）预取，写盘仍由调用线程按 extents 顺序、错误按 extents/run 顺序；`stream_file` 保持单线程包装；单遍 `content_hash` 仍由协调线程按砖序串行更新。
- CLI：`verify`/`list`/`extract` 新增 `[--threads N]`（缺省 1；仅接受非空纯数字且 `>=1`，缺值/重复/非法均 `E_ARG` exit 2）；其他命令拒绝；`extract` 无成员走多线程全档校验后顺序落盘，带成员走流式预取；help/USAGE 同步。
- 测试：新增 pipeline 7 项（预算/槽位上限、顺序与并发上限、内联调用线程、高砖先错仍返回低砖错、worker panic、线程创建失败注入、消费错误停止派发）、stream 4 项（Store/PaktLZ/过滤器/字典/SOLID/哈希下 1/2/3/4/8/64 线程一致、源并发计数、同步屏障故障源顺序、reader 预取/非砖号 extent/损坏第二 run/取消）、CLI 集成 1 项（12 MiB+123 B 多砖、1/2/4 线程输出一致、参数与篡改错误一致）；工作区 **239 passed, 0 failed**（较 S6 +12）。
- S7c 证据：新增 `examples/archive_threads_probe.rs` 与 `tools/bench_m2_s7_threads.py`；原始 JSON `docs/bench-results/m2/m2-s7-threads-local-20261223.json`（54.6 MB 多砖派生语料，PaktLZ 默认/无哈希 15 砖、XZ 8 砖，1/2/4/8 线程 × 5 对新进程 × probe/CLI verify/全量 extract/按成员 extract）：有效槽 1/2/4/4、worker 0/2/4/4；PaktLZ 默认哈希 probe 178.6/106.1/73.0/73.7 ms、CLI verify 198.8/131.0/97.9/96.7 ms、全量 extract 388.2/250.3/183.5/183.8 ms；XZ probe 506.1/285.5/184.8/187.0 ms、CLI verify 536.1/315.1/205.1/211.6 ms；PaktLZ t4 RSS 28,384 KiB/堆 24,751.8 KiB、XZ t4 RSS 78,692 KiB/堆 80,559.8 KiB（均低于 98,304 KiB 窗口预留上界，但预算不是 RSS 上限）。
- fuzz：`fuzz-manifest-multibrick` 可选第 3 参数 `threads`；最终 release 单线程 10^6 `status=ok`（6033 ms），threads=2/4 各 10^5 `status=ok`（898/928 ms），记录见 `docs/fuzz记录-m2-s7.md`。
- 本地门禁（Windows rustc 1.100.1/MSVC）：fmt、workspace clippy（`-D warnings`）、workspace tests **239 passed, 0 failed**、release CLI/探针/fuzz、Rust/Python 向量 v0–v6、`cargo deny check`、`cargo audit --deny warnings`（82 依赖、0 告警）、`actionlint` 通过；无新增依赖，`Cargo.toml`/`Cargo.lock`、冻结规范与向量未变。
- S7c 10 GiB 补证（2026-12-23）：按冻结 `m1-10gib` 语料（743 文件、10,737,745,920 B、aggregate SHA-256 `77abad6f…487d8`）重生成并打包默认哈希明文 STORE 归档（10,743,121,055 B、749 entries、1,282 砖），用 `tools/bench_m2_s7_threads.py` 完成 1/2/4/8 线程 × 5 对 × 4 操作（probe/CLI verify、全量 extract、按成员 extract）共 80 个新进程样本；原始 JSON `docs/bench-results/m2/m2-s7-threads-10gib-20261223.json`。t4 vs t1 probe verify 中位 10,437.6 vs 31,602.5 ms（约 3.03×），CLI verify 10,285.3 vs 31,568.2 ms（约 3.07×），全量 extract 74,597.9 vs 106,112.9 ms（约 1.42×，写盘单线程与共享 VM 波动）；按成员提取约 58–60 ms 无并行收益；t4 峰值 RSS 中位 72,208.0 KiB（最大 75,652.0）/堆 74,208.6 KiB（最大 78,300.7）低于 98,304 KiB 窗口上界（但预算非 RSS 上限）；一次 t4 全量提取逐文件聚合 SHA-256 与冻结语料一致。S7c 本地证据闭合；仍待推送 CI 闭合。
- 未闭合边界：Android/macOS/iOS 仅源级可移植未编译未实机；移动端低内存预算/本地单砖上限/SAF FD 接入未实现；`content_hash` 串行更新、交错布局顺序回退、提取无跨文件预取等边界见 `docs/M2-S7实现与证据记录-v1.md`；本轮未推送。

### M2-S7 F5 并行内容哈希攻关（2026-12-23，实验后回退；仅文档/证据）

- 针对 F5「单遍 `content_hash` 协调线程串行更新」做了未提交实验：基于 `blake3 1.8.9` hazmat 实现固定对齐块非根 CV + canonical 根树合并、跨砖块补齐、worker 块元数据/完整性校验与坏结果串行回退；局部单测（hash 6、`pakt-cli --lib` 103）通过，但未进入全量门禁，按结论整体回退，源码保持 `6a11118` 的协调线程串行更新语义。
- 原始探针 `docs/bench-results/m2/m2-s7-f5-parallel-hash-probe-20261223.json`（Windows 共享 VM，5/7 对 ABBA 交替，`verify_internal_nanos`）：PaktLZ 54.6 MB t4 串行 57.611 ms vs worker 并行 57.082 ms（约 −0.9%，范围重叠）；STORE 1 GiB t4 串行 860.185 ms vs 并行 851.400 ms（约 −1.0%，范围重叠），带哈希仍比无哈希 789.767 ms 高约 70–74 ms；STORE 1 GiB t1 哈希 2,557.501 ms vs 无哈希 2,269.264 ms（串行哈希约 288 ms）。结论为协调线程并行化收益在噪声内且增加数百行复杂度，回退；F5 留作条件触发项，详见 `docs/M2-S7-F5并行内容哈希攻关记录-v1.md`。
- 本轮仅新增文档与证据 JSON，未改源码、规范、向量或依赖；F5 攻关记录成文时未重跑 `m1-10gib` 回归，其后 S7c 已完成 10 GiB 五轮回归（见上条），S7c 本地证据闭合；未开始 M2-S8，未推送。

### M2-S6 竞争编码/整砖预算、默认 `content_hash`、KDF 重标定与 `vectors/v6`（2026-12-22，本地完成；未推送）

- 默认策略收口：按 D-M2-09 官方编码器默认写出 `content_hash`（`M1PackOptions::default().content_hash=true`）；`pack` 新增 `--no-content-hash` 显式退出，`--content-hash`/`--no-content-hash` 重复或同时出现返回 `E_ARG`（exit 2）；M0 v0.10b 金标构造器保持原 KDF/原字节，`vectors/v3` 构造器显式 `content_hash:false` 以保持冻结字节，`vectors/v0`、`v1`、`v2`、`v4`、`v5` 未改。
- 竞争策略 META 收口：维持不扩展固定 META 结构；`--compete` 写入 `META.tier_id=2`，各帧头记录实际 codec/filter 链，复现需相同输入与显式参数；固定元数据下逐字节可复现测试作为 M2-A5 记录。
- KDF D-M2-12 调参：`bench kdf` desktop 档与 `pack` 默认口令槽统一为 **256 MiB/t4/p2**；新 5 次实测 `docs/bench-results/m2/m2-s6-kdf.json` 中位 min 89.352 / android 126.430 / **desktop 669.161（[500,1000] ms，`within_target=true`）** / paranoid 2785.424 ms；旧 128 MiB/t3/p2 242.603 ms 证据保留为 `m2-s6-kdf-pre-retune.json`。KeySlot 自描述参数，旧 64 MiB/t2/p1 归档仍可解锁。新增默认 KDF 参数单测；`Cargo.toml` 增加 `[profile.dev.package.argon2] opt-level = 3` 控制调试测试耗时（`Cargo.lock` 未变）。
- 整砖解码内存预算：统一公式覆盖密文/明文并存、codec 工作集、DICTS 表、SHUFFLE 位图与多帧输出；编码器按预算拆砖/回退，解码端分配前预检超限返回 `E_LOCAL_BUDGET`。默认哈希生效后最终 release 二进制复测 `m2-s6-archive-budget-default.json`/`m2-s6-archive-budget-stress.json`：固定语料堆峰值 20,933.28/21,181.28 KiB，低可压缩单帧 20,553.20 KiB、双 4 MiB 拆两砖 12,361.52 KiB（均 ≤24,576 KiB）；默认哈希前样本保留为 `…-pre-default-hash.json`。
- 向量与独立校验：`crates/pakt-conformance/src/vectors_v6.rs` 生成 `vectors/v6/`（V6.00 默认哈希归档 25,951 B/6 砖/`hashed_files=3`、V6.01 退出归档 21,807 B/5 砖/`hashed_files=0`，含 `MANIFEST.txt`/`README.md`）；新增 `tools/verify_vectors_v6.py`（不调用 Rust，独立校验超块/目录/槽/MAC/Merkle/砖/清单/META/文件哈希与多 extent 重组）→ `ALL 2 V6 VECTORS OK`；Rust `check vectors/v6` → `ALL 2 VECTORS OK`。
- CI/工具：`.github/workflows/ci.yml` 接入 Rust/Python v6 校验，内容哈希 smoke 改为 `pack` 默认写出（`verify_content_hash.py` 校验）；`tools/bench_m2_s6_hash_large.py` 改为默认开启/`--no-content-hash` 对照以便复跑；`tools/verify_content_hash.py` 文档同步。`actionlint` 通过。
- 本地门禁（Windows rustc 1.100.1/MSVC，最终代码）：fmt/clippy（`-D warnings`）通过；workspace tests **227 passed, 0 failed**（pakt-cli 88 + CLI 集成 22 + codec 互操作 2 + conformance 16 + crypto 30 + filters 7 + spec 58 + 属性 4）；release workspace 构建；Rust 向量 v0 13/13、v1 1/1、v2 3/3、v3 3/3、v4 2/2、v5 3/3、v6 2/2；独立 Python v0–v6 全通过；`verify_content_hash.py` 默认哈希 smoke 与 `--no-content-hash` 打包通过；`cargo deny check`、`cargo audit --deny warnings`、`actionlint`、`git diff --check` 通过；无新增依赖、`Cargo.lock` 未变。
- 边界：10 GiB 哈希 A/B 仍是单机明文 STORE 证据，不重算为新默认归档的独立基准；KDF 256 MiB 为本机标定、低内存 Android/弱设备需后续显式档位与跨设备评估；0x02 HC 编码器未实现不变；本轮未推送（本地为主）。

### M2-S5 DICTS/SOLID、原始字典、`--dict auto`/`--isolate`/`--dedupe` 与 `vectors/v3`（2026-12-22，本地完成；未推送）

- 先冻结再落地：`docs/Pakt-M2-勘误-v0.2.md` E-M2-12 冻结帧 `codec_params[0]`/`dict_ref`、DICTS/SOLID 字节与跨表约束、`--dict auto` 阈值/训练/固实组布局、`--isolate`/`--dedupe` 边界与 `vectors/v3` 交付项；未改规格既有字节、PZL1 位流与 `vectors/v0`、`v1`、`v2`、`v4`、`v5`。
- 规范层：`pakt-spec::manifest` 完成 SOLID/DICTS 编解码与 `encode_manifest_with_extensions`（重复/乱序 `E_CANON`，非法形状/未配对节 `E_FORMAT`）；`pakt-spec::frame` 增加 `dict_ref`，`dict_ref=0` 仍写 `param_count=0` 保持旧字节；`decode_m1` 保留旧严格语义（v5 非零参数负向继续 `E_CODEC`），新增 `decode_m1_with_dict` 供 M2-S5 解析（`param_count` 0/1，`STORE/XZ` 带参 `E_FRAME`，`param_count>1` `E_FRAME`）。
- 字典与流式：`paktlz::encode_fast_with_dict`（空字典与 `encode_fast` 相同、超窗 `E_CODEC`）与 ZSTD 原始内容字典接入 `codec.rs`；`layout::decode_dictionary_frame` 要求字典砖为单帧无过滤 STORE；`parse_brick_frames_with_dicts` 无 DICTS/越界 `E_FORMAT`、codec 不匹配 `E_CODEC`、单帧路径拒绝 `dict_ref != 0`。`stream` 新增 `M1ArchivePlan`/`M1StreamingArchive::new_with_plan`、`decide_dict_auto`（64 个 / ≥1 MiB / ≥30% 及 disabled/isolate/codec/seek/数量/字节/占比回退）、`train_shared_dictionary`（≤8 MiB 语料 → ≤128 KiB 字典）、字典砖 brick0 + `dict_ref=1`、固实组按成员边界切帧且每帧独占一砖；`validate_manifest_against_superblock`、`verify_archive_source_full`、`ArchiveReader`、`verify_and_open` 支持带字典固实归档校验与随机提取（提取先载字典砖、成员至多解 1 帧）；修复固实成员 `member_brick` 作用域 bug。
- CLI 与测试：`pack` 新增 `--dict auto`（其他值/重复 `E_ARG`）、`--isolate`、`--dedupe`；`--isolate --dedupe` 报 `E_ARG` exit 2；`--dedupe` 单独在 M2 为 no-op；`--dict auto` 触发 training+一个固实组，回退打印 `--dict auto fallback: <reason>` 且保持默认字节；先喂固实成员再普通文件。新增 `streaming_dict_solid_plan_roundtrips_and_verifies_random_access`、`dict_auto_decisions_cover_thresholds_and_isolation`、`dict_ref_rejects_missing_out_of_range_and_codec_mismatch`、PaktLZ 字典单测与 CLI `cli_dict_auto_trigger_and_fallback_contracts`。
- 向量与 fuzz：`vectors/v3/` 落盘 V3.00（DICTS/SOLID 清单精确字节/哈希、7 节负向 + 9 跨表负向）、V3.01（帧 `dict_ref`/参数头 5 正 5 负、旧严格映射标记）、V3.02（确定性带字典 3 成员固实 PaktLZ 归档，3 砖）；`tools/verify_vectors_v3.py` 独立 Python 重编码清单、手解帧头、解密并验证 AEAD/目录/槽/Merkle/MAC/清单/PZL1 字典解码（不调用 Rust）→ PASS。新增 `fuzz-dict-solid`，扩展 `fuzz-paktlz`（字典解码 + `encode_fast_with_dict` 往返断言）与 `fuzz-manifest-multibrick`（加入 v3 归档种子）；三入口各 `10^6` 次 0 panic。
- CI/文档/门禁：`.github/workflows/ci.yml` 扩展 Rust `check vectors/v3` 与独立 Python `verify_vectors_v3.py vectors/v3`；同步 `docs/M2范围冻结-v1.md`（S5 本地完成）、`docs/Pakt-M2-勘误-v0.2.md`（E-M2-12 落实记录/兼容层）、`docs/错误码负向覆盖表-v2.md`、README、本文件、`docs/开发进度.md`。本地门禁（Windows rustc 1.100.1/MSVC）：fmt/clippy/test（**211 passed, 0 failed**：pakt-cli 单测 76 + CLI 集成 19 + codec 互操作 2 + conformance 15 + crypto 30 + pakt-filters 7 + pakt-spec 58 + 属性 4）、release workspace、Rust 向量 v0 13/13+v1 1/1+v2 3/3+v3 3/3+v4 2/2+v5 3/3、独立 Python 全通过、三入口 fuzz 10^6、`cargo deny check`、`cargo audit --deny warnings`、`actionlint` 全过；无新增依赖，`Cargo.lock` 未变。
- 边界：`--dedupe` 单独仅接受参数、M2 不实现去重；`--dict auto --isolate` 走回退无字典/无固实组；不可 seek 的 `--dict auto` 仅库函数单测覆盖；固实成员随机提取不重算整档 Merkle 根/不检测未选砖篡改（M1 E10 延续）；0x02 HC 编码器未实现不变；本轮未推送（本地为主）。

### M2-S4 PaktLZ 0x01 FAST 编码器、CLI `--codec paktlz`/`bench codec` 与 G1 基准（2026-12-22，本地完成；未推送）

- 先冻结口径再收尾：`docs/Pakt-M2-勘误-v0.2.md` 新增 E-M2-11（不改 E-M2-02 冻结 PZL1 位流），明确 `pack --codec paktlz` → 0x01/`tier_id=1`/4 MiB 帧/`window_log=23`（8 MiB 窗口）/`max_decoder_mem_kib=24,576`、编码器确定性策略（512 KiB 目标块、4 B 哈希链深 64、rep0..rep3、最小匹配 4/rep 3、一步懒惰、逐块 order0/order1 选小）、`bench codec` JSON 契约与 G1 体积单调口径（≤1.30 达标、<1.15 优于目标带）。
- 实现：`crates/pakt-cli/src/paktlz.rs` 新增 `encode_fast(raw)` 与 5 个单测；`codec.rs` 新增 `M1Codec::PaktLz`（0x01 编解码、0x02 仅解码）与 4 MiB 帧限；`archive.rs`/`stream.rs`/`layout.rs`/`cmd/pack.rs` 接入；`cmd/bench.rs` 新增 `bench codec --input FILE --codec paktlz [--runs N] [--json]`（4 MiB 切帧、逐帧编解码一致性、原始样本/中位）；`cli.rs` 用法同步；`tests/cli.rs` codec 往返覆盖 paktlz 并新增 `bench codec` JSON 契约/参数错误集成测试；`examples/mem_probe.rs` 支持 paktlz。无新增第三方 crate，`Cargo.lock` 未变。
- 语料与证据：新增 `tools/gen_m2_codec_corpus.py`（确定性 55 文件 / 13,652,786 B，聚合 SHA-256 `3fa471ab6c516ef609b0343e48bb3791555306236afefd6e06b20239bd9876b1`）、`tools/bench_m2_s4.py`、`tools/measure_m2_decoder_mem.ps1`；落盘 `docs/bench-results/m2/{corpus-manifest.json,7z-baseline-mx9.json,m2-s4-g1-bench-20261222.json,decoder-mem-20261222.json}`。7z 26.06 `-mx9` 基线 5,279,118 B 记录一次复用。
- G1 实测（首轮，Windows 10 / i5-10400 / rustc 1.100.1 / release / 单线程热缓存）：解码中位 **515.902 MB/s**；编码中位 1685.742 ms（8.099 MB/s，非门禁项）；PaktLZ 压缩体 5,662,263 B，体积倍数 **1.072577×7z**；CLI roundtrip 归档 5,674,287 B（开销 12,024 B）。解码内存探针 4 MiB raw / 36,929 B 编码帧：5 次 `delta_peak_kib` 中位/最大 4,204 KiB ≤ 24,576 KiB。
- 热路径优化复测（同工作日、本地未推送；覆盖上项数字）：解码端保留 `lit_len==0` 早退、`decode_length`/`ExtraReader::read_bits` 内联与缓存 `bit_len`、按 `LiteralModel` 单态化去除逐 token 枚举分派、literal 剩余量检查、显式 rep 更新、4 B/8 B 匹配短拷贝快路径；编码端将 `PAKTLZ_FAST_MAX_HASH_BITS` 20→22（降低随机碰撞链开销）并补上纯字面量/无匹配流达到 512 KiB 目标时的提前 flush + 测试 `fast_encoder_splits_literal_only_run_at_block_target`；合并 order0 `params` 表与 lane 掩码/`as usize` 等无增益 A/B 已回退。最终 `m2-s4-g1-bench-20261222.json`：解码样本 `[583.480, 573.847, 575.106, 584.920, 584.777]` MB/s，中位 **583.480 MB/s**（较首轮 +13.1%，目标 500–1000，PASS）；编码中位 1569.623 ms（8.698 MB/s，非门禁项，较首轮 −6.9%；另次复测 1493.026 ms）；PaktLZ 压缩体 **5,662,132 B**（−131 B），体积倍数 **1.072553×7z**；CLI roundtrip 归档 5,674,287 B（开销 12,155 B）内容一致；解码工作集探针 5 次 `delta_peak_kib` 中位/最大 **4,208 KiB**（4208/4204/4204/4208/4208）。
- 本地门禁（Windows，rustc 1.100.1 / MSVC，最终格式化后代码）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo test --workspace --locked --offline`（**202 passed, 0 failed**：pakt-cli 单测 71 + CLI 集成 18 + codec 互操作 2 + conformance 14 + crypto 30 + pakt-filters 7 + pakt-spec 56 + 属性 4；较 M2-S3 +7）、release CLI/fuzz 构建、Rust 向量 v0 13/13 + v1 1/1 + v2 3/3 + v4 2/2 + v5 3/3、独立 Python 全向量通过、`fuzz-paktlz` 10^6 次 0 panic（elapsed 2438 ms）、`cargo deny check` 四类 ok（6 组重复依赖 warning）、`cargo audit --deny warnings`（82 个依赖 crate，0 漏洞告警）、`actionlint .github/workflows/ci.yml` 全部通过；无新增依赖、`Cargo.lock` 未变、冻结向量未改。
- 文档：同步 `docs/M2范围冻结-v1.md`（S4 本地完成与复测数字）、`docs/错误码负向覆盖表-v2.md`（FAST 帧限/`bench codec` 参数负向）、`docs/Pakt-M2-勘误-v0.2.md`（E-M2-11 落实记录、热路径优化复测与边界收尾）、README、本文件、`docs/开发进度.md`。未改 `docs/spec-pakt-1.md` 与 `vectors/v0`、`v1`、`v2`、`v4`、`v5`。
- 边界：0x02 PaktLZ-HC 编码器未实现；字面量 order1 选择为表大小预判后实际编码比较；G1 仅证明 0x01 FAST 在固定语料热缓存单核达标，不外推到其他语料/平台；G1 JSON `git.dirty=true`（head `9bcbcd1` + 优化工作区）为提交前事实；首轮 A/B（packed order0 表、单循环 renorm）与复测 A/B（合并 params 表等）均回退已放弃；本轮未推送（本地为主）。

### M2-S3 五个必选过滤器、帧头过滤链、`vectors/v5` 与独立校验（2026-12-22，本地完成；未推送）

- 先冻结再实现：`docs/Pakt-M2-勘误-v0.2.md` E-M2-03.0..03.2 写入公共约定、五个过滤器伪代码、帧头解析顺序/错误映射、冻结样本与负向表，并决定因 `vectors/v2` 已冻结而将过滤器向量另立 `vector_set=v5`（`vectors/v5/`）；实现记录见 E-M2-03.3。未改 `docs/spec-pakt-1.md` 与 `vectors/v0`、`v1`、`v2`、`v4`。
- 新 crate `crates/pakt-filters`（workspace member，`#![forbid(unsafe_code)]`，仅依赖 path `pakt-spec`，无新增第三方 crate；`Cargo.lock` 仅 workspace/path 变化）：`apply`/`invert`/`apply_chain`/`invert_chain` 实现 NONE(0x00)、DELTA(0x01，param 0..3 → stride 1/2/4/8)、SHUFFLE(0x02，param 1..4 → width 2/4/8/16)、BCJ-X86(0x10)、BCJ-ARM64(0x11)；全部长度保持、原地、全输入可逆不 panic。SHUFFLE 用原地循环置换 + `ceil(n/64)*8` B visited 位图（16 MiB 帧上限约 2 MiB），不额外整帧拷贝，尾部字节保持。7 个单测覆盖冻结样本、参数/长度/尾部、参考转置、BCJ 任意尾部、链顺序/最大长度与非法 spec 不改缓冲。
- 帧头与归档/CLI：`pakt-spec` 新增 `FilterSpec`/`FilterChain`（≤8），`FrameHeader` 增加 `filters`；`encode_m1`/`decode_m1`/`validate_m1` 按 `codec_id ‖ flags ‖ filter_count ‖ (id,param)×n ‖ param_count ‖ params ‖ raw_len ‖ body_len` 编解码并严格校验（非法 ID/参数/链长 >8/`frame_flags!=0` → `E_FRAME`，过滤项截断 → `E_TRUNCATED`，非零 codec_params → `E_CODEC`）；M0 `encode`/`decode` 仍拒绝非空过滤链且 `STORE("hello")` 字节不变。`M1PackOptions.filters` 默认空链；数据帧先应用过滤链再 codec 编码、清单帧固定空链；`archive.rs`/`stream.rs`/`layout.rs` 接入编码与逆序解码。`pack` 新增可重复 `--filter <none|delta:0-3|shuffle:1-4|bcj-x86|bcj-arm64>`（≤8，顺序即帧头顺序，非法 `E_ARG` 退出 2），`pack --help` 同步。
- 向量与独立校验：`crates/pakt-conformance/src/vectors_v5.rs` + `pakt-vectors` v5 分支生成 `vectors/v5/`：`v500_filter_algorithms.json`（V5.00，26 个算法用例）、`v501_frame_filter_chain.json`（V5.01，5 个完整帧链：DELTA1+SHUFFLE2、五过滤器全链、8 项链最大、空链、仅 NONE）、`v502_filter_negative_headers.json`（V5.02，19 个头部负向）与 `MANIFEST.txt`/`README.md`。Rust `check vectors/v5` → `ALL 3 VECTORS OK`；`tools/verify_vectors_v5.py` 纯标准库独立重实现五过滤器与帧头解析（不调用 Rust），输出 26/5/19 用例与 `ALL 3 V5 VECTORS OK`。
- fuzz 与 CI：新增 `pakt-fuzz` `fuzz-filters`（变异 `FrameHeader::decode_m1`、单过滤器 ID/参数与 0..10 项随机链往返）；`--profile fuzz` 运行 `target=filters iterations=1000000 seed=0x50414b540000000d elapsed_ms=1160 max_len=2048 status=ok`，0 panic。`.github/workflows/ci.yml` 扩展 Rust `check vectors/v5`、独立 Python `verify_vectors_v5.py vectors/v5` 与 `--filter delta:1 --filter shuffle:2` CLI smoke，`actionlint` 通过。
- 文档：同步 `docs/M2范围冻结-v1.md`（M2-S3 本地完成、`vectors/v5` 交付项）、`docs/Pakt-M2-勘误-v0.2.md`（状态/变更记录/E-M2-03.3 落实记录）、`docs/错误码负向覆盖表-v2.md`（`E_TRUNCATED`/`E_CODEC`/`E_FRAME`/`E_ARG` 过滤器路径与内存边界）、README、本文件、`docs/开发进度.md`。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`（顺带修复新代码 `manual_swap`/`useless_vec`/`collapsible_if` 提示，无行为变化）、`cargo test --workspace --locked`（**195 passed, 0 failed**：pakt-cli 单测 65 + CLI 集成 17 + codec 互操作 2 + conformance 14 + crypto 30 + pakt-filters 7 + spec 56 + 属性 4）、Rust 向量 v0 13/13 + v1 1/1 + v2 3/3 + v4 2/2 + v5 3/3、独立 Python v0 13/13 + v1 1/1 + v2 3/3 + v4 2/2 + v5 3/3、`cargo build --release --locked -p pakt-cli`、`cargo deny check`（四类 ok；6 组重复依赖 warning）、`cargo audit --deny warnings`（82 个依赖 crate，exit 0 无漏洞告警）、`actionlint`、`fuzz-filters` 10^6 次全部通过。
- 边界：本轮未推送（用户明确以本地为主）；BCJ-X86 仅识别 E8/E9 并跳过 5 字节字段、BCJ-ARM64 仅识别字对齐 BL/B（非 xz 完整 BCJ 逐项移植）；`BCJ-RISCV 0x12` 预留拒绝 `E_FRAME`；SHUFFLE visited 位图（≤2 MiB/16 MiB 帧）与编码端过滤后缓冲等过滤器阶段临时工作内存尚未单独计入 `max_decoder_mem_kib` 预检口径，留 M2 内存/基准收口核对；FAST 编码器、压缩率/速度基准、字典/固实组/多线程尚未开始。

### M2-S2 收件人路径：`keygen`/`PAKTKEY1`/bech32/`slot_kind=4`、`vectors/v4` 与独立校验（2026-12-22，本地完成；未推送）

- 依赖与工具链：精确 pin `ml-kem = "=0.3.8"`（`alloc`+`zeroize`）、`x25519-dalek = "=3.0.0"`（`static_secrets`+`zeroize`）、`bech32 = "=0.9.1"`（0.12 有 1023 字符上限，不适用 1957 字符公钥）、`getrandom = "=0.2.17"`；workspace `rust-version` 升至 `1.89`（`ml-kem 0.3.8` MSRV），`Cargo.lock` 更新；无自研密码原语。
- `pakt-crypto`：新增 `identity.rs`（2448 B `PAKTKEY1` 布局与严格解析、FIPS 203 展开 ML-KEM-768 私钥、1216 B 公钥拼接、1957 字符标准 bech32 小写 `pakt1…` 编解码与规范化校验、确定性 ML-KEM 封装辅助；私钥数组用 `Zeroizing` 包裹，`Debug` 只显示公钥前缀）；`derive.rs` 新增 `recipient_kek`（HKDF-SHA-256 salt=0^32、info=`pakt/recipient-kek/v1`‖eph_pk‖ct）；`keyslot.rs` 新增 `slot_kind=4` 确定性/生产封装与解封（X25519 contributory 检查 + ML-KEM-768 + XChaCha20-Poly1305 零 nonce + KeySlot AAD），低阶 X25519 收件人公钥 `E_ARG`，错误身份/篡改槽统一 `E_UNLOCK_FAILED`。
- CLI：新增 `pakt keygen --secret-out FILE [--public-out FILE]`（独占创建、POSIX 0600、拒符号链接与已存在/同路径、stdout 打印一行 `pakt1…`，`--public-out` 写 `pakt1…\n`）；`pack --recipient` 可重复并生成多个收件人槽（1..65535，顺序尝试解封），`verify|list|extract --identity FILE` 解锁；`Secret`/`secret_material` 重构为 `SecretMaterial` 结构并扩展 `unlock_slots` 统一多槽解析；`--plaintext`/`--password`/`--password-file`/`--identity`/`--recipient` 互斥，`PAKT_PASSWORD` 仅在无显式 secret flag 时生效，`pack --identity` 为 `E_ARG`。`PAKTKEY1` 错误码映射：magic→`E_MAGIC`、version→`E_VERSION`、长度/kind/reserved/`H(ek)`→`E_FORMAT`；坏 bech32→`E_ARG`。
- 向量与独立校验：`crates/pakt-conformance/src/vectors_v4.rs` 生成 `vectors/v4/`（V4.00 `PAKTKEY1`/公钥/bech32 + 身份变异与非法输入负向；V4.01 确定性 kind4 槽 + 篡改/错误身份/低阶公钥负向）；`tools/verify_vectors_v4.py` 不调用 Rust，独立实现小写 bech32 编解码/规范化、`PAKTKEY1` 解析与 `H(ek)` 校验，用 pycryptodome ML-KEM/X25519 + HKDF + XChaCha 复算并验证全部负向。
- fuzz：`pakt-fuzz` 新增 `fuzz-recipient` 入口（种子里现场生成 `PAKTKEY1`、bech32 与 kind4 槽；变异打 `Identity::from_file_bytes`、`decode_public_key_bech32`、`KeySlot::decode`/`unwrap_recipient_slot`）；`--profile fuzz -- 1000000 0x50414b5400000008` 输出 `iterations=1000000 elapsed_ms=2086 max_len=4096 status=ok`，0 panic。
- CI 与文档：`ci.yml` 的 Rust 向量步骤加入 `check vectors/v4`，独立 Python 步骤加入 `verify_vectors_v4.py`；同步 `docs/M2范围冻结-v1.md`（M2-S2 本地完成）、`docs/Pakt-M2-勘误-v0.2.md`（E-M2-06 落地区段：依赖版本、`--identity`、错误码映射、多槽/输出/权限约定与派生公式）、`docs/错误码负向覆盖表-v2.md`（`PAKTKEY1`/bech32/kind4 槽路径）、README、CHANGELOG、`docs/开发进度.md`。未改 `docs/spec-pakt-1.md`、`vectors/v0/`、`vectors/v1/`。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`（顺带修复 Rust 1.100 新 lint 对既有测试 `chunks_exact`/`manual_is_multiple_of` 的提示，无行为/字节变化）、`cargo test --workspace --locked`（**180 passed, 0 failed**：pakt-cli 单测 63 + CLI 集成 16 + codec 互操作 2 + conformance 12 + crypto 30 + spec 53 + 属性 4）、Rust 向量 v0 13/13 + v1 1/1 + v2 3/3 + v4 2/2、独立 Python v0 13/13 + v1 1/1 + v2 3/3 + v4 2/2、`cargo build --release --locked -p pakt-cli`、`cargo deny check`（四类 ok；6 组重复依赖 warning：block-buffer/cpufeatures/crypto-common/digest/rand_core/sha2）、`cargo audit --deny warnings`（81 个依赖 crate，exit 0 无漏洞告警）、`actionlint .github/workflows/ci.yml`、`fuzz-recipient` 10^6 次全部通过。
- 边界：本轮未推送（本地为主）；POSIX 私钥 0600 与符号链接拒绝专项单测为 `cfg(unix)`，本地 Windows 未编译执行，待 Linux CI 验证；错误私钥/篡改槽语义不区分原因（防 oracle）；1.0 仍不提供口令加密私钥文件；`vectors/v4` 只证明格式/密码路径正确性，不代表多收件人性能基准。

### M2-S1 PaktLZ PZL1 位流冻结、共用解码器、`vectors/v2` 与确定性 fuzz（2026-12-22，本地完成；未推送）

- 先冻结字节规范：`docs/Pakt-M2-勘误-v0.2.md` E-M2-02 写入完整 PZL1 位流定义（`PZL1` 流头 `magic/flags/window_log/block_count`；每块 `seq_count/literal_count/literal_model/extra_len/extra_bytes`；阶 0 256×u16 表与阶 1 稀疏上下文行表及确定性归一化；4 lane rANS 状态/游标收尾；长度/距离符号与 rep MTF；extra LSB-first 与零 padding；跨块历史/rep、预算估算与 `E_FRAME`/`E_LOCAL_BUDGET`/`E_RAW_LEN`/`E_CODEC` 映射），之后才写实现与生成向量。
- `pakt-cli/src/paktlz.rs`：新增 0x01/0x02 共用解码器 `decode(body, raw_len, dict, limit_kib)`（M2-S1 无字典接入，预留可选 dict 历史并计预算；按序即时输出，不做跨帧状态）与确定性参考 fixture 编码器 `encode_fixture_blocks`（仅向量/单测辅助，明确不是 M2-S4 FAST 压缩器）；`codec.rs` 分派 0x01/0x02、`pakt-spec::frame` 支持两 codec 帧头与空/单零参数规则、`layout.rs` 接入帧解码并新增 PaktLZ 双 codec 测试。
- 向量与独立校验：`crates/pakt-conformance/src/vectors_v2.rs` 生成 `vectors/v2/` 3 条冻结向量（V2.00 字面量阶 0；V2.01 匹配/rep/extra；V2.02 阶 1+多块、codec_id 0x02），各含 body/raw hex 与 SHA-256；新增 `tools/verify_vectors_v2.py`（stdlib-only，独立重解析 PZL1 与 MANIFEST，含 bad magic/flags/window/尾随/截断/raw_len+1 负向 smoke）。
- fuzz 与负向：`pakt-fuzz` 新增 `fuzz_paktlz` 入口，运行时用参考编码器生成 literal/match/order1 种子并变异输入，覆盖 `decode_frame_body` 与 `paktlz::decode`、随机 raw_len/budget/codec_id；`--profile fuzz` 运行 `10^6` 次 → `iterations=1000000 elapsed_ms=5889 max_len=8192 status=ok`。PaktLZ 负向单测覆盖流头/trailing/截断/零块、表和非/非法 model/extra_len、缺 order1 context 行、距离超窗、extra 非零 padding、保留距离符号 30、未初始化 rep、预算预检、bad raw_len 与非法 fixture 形状。
- CI 与文档：`.github/workflows/ci.yml` 的 Rust 向量步骤扩展 `check vectors/v2`，独立 Python 步骤扩展 `verify_vectors_v2.py`；同步 `docs/M2范围冻结-v1.md`（M2-S1 本地完成）、`docs/错误码负向覆盖表-v2.md`（PaktLZ 路径）、`docs/Pakt-M2-勘误-v0.2.md` 落地记录、README、CHANGELOG、`docs/开发进度.md`。未改动冻结字节 `docs/spec-pakt-1.md`、`vectors/v0/`、`vectors/v1/`。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`（**172 passed, 0 failed**：pakt-cli 单测 63 + CLI 集成 15 + codec 互操作 2 + conformance 11 + crypto 24 + spec 53 + 属性 4）、Rust 向量 v0 13/13 + v1 1/1 + v2 3/3、独立 Python v0 13/13 + v1 1/1 + v2 3/3、`cargo build --release --locked -p pakt-cli`、`cargo deny check`（四类 ok，既有 5 组重复依赖 warning）、`cargo audit --deny warnings`（55 包 0 漏洞）、`actionlint .github/workflows/ci.yml`、`fuzz-paktlz` 构建与 10^6 次运行全部通过。
- 边界：本轮未推送；`vectors/v2` 是格式/解码正确性向量而非压缩率基准（阶 0 表固定 256×u16，短输入 body 大于 raw），PaktLZ 相对 ZSTD/XZ/7z 的定位与优势仍待 M2-S4 FAST 编码器 + `m2-codec-v1` 语料实测；M2-S1 不做字典、过滤器、竞争编码和多线程。

### M2-S0 范围冻结与 M1 CI 收尾（2026-12-22）

- M1 最终收尾：`33102e3`（S6a `1c247b5`、S6b `33102e3`）已推送；2026-12-22 用户确认 GitHub Actions 双平台 + supply-chain 三作业全绿（未记录 run ID，不补造）；`docs/M1签核记录-v1.md` A10 改 PASS、D-M1-1 关闭，M1-A1..A12 全部关闭。
- 新增 `docs/M2范围冻结-v1.md`：冻结 M2 目标/范围、D-M2-01..12、M2-A1..A11 验收表、M2-S0..S8 小步拆分、基准契约（`m1-10gib` 回归 + `m2-codec-v1` 固定语料、原始 JSON + 5 次中位、FAST/BALANCED 目标）、非目标、风险与交付物；确定 M2a 压缩竞争力 / M2b 收件人路径两条独立交付线，PaktLZ FAST 6 周门禁失败可先收口 keygen/收件人槽、FAST 暂用 Zstd 的降级预案。
- 新增 `docs/Pakt-M2-勘误-v0.2.md`：登记 M2 实施边界 E-M2-01..10；明确 PaktLZ 0x01/0x02 位流逐字节规范（头/块、LZ77 token、rANS 阶 0/1 表、序列化、窗口/结束条件）待 M2-S1 实施前冻结，冻结前不写实现/不产 `vectors/v2`；冻结过滤器参数/链顺序、竞争编码 tie-break、DICTS/SOLID/`--dict auto`/`--isolate`、keygen/`PAKTKEY1`/bech32/`slot_kind=4`、`--threads` 默认 1、`content_hash` 默认写出、预算/KDF 收口、向量/独立校验/fuzz 纪律与降级触发。
- 同步 `README.md`、`docs/开发进度.md`、`docs/M1签核记录-v1.md`、`docs/M1范围冻结-v1.md`、`docs/M2交接清单-v1.md`；无代码/依赖/冻结字节变更（`docs/spec-pakt-1.md`、`vectors/v0/`、`vectors/v1/` 未改）。
- 本地基线复跑（Windows，rustc 1.100.1 / MSVC）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`（**157 passed, 0 failed**）、Rust 向量 v0 13/13 + v1 1/1、独立 Python v0 13/13 + v1 1/1、`cargo build --release --locked -p pakt-cli`、`cargo deny check`（四类 ok，既有重复依赖 warning）、`cargo audit --deny warnings`（55 包 0 漏洞）、`actionlint .github/workflows/ci.yml` 全部通过；下一小步 M2-S1 PaktLZ 位流冻结 + 解码器/向量。

## M1（2026-12-22 ~ ）— 可用归档 MVP

### M1-S6b 独立 Python v1 校验、签核与 M2 交接（2026-12-22）

- 新增 `tools/verify_vectors_v1.py`：不调用 Pakt Rust 代码，独立重解析 V1.00 归档（尾部主/镜像超块、CRC32C、KeySlot 区、BrickDirectory、BrickHeader、XChaCha20-Poly1305、M1 帧/多帧 STORE、两砖清单切片、META/FILES/EXTENTS、文件数据、Merkle 根、目录/槽哈希、`sb_mac`、SHA-256、`MANIFEST.txt`）；本地临时干净 venv（仅锁定 `tools/requirements.txt`）输出 `ALL 1 V1 VECTORS OK`，v0 仍 `ALL 13 VECTORS OK`。
- `.github/workflows/ci.yml`：clean venv 独立 Python 步骤扩展为 v0+v1 双脚本执行，补齐 M1-A10 的独立 Python v1 验收缺口。
- `docs/错误码负向覆盖表-v2.md`：更新 `E_HASH_MISMATCH` 行（S6a `content_hash` 三条读取路径负向用例）并删除旧未覆盖缺口描述；明确编码器仍不默认写 `content_hash` 的 1.0 决策边界。
- 新增 `docs/M1签核记录-v1.md`（A1–A12 逐项证据、本地门禁、边界与 CI 确认记录）与 `docs/M2交接清单-v1.md`（基线/资产/M2 候选/非目标/建议小步/风险）；同步 `docs/M1范围冻结-v1.md` S6 状态、`docs/Pakt-M1-勘误-v0.1.md` 状态备注、`README.md`、`docs/开发进度.md`。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：fmt、clippy `-D warnings`、157 tests、vectors v0/v1、独立 Python v0/v1、release CLI 构建、`cargo deny check`、`cargo audit --deny warnings`（55 包 0 漏洞）、actionlint 全通过；无字节变更、无新增依赖。**推送与 CI**：已于 2026-12-22 推送 `33102e3`，用户确认 GitHub Actions 双平台 + supply-chain 全绿（未记录 run ID），M1-A10 关闭。

### M1-S6a 确定性 fuzz 扩展与 `content_hash` 负向用例（2026-12-22）

- `pakt-fuzz` 新增 3 个确定性变异入口并各运行 `10^6` 次无 panic：`fuzz-codec-passthrough`（ZSTD/XZ 透传解码）、`fuzz-multiframe`（多帧解析/单帧解码）、`fuzz-manifest-multibrick`（内存/流式全档校验；新增 V1.00 多砖清单种子 `seeds/archive_v100.bin`）；原 M0 四个入口同步复跑各 `10^6` 次，合计 7 个入口 / 7,000,000 次输入，0 panic；证据 `docs/fuzz记录-m1.md` + `docs/fuzz-raw-m1.txt`。明确口径为确定性变异，不宣称 coverage-guided 24h。
- `pakt-cli` 新增 `m1_file_content_hash_matches_and_mismatch_are_enforced`：构造携带 `content_hash` 的明文归档，验证正确哈希在 `verify_and_open` / `verify_archive_source_full` / `ArchiveReader::stream_file` 通过，翻转后三条路径均返回 `E_HASH_MISMATCH`；测试总数 156 → **157**。
- 工具脚本：`tools/gen_fuzz_seeds.py` 增加从 `vectors/v1/v100_manifest_multibrick.json` 生成 `archive_v100.bin`；`pakt-fuzz` 增加对 `pakt-cli` 的 path 依赖（无新增第三方 crate）。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：fmt、clippy `-D warnings`、157 tests、vectors v0 13/13、v1 1/1、release CLI 构建、`cargo deny check`、`cargo audit --deny warnings`（55 包 0 漏洞）、actionlint、`--profile fuzz` 构建与 7 入口 fuzz 全通过。M1-S6 其余内容（签核记录、M2 交接清单、最终双平台 CI）待后续小步完成。

### M1-S5 流式大归档、按成员随机提取、`bench kdf` 与 10 GiB 语料基准（2026-12-22）

- 流式归档与 CLI 大档支持：
  - 新增 `pakt-cli/src/stream.rs`：`M1StreamingArchive<W: Write>` 元数据先行、逐文件 1 MiB 缓冲流式编码（切片/装砖/清单规则与内存 builder 一致，单测验证同参数输出逐字节相同）；`verify_archive_source_full` 按位置读逐砖校验并只保留每砖帧边界/Merkle 叶/清单元数据；`ArchiveReader<S: BrickSource>` 提供清单/全档/按成员读取与目标砖缓存。
  - `pack` 改为先收集规范排序元数据，再流式编码到同目录 `.pakt-tmp-*`，`sync_all` 后原子改名；失败清理临时文件。CLI 解除旧 32 MiB 总输入上限与 64 MiB 整档读取上限；库层内存 builder 保留 32 MiB 总输入上限作小档/测试防御，不影响格式与 CLI。`inspect`/`list`/`verify`/`extract` 改用 `FileSource` 位置读/流式路径；`pakt-crypto/src/hash.rs` 增加增量 `KeyedHasher`。
  - `extract ARCHIVE -C DIR [MEMBER]...`：无 `MEMBER` 时先全档 verify（含 Merkle 根）再流式落盘全部条目；有 `MEMBER` 时按精确清单路径仅校验/落盘所选普通文件（成员不存在/目录/重复在建输出目录前返回 `E_ARG` 退出 2），只读目录/清单/目标砖，不重算整档 Merkle 根；完整性边界与失败语义记入勘误 E10。
  - 新增 `pakt bench kdf [--tier <min|android|desktop|paranoid>]... [--runs N] [--json]`（默认 `desktop,android,paranoid`，runs=1，runs 1..=100；重复 tier/未知参数 `E_ARG`；JSON 含原始 samples、median、target 与 `within_target`）。
- 测试：workspace **156 passed, 0 failed**（`pakt-cli` 单测 48 [+6：stream 4、bench 2] + CLI 集成 15 [+3：65 MiB 单文件超旧上限往返、按成员隔离/E_ARG、bench kdf JSON/重复 tier] + codec 互操作 2 + `pakt-conformance` 10 + `pakt-crypto` 24 + `pakt-spec` 53 + 属性 4；较 S4 +9）；`hash.rs` 增量哈希断言并入现有 crypto 测试（总数不变）。流式单测覆盖：编码逐字节一致、随机读只读目录/清单/目标砖、未选砖篡改不被选中模式检测、全档校验篡改拒绝与往返。
- 10 GiB 混合语料基准（`tools/gen_m1_s5_corpus.py` + `tools/bench_m1_s5.py`，release CLI，本地 Windows NTFS 临时目录；原始证据 `docs/bench-results/m1/s5-bench-20261222.json`）：
  - 语料：743 文件 / 10,737,745,920 B（10 GiB + 320 KiB），组成 logs 320×16 MiB、json 160×16 MiB、bin 256×4 MiB、zeros 1×1280 MiB、random 1×256 MiB、probe 5×64 KiB；逐文件与 aggregate SHA-256 `77abad6f14fa02725fcf1cb5ebe0d080412f57196af3ab43be7a2b6e668487d8`；1 次生成 34.857 s。
  - STORE：归档 10,743,096,479 B；pack **37,164.099 ms（37.2 s）**（峰值 RSS 47.7 MiB）；verify **32,889.131 ms（32.9 s）**（峰值 RSS 38.7 MiB）；随机提取 1 次热身 + 5 次轮换 `probe/p0..p4.txt` 中位 **33.814 ms**（目标 <100 ms：达标；样本 33.755, 34.161, 33.814, 33.572, 33.897 ms）；全量 extract（含内部全档 verify）**73,859.2 ms（1.2 min）**（峰值 RSS 46.8 MiB），解压树 743 文件/10 GiB 与语料逐文件 SHA-256 一致。
  - XZ：归档 277,456,031 B；pack **1,992,393.699 ms（33.2 min）**（峰值 RSS 129.8 MiB）；verify **38,035.145 ms（38.0 s）**（峰值 RSS 39.3 MiB）；随机提取中位 **37.382 ms**（目标 <100 ms：达标；样本 37.382, 35.861, 38.074, 36.987, 37.525 ms）；全量 extract **88,807.607 ms（1.5 min）**（峰值 RSS 47.5 MiB），解压树逐文件 SHA-256 一致。
  - 口径：随机提取为热页缓存下 CLI 子进程 wall-clock（含进程启动、归档读取、单文件落盘/fsync），不扣除缓存；峰值 RSS 为 Windows `GetProcessMemoryInfo.PeakWorkingSetSize` 整进程工作集，**不等同于** `max_decoder_mem_kib` 的单帧解码增量口径（S4 8 MiB 探针中位 zstd 8,452 KiB / XZ 17,588 KiB，见 `decoder-mem-20261222.json`）。XZ 10 GiB 打包受纯 Rust LZMA2 预设 6 速度限制（约数 MB/s，pack 耗时显著长于 STORE），未设置吞吐门槛。
- KDF 实测（`docs/bench-results/m1/s5-kdf-20261222.json`，`--runs 5`）：min 中位 81.648 ms（64 MiB/t2/p1）、android 117.091 ms（64 MiB/t3/p2）、desktop **240.602 ms**（128 MiB/t3/p2；目标窗口 [500,1000] ms，`within_target=false`，低于下限）、paranoid 2661.358 ms（1 GiB/t4/p4）。如实披露 desktop 偏快未落目标区间；本步未改 `pack` 默认口令档参数，档位标定留 1.0 签核前决策。
- 文档与边界：新增 `docs/Pakt-M1-勘误-v0.1.md` E10（流式打包/全档校验/按成员提取语义与完整性边界）与 `docs/错误码负向覆盖表-v2.md`（补全 M1 新运行时路径）；同步 README、`docs/M1范围冻结-v1.md`（S4 完成 CI 全绿、S5 本地门禁完成）、`docs/开发进度.md`。冻结规格 `docs/spec-pakt-1.md` 与 `vectors/v0/` 未改，未新增 `vectors/v1` 条目；无新增依赖。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`（156 passed）、`vectors/v0` 13/13、`vectors/v1` 1/1、release CLI 三 codec 冒烟、`cargo deny check`、`cargo audit --deny warnings`、`actionlint` 全绿（详见 `docs/开发进度.md`）；已推送 `5f7bb52`，用户确认 GitHub Actions 双平台全绿（未记录 run ID）。

### M1-S4 zstd/XZ 透传编解码、严格容器校验与解码内存预算（2026-12-22）

- 依赖：`pakt-cli` 精确 pin `structured-zstd = "=0.5.0"`（Apache-2.0）与 `lzma-rust2 = "=0.27.0"`（Apache-2.0），`Cargo.lock` 更新；两者均为纯 Rust、无 C 构建依赖，`deny.toml` 现有白名单已覆盖（`cargo deny check` 四种检查 ok，`cargo audit --deny warnings` 55 包 0 漏洞）。
- 新增 `pakt-cli/src/codec.rs`（`M1Codec::{Store,Zstd,Xz}`、`codec_id`/`tier_id`/`parse_cli`、`encode_frame_body`/`decode_frame_body`）：
  - `0x10 ZSTD-PASSTHRU`：编码为恰 1 个标准 zstd 帧（FCS=`raw_len`、Dictionary_ID 省略、窗口 ≤ `max_frame_raw`、level 3、写 content checksum、`codec_params` 空）；解码强制魔数、单帧且恰在 `body_len` 结束、拒绝 skippable/串联/尾随/非零 Dictionary_ID，允许 FCS 未知（按 `raw_len` 校验输出），按帧头窗口预检预算后再分配。
  - `0x11 XZ-PASSTHRU`：编码为单流、恰 1 Block、仅 LZMA2、CRC64（`check_id=0x04`）、无流填充/尾随、`codec_params` 空；LZMA2 字典取不小于 `max_frame_raw` 的 2 的幂（最小 4096、上限 8 MiB，默认 8 MiB）。解码先手写校验 Stream Header/Block Header/过滤器链（恰 1 项 LZMA2）/Index/Stream Footer、标志与 CRC32/索引记录与可选 size 字段、块 padding 全零与精确 `body_len` 边界（未知 check、BCJ/多过滤/多 Block/多流/尾随/截断/索引不符均 `E_CODEC`），从 props 解析 `dict_size` 后预检预算（分配前 `E_LOCAL_BUDGET`），读取时以 `raw_len` 为上限（超长立即 `E_RAW_LEN`）。
  - 预算口径：有效上限 `min(sb.max_decoder_mem_kib, 24576)`；`预检需求 = ceil(window_or_dict/1024) + ceil(raw_len/1024) + 2048 KiB`（`CODEC_WORKSPACE_OVERHEAD_KIB=2048`），XZ 另比较 `lzma2_get_memory_usage(dict)`；超限 `E_LOCAL_BUDGET`。工作集实测（Windows i5-10400 release 探针，8 MiB 原始数据 + 8 MiB 窗口/字典，5 次）：ZSTD 峰值增量中位 **8,452 KiB**、XZ **17,588 KiB**（最大 17,592 KiB），均 ≤ 声明 24,576 KiB，记录于 `docs/bench-results/m1/decoder-mem-20261222.json`；探针为 `crates/pakt-cli/examples/mem_probe.rs` + `tools/measure_m1_decoder_mem.ps1`。
- `pakt-spec/src/frame.rs`：`FrameHeader::decode_m1` 扩展接受 `0x10/0x11` 与对应 `codec_params` 规则（ZSTD 仅空或 `[0]`，`params[0]≥1` `E_CODEC`、`param_count>1` `E_FRAME`；STORE/XZ 非空 `E_FRAME`；压缩 codec `body_len>0`），新增 `validate_m1`/`encode_m1`；M0 `encode/decode` 路径未改，黄金向量逐字节不变。
- `pakt-cli/src/layout.rs`、`archive.rs`、`cmd/pack.rs`：单帧/多帧/manifest 解码接入 codec（压缩帧与 STORE/XZ 混合数据砖可用）；`M1PackOptions.codec` 默认 `Store`，builder 数据帧按选项编码、清单砖固定 STORE、`META.tier_id` 映射 store→0/zstd→1/xz→2；`pack` 新增 `--codec <store|zstd|xz>`（缺值/重复/非法值 `E_ARG` 退出 2，不产生产物）。
- 测试与互操作证据：`codec` 单测 6 项覆盖往返与负向（skippable/尾随/串联/截断/校验翻转/Dictionary_ID/未知 check/多过滤/非 LZMA2/多 Block/多流/32 MiB 字典或窗口超预算/声明预算过小/未知 FCS 可解）；`frame` 规则单测、`layout` 压缩/混合帧测试、`archive` 三 codec 往返+tier_id 测试、CLI `--codec` 往返+参数错误测试；新增 `tests/codec_interop.rs`：内嵌参考工具生成帧离线解码 + 当本机有 `zstd 1.6.0`/`xz 5.8.5` 时做双向互操作（Pakt 帧被参考 CLI 接受并还原，参考 CLI 帧被 Pakt 解码器接受；本机 5 项均实际执行通过）。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：`cargo fmt --all -- --check` 通过；`cargo clippy --workspace --all-targets --locked -- -D warnings` 通过；`cargo test --workspace --locked` **147 passed, 0 failed**（`pakt-cli` 单测 42 + CLI 集成 12 + codec 互操作 2 + `pakt-conformance` 10 + `pakt-crypto` 24 + `pakt-spec` 53 + 属性 4；较 M1-S3 +12）；`vectors/v0` 13/13、`vectors/v1` 1/1、release CLI 构建通过；`cargo deny check` 四种检查 ok（新增传递依赖带来 `block-buffer`/`cpufeatures`/`crypto-common`/`digest`/`sha2` 双版本 warning，按 `multiple-versions="warn"` 仅告警）、`cargo audit --deny warnings` 55 包 0 漏洞。
- 兼容与边界：`docs/spec-pakt-1.md` 与 `vectors/v0/` 未改，未新增 `vectors/v1` 条目；S4 尚未推送，待用户确认后观察双平台 CI；本机声明的 `max_decoder_mem_kib=24576` 会以 `E_LOCAL_BUDGET` 拒绝 32 MiB 字典/窗口的 XZ 帧（预检先于分配），编码默认字典为 8 MiB 档；10 GiB 混合语料基准、5 次中位原始 JSON、随机读 <100 ms 与 `pakt bench kdf` 证据留 M1-S5。

### M1-S3 完整路径安全、`--loose-names` 与落盘元数据（2026-12-22）

- 依赖：`pakt-spec` 精确 pin `unicode-normalization = "=0.1.26"`（`(MIT OR Apache-2.0) AND Unicode-3.0`）与 `caseless = "=0.2.2"`（MIT）；`deny.toml` 白名单加入 `Unicode-3.0`；`pakt-spec` 增加 `extern crate alloc` 并使用迭代器形式避免多余分配；`Cargo.lock` 新增 `caseless`、`unicode-normalization`、`tinyvec`。
- `pakt-spec::name_policy`：按勘误 E06 完整实现：
  - 所有策略继续强制 UTF-8、路径/组件长度与深度、`.`/`..`/空段、尾随空格/点、非法字符与控制字符（U+0000–U+001F、U+007F）、Windows 保留设备名（含扩展名、`CONIN$`/`CONOUT$`、`COM¹²³`/`LPT¹²³`）；`policy=0` 仍拒绝完全相同的重复路径；
  - `policy=1` 要求每个组件已 NFC（`is_nfc_component`），以 `K(c)=NFC(default_case_fold(NFC(c)))` 计算组件键与整条路径键（`path_key`，完整折叠覆盖 `ß→ss`、连字 `ﬃ→ffi`、希腊 sigma 等）；路径键碰撞（含文件/目录）`E_PATH`；
  - 新增 `validate_tree_paths`：在路径策略校验后检查“文件条目为另一条目祖先”的冲突（`policy=1` 用折叠键组件，`policy=0` 用原始组件）；新增 `normalize_component_nfc` / `normalize_path_nfc` 供打包端归一化。
- `pakt-cli` 归档层：`M1PackOptions` 新增 `name_policy`（默认 1，仅接受 0/1）；builder 改用 `validate_tree_paths` 并写入 `META.name_policy`；`verify_and_open` 接受 policy 0/1（移除仅接受 policy=1 的限制）并在 `VerifiedArchive` 暴露 `name_policy`；清单路径校验统一走 `validate_tree_paths`。负向测试覆盖伪造的 `../x`、盘符/ADS/反斜杠/尾点/控制字符/保留名/非 NFC 路径、折叠碰撞、文件祖先冲突与非 1/2 条目类型。
- `pack` CLI：新增 `--loose-names`（帮助文案标注“不承诺跨平台、Windows 默认拒绝解压”），产出 `name_policy=0`；默认 policy1 在收集阶段逐组件 NFC 归一化后再写入（NFD 源名存为 NFC，NFC/NFD 源名碰撞拒绝 `E_PATH`）；目录递归深度上限对齐规范 256。
- `extract` / `fsutil`：
  - Windows 上 policy0 归档在创建输出目录/写任何文件前做路径键相等与文件祖先键碰撞预检，命中返回 `E_PATH`；Linux 允许大小写/NFC 并存名落盘；
  - 目标根目录经 `canonicalize` 得到绝对路径（Windows 为 `\\?\` verbatim），通过路径策略校验后支持 >260 字符长路径落盘（T19）；
  - 文件使用同目录 `.pakt-tmp-*` 临时文件两阶段写入，`sync_all` 前恢复文件 mtime 再原子改名（目标已存在拒绝不覆盖，失败由 `TempGuard` 清理）；目录条目在全部落盘后按深度降序（后序）恢复 mtime；mtime 设置失败仅打印非致命告警。
- 测试补充（+9）：`pakt-spec` 新增 NFC/完整折叠/路径键/文件祖先/重复路径单测；`pakt-cli` 新增 builder policy0/portable 与伪造归档负向单测，CLI 集成新增 policy0 大小写/NFC 碰撞与 Windows 预检拒绝、policy1 NFC 归一化、文件与目录后序 mtime、>260 字符长路径（Windows 实测）、Unix 保留名/冒号/反斜杠与符号链接拒绝（`#[cfg(unix)]`，由 ubuntu CI 执行）。
- 本地门禁（Windows，rustc 1.100.1 / MSVC）：`cargo fmt --check`、clippy `-D warnings`、`cargo test --workspace --locked` **135 passed, 0 failed**（`pakt-cli` 单测 34 + CLI 集成 11 + `pakt-conformance` 10 + `pakt-crypto` 24 + `pakt-spec` 52 + 属性 4）、`pakt-vectors check vectors/v0` 13/13、`vectors/v1` 1/1、release CLI 构建、`cargo deny check`（四种检查 ok，既有 `cpufeatures` 双版本 warning）、`cargo audit --deny warnings`（46 包 0 漏洞）全部通过。
- 兼容与边界：`docs/spec-pakt-1.md`、`vectors/v0/` 与 M0 黄金向量逐字节不变；未新增 `vectors/v1` 条目；本轮未推送，Linux 侧新增断言（目录 mtime / policy0 并存落盘 / 保留名）待 GitHub Actions 验证；zstd/XZ 透传、`--codec` 与 10 GiB 基准留 M1-S4/S5。

### M1-S2 多帧砖、多文件闭环与 EXTENTS 排序修正（2026-12-22）

- `pakt-spec`：新增 `FrameHeader::decode_m1`（强制 `frame_flags=0`/`filter_count=0`/STORE `param_count=0`、`raw_len ∈ [1,max_frame_raw]`、STORE `body_len==raw_len`；0x10/0x11 留 S4）；EXTENTS 规范排序键修正为 `(entry_index, brick_index, raw_offset)` 严格升序（跨砖时 `raw_offset` 可回退），并更新勘误 E03 说明与单测。
- `pakt-cli`：`layout::parse_brick_frames` 实现普通砖多帧 STORE 解析、砖逻辑流拼接与填充边界；`verify_and_open_source` 支持多文件 FILES/EXTENTS 校验（跨帧/重叠/长度/entry_index/目录 extent/空文件/空目录等负向表全拒）；新增确定性 `build_m1_archive(_with_options)`（多文件、共享砖、跨帧/跨砖、空文件/空目录、M1 `pakt-m1` 元数据）；CLI `pack` 支持多输入与目录递归（拒绝符号链接/非普通文件）、新增 `list`、`extract` 创建目录/空目录、`verify` 逐条输出。
- 兼容与边界：M0 黄金向量逐字节不变；`vectors/v0` 与 `docs/spec-pakt-1.md` 未改；未新增依赖/向量；完整 NFC/折叠/保留名、`--loose-names`、zstd/XZ 与按需随机提取端到端验收留后续步骤。
- 测试与门禁：**126 passed, 0 failed**（较 M1-S1 +10）；fmt/clippy `-D warnings`/vectors v0 13/13 + v1 1/1/release CLI/cargo-deny/cargo-audit/actionlint 本地通过；M1-S1 已推送 `9d65211` 且用户确认 GitHub Actions 全绿；M1-S2 尚未推送。

### M1-S1 多砖清单与位置读（2026-12-22）

- `pakt-spec`：新增通用 `decode_manifest`（节 ID 严格升序、重复/乱序 `E_CANON`、未知节按长度跳过、缺必需节或节尾多余字节 `E_FORMAT`）；保留 `decode_manifest_min`。
- `pakt-cli`：新增 `BrickSource` 位置读 trait、`MemorySource`、`FileSource`；新增 `layout` 模块（M1-E02 目录静态校验、固定三步 O(1) 读砖、M1-E07 世代链只读校验、单帧 STORE 解析、M1-E01 多砖清单切片/拼接）；`verify_and_open_source` 接入上述流程并移除 M0 固定单砖清单/末尾限制，保留 `vectors/v0` 与 M0 归档逐字节兼容。
- `pakt-conformance` + `vectors/v1/`：新增 V1.00 向量（281 B 清单跨两砖、3 砖、13,519 B 明文归档，SHA-256 `366f85ae…b0d442e`）及 1 行 `MANIFEST.txt`；`pakt-vectors check` 支持 v0/v1 目录路由；CI Golden vectors 同时检查 v0 与 v1。
- 测试：**116 passed, 0 failed**（较 M0 基线 +16）；fmt/clippy `-D warnings`/cargo-deny/cargo-audit/actionlint 本地通过；独立 Python 复现暂仍只覆盖 v0；推送 `9d65211` 后用户确认 GitHub Actions 三作业全绿（未记录 run ID）。

### 工具链补丁（2026-12-22）

- 新增 `rust-toolchain.toml`：仓库固定 Rust `1.100.1` + rustfmt/clippy；CI `RUST_TOOLCHAIN` 同步为 `1.100.1`。
- Windows 本机 `rustup` 默认宿主切到 `x86_64-pc-windows-msvc`，默认工具链切到 `1.100.1-x86_64-pc-windows-msvc`（并补装 Android targets）；`README.md`、`docs/Pakt-M1-勘误-v0.1.md` E09 与 `docs/开发进度.md` 同步。
- 不涉及格式字节、错误码、依赖、测试或向量变化；本地门禁结果见 `docs/开发进度.md`；CI run `50938095824` 三作业全绿（windows gate / ubuntu gate / supply-chain）。

### M1-S0 范围冻结与 CI

- 新增 `docs/M1范围冻结-v1.md`：范围决定 D-M1-01..10、冻结验收表 M1-A1..A12、小步拆分 M1-S0..S6、非目标与风险。
- 新增 `docs/Pakt-M1-勘误-v0.1.md`：多砖清单、BrickDirectory 位置读/静态校验、多帧与 EXTENTS、zstd/XZ 参数子集与拒绝路径、NFC/大小写折叠、世代链只读、边界与依赖固定。
- 新增 `docs/backlog.md`：暂缓项与归属。
- 新增 `.github/workflows/ci.yml`：ubuntu-latest + windows-latest 矩阵（fmt、clippy `-D warnings`、test `--locked`、`pakt-vectors check`、release CLI 构建 + 冒烟、干净 venv 独立 Python 复现）+ supply-chain job（cargo-deny 0.22.3、cargo-audit 0.23.0 `--deny warnings`）；固定 rustc 1.100.0、Python 3.13 与各 action 版本。
- 新增 `.gitattributes`（`* text=auto eol=lf`）：修复 Windows runner CRLF 检出导致 `vectors/v0` 逐字节校验失败；CI run `50926196535` 三作业全绿。
- 不涉及格式字节、错误码、向量或 crate 依赖变化；测试仍为 100 passed。

## M0（2026-12-21 ~ 2026-12-22）— 首版规格骨架与最小闭环

### Added

- Cargo workspace：`pakt-spec`（`no_std`、`forbid(unsafe_code)`）、`pakt-crypto`、`pakt-conformance`、`pakt-cli`、`pakt-fuzz`。
- PAKT-1 M0 冻结规范草案：`docs/spec-pakt-1.md`（字节表、密钥派生、错误码、向量附录）。
- 13 条黄金向量 `vectors/v0/` + `MANIFEST.txt`；Rust 生成/校验器 `pakt-vectors gen|check`；独立 Python `tools/verify_vectors.py`（`ALL 13 VECTORS OK`）。
- 最小 CLI：`pakt pack/extract/verify/inspect`（单文件；明文、口令、口令+密钥文件槽；两阶段落盘；统一错误码退出）。
- 双 Superblock 副本（末尾 1024 B 主份 + 镜像）及单份损坏自愈选择；`E_LOCAL_BUDGET` 解码内存预检。
- 可复现证据：
  - `docs/错误码负向覆盖表-v2.md`：22 个错误码覆盖（21 运行时 + `0x16` 登记）。
  - `tools/audit_tamper.py`：V0.10a/10b 逐字节篡改审计（9910 次 `pakt verify`，`ALL TAMPER AUDITS OK`）。
  - `crates/pakt-fuzz`：4 入口 × 1,000,000 次确定性变异，0 panic（`docs/fuzz记录-m0.md`）。
  - `tools/bench_m0.py`：8 MiB 明文 verify 峰值 RSS 22,616 KiB（门禁 24,576 KiB）；`docs/m0-bench.md`。
  - 依赖策略 `deny.toml`、cargo-deny 0.22.3（全部 ok）、cargo-audit 0.23.0（0 漏洞）；`docs/m0-deps-audit.md`。
- 签核与交接：`docs/M0签核记录-v1.md`、`docs/M1交接清单-v1.md`。

### Changed

- 项目命名统一为 **Pakt**（不设中文名）：后缀 `.pakt`、规范代号 `PAKT-1`；清理 README、文档与注释中的旧中文名，原设计/勘误文档文件统一改为 `Pakt-*.md`，不涉及格式字节、向量或 API。
- 清单最小长度由文档旧算 85 B 勘误为 84 B（`generator = "pakt-m0"` 为 7 B，勘误 v0.4.1）；归档总长与偏移不变。
- `pakt inspect` 新增 `--all-fields`，输出完整 28 个超块字段与派生偏移，供规范字段核对。
- M0 合计 **100 个 Rust 测试通过**（含新增 4 个无依赖确定性属性测试），fmt/clippy 全绿。

### Known boundaries

- 尚不支持多文件/多砖清单、多帧、随机访问、zstd/XZ 透传、完整路径安全（M1）；`suite 2`、`pakt keygen`/收件人槽、签名、FEC 属后续里程碑。
- 远程仓库与 CI 尚未创建；M0 证据为 Windows 开发机本地记录。
- fuzz 为确定性变异驱动（非 coverage-guided）；属性测试未引入 proptest crate。