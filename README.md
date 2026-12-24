# Pakt（PAKT-1）

> 不止打包，还是一份约定 / A pack with a pact.

Pakt 是一种离线压缩归档格式，目标是把压缩、认证加密、收件人加密、签名、可验证完整性与自愈条带放进后缀为 `.pakt` 的容器。Windows、Linux 和 Android（仅 64 位）是设计目标，不等于当前支持声明。

**首个预览版 `v0.0.0-preview.1` 准备中，尚未发布。** 预览版不是 1.0 或稳定版。首发仅在私有仓库提供源码，不附平台二进制；Windows x64 MSVC 与 WSL 下 Linux x86_64 GNU 的本地验证不等于平台支持声明。见[当前路线图](docs/路线图与预览版退出条件-v1.md)与[预览版发布说明](docs/预览版发布说明-v1.md)。

**当前状态：M0 完成；M1 已关闭（`33102e3` 已推送，2026-12-22 用户确认 GitHub Actions 双平台 + supply-chain 全绿，未记录 run ID）；M2-S0 范围冻结、M2-S1 PaktLZ PZL1 解码与 `vectors/v2`、M2-S2 `pakt keygen`/收件人槽与 `vectors/v4`、M2-S3 五个必选过滤器与帧头过滤链/`vectors/v5`、M2-S4 PaktLZ 0x01 FAST 编码器/CLI 与 G1 基准（`docs/bench-results/m2/`）、M2-S5 DICTS/SOLID/`--dict auto`/`--isolate` 与 `vectors/v3` 均已完成并随 `10a5b56` 推送（[CI #51025485537](https://github.com/ashes68/pakt/actions/runs/51025485537) 的 Windows、Ubuntu 与供应链检查均通过）**——M1 交付多文件/目录、多砖清单、单砖多帧、O(1) 位置读、完整路径安全、zstd/XZ 透传、只读世代链与流式大归档；M1 签核见 `docs/M1签核记录-v1.md`，M2 范围见 `docs/M2范围冻结-v1.md` 与 `docs/Pakt-M2-勘误-v0.2.md`。**M2-S6 已完成（全门禁通过；已随 `f41d33f` 推送并由 CI `#51217081319` 覆盖）**：帧级竞争编码与 META 策略记录、默认写出 `content_hash`（`--no-content-hash` 退出）与 `vectors/v6`、`pack`/desktop KDF 重标定为 256 MiB/t4/p2（5 次中位 669.161 ms 达标）、整砖解码内存预算与默认哈希下实测均已闭合；`main` 本地领先 `origin/main`，未获明确要求不推送。**M2-S7 已实现并完成 S7c 证据（含 54.6 MB 派生语料与 10 GiB 五轮回归，全门禁通过；已随 `f41d33f` 推送并由 CI `#51217081319` 覆盖；Android/macOS/iOS 未验证）**：`verify`/`list`/`extract` 支持 `--threads N`（默认 1），按砖有序槽位窗口 + 96 MiB 桌面窗口预算；`ArchiveReader` 按成员内连续同砖 run 预取；新增 54.6 MB 多砖 PaktLZ/XZ 与 `m1-10gib` 10 GiB 1/2/4/8 线程原始 JSON、RSS/堆探针与受限多线程 fuzz；Android/macOS/iOS 仍未验证。**M2 已签核并关闭（2026-12-23；`f41d33f` 已推送；CI run `51217081319` 的 windows-latest、ubuntu-latest 与 supply-chain 三作业全绿，M2-A11 闭合）**：全量本地门禁通过（239 tests、Rust/独立 Python 向量 v0–v6、fmt/clippy/release、deny/audit/actionlint）；11 个确定性 fuzz 入口各 10^6 共 11,000,000 输入 0 panic；新增 `m2-dict-solid-v1` 字典/固实组补充基准（`--dict auto` 在该同质语料无普遍压缩收益，继续默认关闭）；Linux CI 已实跑 `keygen` POSIX 0600/拒符号链接用例；签核/基准汇总/交接见 [`docs/M2签核记录-v1.md`](docs/M2签核记录-v1.md)、[`docs/M2基准汇总-v1.md`](docs/M2基准汇总-v1.md)、[`docs/M3交接清单-v1.md`](docs/M3交接清单-v1.md)、[`docs/fuzz记录-m2.md`](docs/fuzz记录-m2.md)；`docs/spec-pakt-1.md` 与 `vectors/v0..v6` 未改。M3 首批范围已由 M3-S0 冻结（2026-12-23，本地提交；`docs/M3范围冻结-v1.md`、`docs/Pakt-M3-勘误-v0.3.md`）：**签名（SignatureBlock 双签/信任）、FEC/repair（M3-S2）、rekey（M3-S3）**三项进入首批，字节/CLI/错误映射分别待 E-M3-03/04/05 实现前冻结；Shamir、硬件槽 kind 5、CHUNKS/`--dedupe`、增量快照/历史世代、COVER、Android/拆 crate 等暂缓至 backlog，不阻塞 M3 首批签核。纯文档提交 `3dd4fcd` 的 CI run `51218341102` 三作业全绿。**M3-S1 已完成并推送（2026-12-23；CI run `51231463344` 三作业全绿）**：按 `docs/Pakt-M3-勘误-v0.3.md` E-M3-03 实现并冻结 SignatureBlock 5405 B（Ed25519 + ML-DSA-65 双签、`BLAKE3(pk_ed‖pk_mldsa65)` 指纹、签名消息为选定超块 `[0,272)`）、`PAKSIGN1` 80 B 签名密钥文件、`sign-keygen`、`pack --sign-key`、`sign` 与 `verify --trust`（`verify` 有签名输出 `key_fingerprint`/`signature_trusted`；`list`/`extract` 验签但输出不变，`inspect` 不验签）；新增 `vectors/v7`（V7.00–V7.06）与纯 Python 独立验签 `tools/verify_vectors_v7.py`、CLI 签名负向测试与 `fuzz-signature-block`（10^6 次）；`E_SIGNATURE=0x16` 进入运行时覆盖（错误码 **22/22**）；Windows workspace **251 tests**、WSL Ubuntu-26.04 与云主机 Linux workspace **255 tests**（`cfg(unix)` 符号链接用例实跑通过），fmt/clippy/release/deny（四类 ok，`sha2` 重复依赖仅 warning）/audit（86 deps、0 漏洞）/actionlint 通过；Android/macOS/iOS 未编译未实机；`pack --sign-key` 与独立 `pack` 后 `sign` 的归档字节不可直接比较，签名不防整档回滚/截断。

**最新状态（2026-12-24）：M3 首批按冻结范围签核收口，A5 接受延期。** 候选 `e644967` 的 [CI #51499116064](https://github.com/ashes68/pakt/actions/runs/51499116064) 四作业通过。普通 `pack` 默认 PaktLZ FAST，显式 codec、`--compete` 的 STORE 内部基线及库默认不变。Windows 本机 `--version` 配对中位比 M2 慢约 2.55 ms，未修复、不记 A5 PASS。本次签核不是预览版或 1.0 的发布许可，也不验证 Rust 最低支持版本或额外平台。详见 [M3 签核记录](docs/M3签核记录-v1.md)。

**2026-12-23 规划—实现差异核查收口**：解包补齐清单 `mode` best-effort 映射（Unix `mode & 0o777`、Windows 只读位，目录后序应用）；官方打包仍固定写 `0o644/0o755` 缺省，保持既有归档/向量字节不变。补齐 32 位 `compile_error!` 硬件守卫、根许可文件（CC-BY-4.0 / MIT / Apache-2.0 / NOTICE）与 `pakt 0.0.0-m3 (PAKT-1)` 版本标识；过滤器自动检测、`--allow-links`、私有实验槽进入 backlog 留痕。详见 [`docs/规划实现差异核查与处置-v1.md`](docs/规划实现差异核查与处置-v1.md)。

**2026-12-23 M3-S2a：E-M3-04 冻结**：在 [`docs/Pakt-M3-勘误-v0.3.md`](docs/Pakt-M3-勘误-v0.3.md) 冻结 FEC 表 `4+64N` 字节布局（处置规格 §4.10 多重 64 冲突）、GF(2^8) RS（0x11D/α=2）、条带按固实组/连续段切分（数据砖→PARITY 砖→清单砖布局）、`pack --fec`/`--fec=K,R`（默认 16,2）、`repair`（无密钥显式 `--missing`；有密钥 AEAD 定位 + `parity_mac` 验证；同目录临时副本原子替换）、64 KiB 流式/分块预算、错误映射与 `vectors/v8`/fuzz 计划；仅文档冻结，当时未写 FEC 实现/未生成 `vectors/v8`，冻结规范/`vectors/v0..v7`/22 错误码未改。

**2026-12-23 M3-S2b：纯数学与格式层完成（本地，未推送）**：`pakt-spec::fec` 落地 GF(2^8) RS(k+r,k) 编码/擦除译码（规范向量 `(01,02,03,04)→(D6,36)`、`(FF,00,AA,55)→(58,BD)`）、FEC 表 64 B 条目/`4+64N` 表编解码、严格 `stripe_id` 升序（`E_CANON`）、目录↔FEC 表静态布局校验与 PARITY 砖头辅助；`Superblock::validate` 改为 `flags.bit1=1 → len>=68 && (len-4)%64==0`；`pakt-crypto::fec` 提供流式 `ParityMacHasher`、`parity_mac` 与常量时间 `verify_parity_mac`（独立 Python 固定向量锁定）。Windows workspace **272 tests**、fmt/clippy `-D warnings` 通过；仅库层，未改 CLI/默认字节/`vectors/v0..v7`/22 错误码，未生成 `vectors/v8`，未跑 WSL/CI；下一步 M3-S2c `pack --fec` 写出。

**2026-12-23 M3-S2c：`pack --fec` 写出完成（本地，未推送）**：`pack` 新增显式 `--fec`（bare 默认 `16,2`）与 `--fec=K,R`（`k∈[4,64]`、`r∈[1,8]`、`k+r≤255`；重复/语法/范围非法或无完整条带 `E_ARG` exit 2 且不留输出）；新增内部 `fec_writer`，按 SOLID 组/连续段切分条带并把已完成奇偶流式落临时 spool，写出数据砖→PARITY 砖→清单砖布局、PARITY 砖头/目录/Merkle、FEC 表（`4+64N`）与超块 `flags.bit1`/`fec_table_*`/`key_slots_offset`，与 `--sign-key`/口令组合兼容；未加 `--fec` 的默认打包字节不变。新测试 7 项（`fec_pack` 集成 4 + `fec_writer` 2 + `stream` 固实组段边界 1），Windows workspace **279 tests** 通过；`fmt`/`clippy -D warnings`/release/向量 v0–v7 回归通过。读取路径当时仍对 FEC 标志返回 `E_SUITE_UNSUPPORTED`（留 S2d）；未生成 `vectors/v8`，未推送；步骤见 `docs/开发节奏与实施计划-v2.md`，字节口径见 `docs/Pakt-M3-勘误-v0.3.md` E-M3-04。

**2026-12-23 M3-S2d：FEC 读取/校验路径完成（本地，未推送）**：`verify`/`list`/全量 `extract`/`sign` 支持 FEC 归档（识别 FEC 表与 PARITY 砖、解锁时校验 `fec_table_hash` 与目录/表静态布局、清单扩展表跨字段拒绝 PARITY/部分跨 SOLID 组）；PARITY 不加密不打开 AEAD、不计入解码预算，以 64 KiB 分块校验砖头/目录并流式计算 Merkle 叶与 `parity_mac`（`pakt-crypto::merkle::LeafHasher` 新增公开流式 API），在 Merkle 根/`--expect-root` 前执行；`pakt sign` 保留 FEC 表重签并支持签名+口令组合。新增 `tests/fec_verify.rs` 2 项、`stream` 单测 2 项与 `LeafHasher` 单测 1 项；`fec_pack.rs`/`signature.rs` 同步 FEC 正向与历史占位断言；Windows workspace **284 tests** 通过，`fmt`/`clippy -D warnings`/release/向量 v0–v7 回归通过。边界：完整校验 PARITY payload 分两遍 64 KiB 流式读取；`extract MEMBER` 沿用 M1-E10 局部校验；`inspect` 不解析 FEC 表；未生成 `vectors/v8`，未推送；下一步 `repair`（S2e）。

**2026-12-23 M3-S2e：`pakt repair` 原地修复完成（本地，未推送）**：按 [`docs/Pakt-M3-勘误-v0.3.md`](docs/Pakt-M3-勘误-v0.3.md) E-M3-04.3/04.4 新增 `pakt repair ARCHIVE`：**有密钥模式**（显式 `--plaintext`/`-p|--password`/`--password-file`/`--identity`，禁止 `--missing`）以目录期望砖头 + 流式 `BrickAeadVerifier` 自动定位数据损坏并验证/重算 parity，校验 `parity_mac`，修复后完整复验；**无密钥模式**（无任何显式秘密选项且至少一个 `--missing IDX`，不读取 `PAKT_PASSWORD`）仅按已知擦除位置做结构性恢复并流式重算 Merkle 根，**不验 AEAD/`parity_mac`/`sb_mac`、不提供真实性或“归档完好”声明**，stdout 明确标注 `structural repair only; authenticity not verified`；成功输出 `repaired <N> brick(s) in <ARCHIVE> (keyed; archive verified)` 或对应 no-key 行。修复始终写入同目录临时副本，完整复验/根校验通过后 `sync_all` + rename 原子替换（Unix 保留源权限），任何失败原文件逐字节不变并清理临时文件；拒绝符号链接/非常规文件/不可写目标与 `--dry-run`/`--threads`/`-o`。`pakt-crypto::brick` 新增流式 `BrickAeadVerifier`（直接精确 pin 既有 `chacha20 = "=0.9.1"`/`poly1305 = "=0.8.0"`，未新增三方版本）；`pakt-cli::repair` 使用 O(log N) `MerkleAccumulator` 与 64 KiB 列分块 `ErasurePlan`，最终 keyed 复验复用既有完整校验路径；不修改砖号/偏移/长度/目录/FEC 表/清单/超块，亦不修复未列入 `--missing` 的静默损坏或目录/FEC 表/超块损坏。新增测试 8 项（`pakt-crypto` 1、`pakt-cli::repair` 1、`tests/repair.rs` 6）+ `cfg(unix)` 权限/symlink 用例 1 项；Windows workspace **292 tests** 通过，`fmt`/`clippy -D warnings`/release/向量 v0–v7 回归通过；未跑 WSL/Linux/CI，`vectors/v8` 未生成，未推送；下一步 S2f `vectors/v8`/独立 Python/fuzz/文档。

**2026-12-23 M3-S2f：FEC/repair 向量与独立校验完成（Windows + WSL 本地；未提交/推送）**：落盘 V8.00–V8.05 与纯 Python `tools/verify_vectors_v8.py`；V8.02 仅纠正未覆盖砖号元数据为 `[4, 5]`，归档内嵌字节与归档 hash 不变。新增 `fuzz-fec-table`/`fuzz-fec-repair`，各 1,000,000 轮无 panic（确定性 fuzz，非 coverage-guided/24h）；Windows/WSL workspace 304/309 tests，Rust/Python v0–v8、fmt/clippy/release 通过，WSL Unix repair 权限/symlink 测试通过。CI workflow 已接入 v8 且 actionlint 通过，远端 CI 未触发；未作性能/体积声明。

**M3-S3a rekey 设计冻结；S3b 追加世代核心已实现并通过 Windows/WSL 本地 Rust 门禁。** 核心先完整验证，再追加新代元数据并保留 DEK、砖、UUID 和清单，复制目录/FEC，写新槽、可选签名与双超块。`rekey` CLI、无覆盖文件发布、`--shred-old-slot`、v9/Python/fuzz 留在 S3c–S3e。Linux Python v0–v8 校验未运行，WSL 缺少 `argon2` 模块；远端 CI 未运行。详见 [E-M3-05](docs/Pakt-M3-勘误-v0.3.md)。

**M3-S3d：历史槽清零已实现。** 同时传入 `--shred-old-slot --confirm-shred-old-slot`，仅将新 OUT 内经验证的历史槽区清零。源、备份、快照及已泄露的 DEK 不受影响；不保证物理擦除，不防回滚。详见 [M3 勘误](docs/Pakt-M3-勘误-v0.3.md) E-M3-05.8。

**M3-S3e：新增 v9 互操作向量。** [V9.00–V9.06](vectors/v9/README.md) 覆盖多代凭据轮换、历史槽清零、重签和丢弃新代签名、FEC/PARITY 保留及负向错误映射。`pakt-vectors check vectors/v9` 与 `python tools/verify_vectors_v9.py vectors/v9` 可分别执行 Rust 和独立 Python 校验；CI 配置另接入 `fuzz-rekey-history` 的 100,000 轮冒烟。

**M3-S3c：`pakt rekey` CLI 与无覆盖发布已实现。** 只接受显式旧/新凭据，口令从文件读取，不读取 `PAKT_PASSWORD`。签名归档须重签或显式丢弃新代签名，FEC 保留。输出须为新文件，目标文件系统须支持硬链接；操作期间不要修改源归档。默认保留历史槽，旧凭据仍可打开对应历史代。

## M0 已实现

- `pakt-spec`（`no_std` + `#![forbid(unsafe_code)]`）：常量/22 个错误码、规范 varint、CRC32C、Superblock 512 B 双副本选择、KeySlot、BrickHeader/FrameHeader、BrickDirectory、最小清单（META/FILES/EXTENTS）、Merkle、名称策略 M0 子集。
- `pakt-crypto`：Argon2id、HKDF-SHA-256、XChaCha20-Poly1305、KeySlot 口令/密钥文件/明文槽、砖 AEAD、`sb_mac`、Merkle。
- `pakt-cli`：`pack` / `extract` / `inspect` / `verify`（M0 基线为单文件；明文或口令；两阶段落盘；统一错误码退出）。
- `pakt-conformance` + `vectors/v0/`：13 条冻结黄金向量（MANIFEST SHA-256 固定），Rust 生成器/校验器与独立 Python 复现脚本。
- 测试与证据：100 个 Rust 测试（M0 基线）；4 入口各 10^6 次确定性 fuzz、V0.10a/10b 逐字节篡改审计、8 MiB 基准（明文 verify 峰值 RSS 22,616 KiB ≤ 24,576 KiB）、cargo-deny / cargo-audit 通过。

## M1 进展

- **M1-S1（完成，CI 全绿）**：`decode_manifest` 通用清单节解析（严格升序 + 未知节跳过）；`BrickSource` 位置读（`MemorySource`/`FileSource`）；目录静态校验、三步 O(1) 读砖、世代链只读校验、多砖清单拼接；`verify_and_open_source` 按超块 `manifest_brick` 定位并校验多砖清单，兼容 M0/v0 冻结字节；`vectors/v1/` V1.00 向量（281 B 清单跨两砖、3 砖、13,519 B 归档）。
- **M1-S2（已推送，CI 全绿）**：`parse_brick_frames` 支持 STORE 多帧砖与零填充边界；`verify_and_open` 校验多文件 FILES/EXTENTS（跨帧、重叠、长度、目录 extent 负向表全拒）；确定性 `build_m1_archive` 支持多文件、共享砖、跨帧/跨砖、空文件/空目录；CLI `pack` 支持多输入与目录递归、`list` 新增、`extract` 落盘目录/空目录、`verify` 逐条输出；修正 EXTENTS 规范排序键为 `(entry_index, brick_index, raw_offset)`（见勘误 E03）。
- **M1-S3（已推送，CI 全绿）**：`pakt-spec::name_policy` 完整实现 NFC 组件归一化、`K(c)=NFC(default_case_fold(NFC(c)))` 路径键、完整大小写折叠/NFC 碰撞与文件祖先键冲突检测（`validate_tree_paths`）；所有策略继续强制平台安全规则与 Windows 保留名（含 `COM¹` 等上标变体）；`pakt-spec` 精确 pin `unicode-normalization =0.1.26` + `caseless =0.2.2`，`deny.toml` 加入 `Unicode-3.0`。CLI `pack --loose-names` 产出 `name_policy=0`（打包端 policy1 先归一化再写入）；`verify`/`list`/`extract` 接受 policy 0/1；Windows 解码 policy0 遇路径键碰撞在落盘前返回 `E_PATH`（Linux 允许落盘）；文件经同目录 `.pakt-tmp-*` 两阶段落盘并恢复 mtime，目录后序恢复 mtime；Windows 长路径经规范化校验后以 verbatim 路径落盘（T19）。
- **M1-S4（已推送，CI 全绿）**：新增 `pakt-cli/src/codec.rs` 与 M1 帧头 0x10/0x11 规则，`pack --codec <store|zstd|xz>`（默认 `store`）端到端往返与 `META.tier_id` 0/1/2 映射；ZSTD 每帧恰一个标准 zstd 帧（FCS=raw_len、Dictionary_ID=0、窗口 ≤ `max_frame_raw`、level 3、带 checksum），XZ 单流单 Block 仅 LZMA2+CRC64（默认 8 MiB 字典）；解码前校验容器结构并按 `dict/window + raw_len + 2 MiB 工作集余量 ≤ min(声明预算, 24576 KiB)` 预检 `E_LOCAL_BUDGET`，超长/长度不符 `E_RAW_LEN`、容器违规 `E_CODEC`；参考 `zstd 1.6.0`/`xz 5.8.5` 双向互操作与内嵌参考帧测试通过，工作集实测（8 MiB 档：zstd 中位增量 8,452 KiB、XZ 中位增量 17,588 KiB，均 ≤ 24,576 KiB）记录于 `docs/bench-results/m1/decoder-mem-20261222.json`；推送 `97a0856` 后用户确认 GitHub Actions 全绿。
- **M1-S5（已推送 `5f7bb52`，CI 全绿）**：`pakt-cli/src/stream.rs` 流式归档打包/全档校验/按位置读读取，`pack` 改为 1 MiB 缓冲两阶段流式写入（CLI 解除旧 32 MiB 总输入与 64 MiB 整档读取上限；流式编码器与内存 builder 逐字节一致）；`extract ARCHIVE -C DIR [MEMBER]...` 支持精确成员随机提取（仅校验目录/清单/目标砖，不重算整档 Merkle根，边界见勘误 E10；成员错误在建输出目录前返回 `E_ARG`），无 `MEMBER` 时仍先全档 verify 再落盘；新增 `pakt bench kdf [--tier ...]... [--runs N] [--json]` 与实测记录 `docs/bench-results/m1/s5-kdf-20261222.json`（桌面档中位 240.602 ms 低于 500–1000 ms 目标区间，`within_target=false`，如实披露；CLI 默认口令档未在 S5 改动，标定留 1.0 前决策）；10 GiB 混合语料（743 文件、10,737,745,920 B，STORE/XZ）round-trip/verify/随机提取 5 次中位/全档提取/峰值 RSS 原始结果落盘 `docs/bench-results/m1/s5-bench-20261222.json`；新增流式/成员提取/bench 测试与勘误 E10。
- **M1-S6a（本地完成）**：新增确定性 fuzz 入口 `fuzz-codec-passthrough`、`fuzz-multiframe`、`fuzz-manifest-multibrick`，7 个入口各 `10^6` 次无 panic（`docs/fuzz记录-m1.md`、`docs/fuzz-raw-m1.txt`）；新增 `content_hash` 正负向测试（`E_HASH_MISMATCH`，覆盖内存校验/全档流式校验/按成员流式读取）。
- **M1-S6b（已推送 `33102e3`，CI 全绿确认）**：新增独立 Python v1 向量校验 `tools/verify_vectors_v1.py`（不调用 Rust，独立重解析 V1.00 归档/密码层/清单/哈希/MAC，干净 venv 本地通过），CI clean venv 扩展为 v0+v1 双脚本；更新错误码表 v2 的 `E_HASH_MISMATCH` 覆盖与已知边界；落盘 `docs/M1签核记录-v1.md`、`docs/M2交接清单-v1.md` 并同步进度/README/CHANGELOG/勘误状态；无字节变更、无新增依赖。推送后用户确认双平台 + supply-chain 全绿（未记录 run ID），M1-A10 关闭。
- M1 收尾时 workspace 共 **157 个 Rust 测试**通过（fmt/clippy/vectors v0+v1/独立 Python v0+v1/release CLI/cargo-deny/cargo-audit/actionlint/7 入口确定性 fuzz 本地通过）；KDF desktop 档 240.602 ms 低于目标区间、coverage-guided fuzz 未执行等边界已如实登记在签核记录。

## M3 进展

- **M3-S0 范围冻结与设计审查（2026-12-23，已完成；已随 `d6324db` 推送）**：新增 `docs/M3范围冻结-v1.md`（D-M3-01..08、M3-A1..A6、M3-S0..S4、字节冻结边界、非目标、设计审查发现与风险 R-M3-01..10、交付物）与 `docs/Pakt-M3-勘误-v0.3.md`（E-M3-01..07 草案：首批范围/默认不变量、SignatureBlock 边界、FEC/RS/repair 边界、rekey/`--shred-old-slot` 边界、依赖/错误码/向量/fuzz 纪律、暂缓项）。首批冻结为 **M3-S1 双算法签名**、**M3-S2 FEC 表/RS 条带/原地 repair**、**M3-S3 rekey + `--shred-old-slot`**，M3-S4 全量回归/签核；其余 M3 候选暂缓并刷新 `docs/backlog.md`。设计审查确认无密钥 FEC 只能修已知擦除（不能检测静默密文位翻转）、签名/Rekey 与超块 `sb_mac` 交互、rekey 无新砖世代布局、签名归档 rekey 不得沿用旧签名、签名依赖 spike 与错误映射等关键边界。M3-S0 仅改文档：不改源码、`Cargo.toml`/`Cargo.lock`、`docs/spec-pakt-1.md`、`vectors/v0..v6` 或 22 个错误码；不把 M3 新字节提前标为冻结，不宣称 M3 已实现。
- **M3-S1 双算法签名（2026-12-23，Windows 本地 + WSL/云主机 Linux 全门禁通过；已推送，CI run `51231463344` 三作业全绿）**：按 E-M3-03 冻结并实现 SignatureBlock（5405 B；Ed25519 条目 `[4,106)`、ML-DSA-65 条目 `[106,5373)`、指纹 `[5373,5405)`；签名消息选定超块 `[0,272)`；双签必须都通过）与 80 B `PAKSIGN1` 密钥文件；`pakt sign-keygen --secret-out FILE [--fingerprint-out FILE]`、`pack --plaintext --sign-key FILE`、`pakt sign ARCHIVE -o OUT --plaintext --sign-key FILE`（同归档同钥重签逐字节一致；输出新文件原子落盘，同路径/已存在 `E_ARG`）、`verify ... --trust <64-hex>`（仅身份信任判定；有签名归档追加 `key_fingerprint`/`signature_trusted`）；`list`/`extract` 验签但输出格式不变，`inspect` 只展示不验签；带 FEC 标志归档在 S1 仍 `E_SUITE_UNSUPPORTED`。校验顺序：解锁（`E_UNLOCK_FAILED`）→ 签名块结构（`E_FORMAT`）→ 指纹/双签（`E_SIGNATURE`）→ `sb_mac`（`E_SB_MAC`）；有签名 T22 → `E_SIGNATURE`，无签名 T22/有效签名但 MAC 错 → `E_SB_MAC`；`0x16 E_SIGNATURE` 进入运行时覆盖，22/22。依赖精确 pin `ed25519-dalek=3.0.0`、`ml-dsa=0.1.3`（`Cargo.lock` 86 crates、audit 0 漏洞；deny 四类 ok，`sha2` 重复依赖按 warn 策略仅告警）。新增 `vectors/v7`（V7.00–V7.06，V7.00 合法归档 27,212 B/`signature_offset=20783`/指纹 `6ac4905d…f6605`）、独立纯 Python `tools/verify_vectors_v7.py`（Ed25519 RFC 8032 + ML-DSA-65 FIPS 204，`ALL 7 V7 VECTORS OK`）、`crates/pakt-cli/tests/signature.rs` 7 项（Windows 实跑 6 + `cfg(unix)` 1；WSL/云主机 Linux 与 ubuntu-latest CI 均 7/7 通过）、`fuzz-signature-block` 10^6 次 `status=ok`；Windows workspace **251 tests**、Linux **255 tests**，fmt/clippy（`-D warnings`）/release/release CLI 手工冒烟/actionlint/`git diff --check` 通过；CI 已接入 v7 Rust/Python 与签名 smoke（已推送并由 CI run `51231463344` 覆盖）。边界：签名不防整档回滚/截断；`--trust` 不替代验签；`verify`/`list`/`extract` 验签依赖 DEK 解锁；Android/macOS/iOS 未编译未实机。

## M2 进展

- **M2-S0（完成，本地提交；待推送）**：落盘 `docs/M2范围冻结-v1.md`（D-M2-01..12、M2-A1..A11、M2-S0..S8、基准契约、非目标、风险与交付物）与 `docs/Pakt-M2-勘误-v0.2.md`（M2 实施边界 E-M2-01..10；PaktLZ 位流逐字节规范明确待 M2-S1 冻结，冻结前不写实现/不产 v2 向量）；同步关闭 M1 CI 记录、README/CHANGELOG/开发进度；基线门禁与 v0/v1 向量/独立 Python 复跑通过，无代码与冻结字节变更。
- **M2-S1（本地完成，全门禁通过；待推送 CI 闭合）**：先在 `docs/Pakt-M2-勘误-v0.2.md` E-M2-02 冻结 PZL1 位流逐字节规范（`PZL1` 流头/块、阶 0/1 概率表与归一化、4 lane rANS、长度/距离符号、LSB-first extra、窗口/历史/预算与错误码映射）；`pakt-cli/src/paktlz.rs` 实现 0x01/0x02 共用解码器与参考 fixture 编码器（仅向量/测试用，不是 FAST 压缩器），`codec.rs`/`layout.rs`/`pakt-spec::frame` 接入 PaktLZ 帧头与解码分派（M2-S1 仅空参数/单零参数，无字典，非零 `dict_ref` 留 M2-S5）；`vectors/v2/` 落盘 V2.00 字面量阶 0、V2.01 匹配/rep/extra、V2.02 阶 1+多块（codec 0x02）共 3 条向量，`tools/verify_vectors_v2.py` 独立重解析通过；新增 `pakt-fuzz` `fuzz-paktlz` 入口，确定性变异 `10^6` 次 0 panic（`iterations=1000000 elapsed_ms=5889 max_len=8192 status=ok`）；CI 向量与独立 Python 步骤扩展至 v0+v1+v2；负向单测覆盖 PZL1 头/尾/截断/零块/表/model/extra/缺 order1 context 行/超窗/extra 非零 padding/保留距离符号/未初始化 rep/预算/raw_len；当前 workspace **172 个 Rust 测试**通过。
- **M2-S2（本地完成，全门禁通过；待推送 CI 闭合）**：新增 `pakt keygen --secret-out FILE [--public-out FILE]` 产出 2448 B `PAKTKEY1` 私钥（X25519+ML-KEM-768 完整展开私钥；`create_new` 不覆盖、拒符号链接，POSIX 0600）与 1957 字符标准 bech32 小写 `pakt1…` 公钥（1216 B = X25519 pk 32 B ‖ ML-KEM-768 ek 1184 B）；`pack --recipient` 可重复并生成多个 `slot_kind=4` 槽（`wrap_id=3`、payload 1168 B），`verify|list|extract --identity FILE` 顺序尝试解封，错误私钥/篡改槽统一 `E_UNLOCK_FAILED`、坏 bech32/低阶 X25519 公钥 `E_ARG`；`PAKTKEY1` 结构错误按 magic/version/format 映射。依赖精确 pin `ml-kem=0.3.8`、`x25519-dalek=3.0.0`、`bech32=0.9.1`、`getrandom=0.2.17`，workspace `rust-version=1.89`。新增 `vectors/v4/` 2 条向量（V4.00 身份/bech32 负向、V4.01 kind4 槽确定封装/错误身份/篡改/低阶公钥负向）、独立 `tools/verify_vectors_v4.py` 与 `fuzz-recipient`（`10^6` 次 0 panic）；当前 workspace **180 个 Rust 测试**通过。
- **M2-S3（本地完成，全门禁通过；待推送 CI 闭合）**：先在 `docs/Pakt-M2-勘误-v0.2.md` E-M2-03 冻结必选过滤器（NONE/DELTA/SHUFFLE/BCJ-X86/BCJ-ARM64）伪代码、帧头过滤链顺序/错误映射、负向表与 `vector_set=v5` 决定；新增 `crates/pakt-filters`（`#![forbid(unsafe_code)]`，仅依赖 `pakt-spec`，无新增第三方依赖），`apply/invert/apply_chain/invert_chain` 全部长度保持且不 panic；`pakt-spec::frame` 新增 `FilterSpec`/`FilterChain` 与 `FrameHeader.filters`，`encode_m1/decode_m1` 按冻结字段顺序编解码并校验（非法 ID/参数/链长 >8/`frame_flags` → `E_FRAME`，过滤项截断 → `E_TRUNCATED`），M0 帧字节不变；`pack --filter <none|delta:0-3|shuffle:1-4|bcj-x86|bcj-arm64>` 可重复 ≤8，数据帧先过滤再编码、清单帧固定空链，解码逆序还原。新增 `vectors/v5/` 3 条向量（V5.00 过滤算法 26 例、V5.01 帧头链 5 例、V5.02 头部负向 19 例）、独立 `tools/verify_vectors_v5.py` 与 `fuzz-filters`（`10^6` 次 0 panic）；`v0/v1/v2/v4` 原样不变；当前 workspace **195 个 Rust 测试**通过。边界：BCJ 为精简实现（X86 仅 E8/E9、ARM64 仅字对齐 BL/B），`BCJ-RISCV 0x12` 预留拒绝，过滤器临时工作内存尚未并入 `max_decoder_mem_kib` 预检口径。
- **M2-S4（本地完成，全门禁通过；待推送 CI 闭合）**：按 E-M2-11 实现 PaktLZ 0x01 FAST 确定性编码器 `paktlz::encode_fast`（1..=4 MiB 单帧、8 MiB 窗口、4 字节哈希链深 64、rep0..rep3、最小匹配 4/rep 3、一步懒惰、逐块 order0/order1 选小；哈希表上限 22 bits；纯字面量/无匹配长流在达到 512 KiB 目标时按 token 边界切块），CLI `pack --codec paktlz` 映射 0x01/`tier_id=1`/4 MiB 帧/`max_decoder_mem_kib=24,576`，新增 `pakt bench codec --input FILE --codec paktlz [--runs N] [--json]`；未改 E-M2-02 冻结 PZL1 位流与既有向量/依赖。固定语料 `m2-codec-v1`（55 文件、13,652,786 B、聚合 SHA-256 `3fa471ab…76b1`）与 7z 26.06 `-mx9` 基线（5,279,118 B）落盘 `docs/bench-results/m2/`；**热路径优化复测后 G1 PASS**：解码 5 次中位 **583.480 MB/s**（样本 583.480/573.847/575.106/584.920/584.777；较首轮 515.902 +13.1%，目标 500–1000）、PaktLZ 压缩体 5,662,132 B = **1.072553×7z**（≤1.30 达标且 <1.15 优于目标带）、CLI roundtrip 归档 5,674,287 B（开销 12,155 B）内容一致；单帧解码工作集探针中位/最大 **4,208 KiB**（≤24,576）。边界：0x02 HC 未实现；字面量 order1 先表大小预判再实际编码比较；G1 JSON `git.dirty=true` 为提交前事实；当前 workspace **202 个 Rust 测试**通过（新增纯字面量 512 KiB 分块测试；编码非门禁项中位 1569.623 ms/8.698 MB/s，共享机噪声下另次复测 1493.026 ms/9.144 MB/s，首轮为 1685.742 ms/8.099 MB/s）。
- **M2-S5（本地完成，全门禁通过；待推送 CI 闭合）**：按 E-M2-12 实现 DICTS/SOLID 清单节（严格排序/跨表校验：字典砖为单帧 STORE 且不被 EXTENTS 引用、固实组成员升序/同组同砖同帧、单文件至多一组）与帧 `codec_params[0]` → `dict_ref`；为不改冻结 `vectors/v5`，`FrameHeader::decode_m1` 保留旧严格语义，新增 `decode_m1_with_dict` 供归档/帧解析使用。PaktLZ（`encode_fast_with_dict`，空字典与 `encode_fast` 逐字节一致，超窗 `E_CODEC`）与 ZSTD 原始内容字典接通，字典长度计入解码预算；流式打包新增 `M1ArchivePlan`、`decide_dict_auto` 阈值/回退（≥64 个 1 B..1 MiB 小文件、总字节 ≥1 MiB、占清单 ≥30%；按路径最多读 8 MiB 训练 ≤128 KiB 字典）、字典砖 brick0 + `dict_ref=1`、固实组按成员边界切帧且每帧独占一砖；`verify_archive_source_full`/`ArchiveReader`/`verify_and_open` 支持带字典固实成员校验与随机提取（删除成员时先载字典砖、每成员至多解 1 帧）。`pack` 新增 `--dict auto`（其他值/重复 `E_ARG`）、`--isolate`、`--dedupe`：`--isolate` 禁用共享字典/固实组/去重，`--isolate --dedupe` 报 `E_ARG` exit 2，单独 `--dedupe` 在 M2 为 no-op（去重留 M3）；`--dict auto` 回退时打印 `--dict auto fallback: <reason>` 且字节与未加一致。新增 `vectors/v3/`（V3.00 清单精确字节 + 16 个负向、V3.01 帧字典头 5 正 5 负、V3.02 确定性带字典 3 成员固实归档）与独立 `tools/verify_vectors_v3.py`；新增 `fuzz-dict-solid`、扩展 `fuzz-paktlz`/`fuzz-manifest-multibrick`，三入口各 `10^6` 次 0 panic；当前 workspace **211 个 Rust 测试**通过。边界：`--dedupe` 暂不实现去重；`--isolate` 下 `--dict auto` 回退无字典；固实成员随机提取不重算整档 Merkle 根（M1 E10 延续）。
- **M2-S6（本地完成，全门禁通过；待推送 CI 闭合）**：帧级竞争编码 `--compete` 保持显式启用，候选 STORE/PaktLZ FAST/ZSTD/XZ 与显式过滤链，固定元数据下逐字节复现整档；最终 META 策略不扩展固定结构，`META.tier_id=2` + 每帧头实际 codec/过滤链，复现需相同输入与显式参数。按 D-M2-09 **官方编码器默认写出 `content_hash`**（`--no-content-hash` 显式退出；`--content-hash` 显式开启仍可用，重复/互斥报 `E_ARG`）；10 GiB 明文 STORE A/B 中全档校验中位 28.848→31.058 s（+7.7%，吞吐约 −7.1%，归档 +24,576 B）保留为显式开关对照；新增 `vectors/v6`（V6.00 默认 25,951 B/6 砖/3 哈希、V6.01 退出 21,807 B/5 砖/0 哈希）与独立 `tools/verify_vectors_v6.py`。按 D-M2-12 决定**调参**：`bench kdf` desktop 档与 `pack` 默认口令槽统一为 **256 MiB/t4/p2**，官方 5 次中位 **669.161 ms** 落入 [500,1000] ms（min 89.352、android 126.430、desktop 669.161、paranoid 2785.424 ms；旧 128 MiB/t3/p2 242.603 ms 证据保留为 `-pre-retune.json`）；M0 v0.10b 金标构造器保留旧 KDF 原字节，旧口令归档仍可解锁。24 MiB `max_decoder_mem_kib` 按整砖峰值契约执行（含密文/明文、codec 工作集、DICTS 表、SHUFFLE 位图与多帧输出），编码器按预算拆砖/回退，旧超预算归档返回 `E_LOCAL_BUDGET`；默认哈希下复测堆峰值 20,933/21,181 KiB（固定语料）、20,553/12,362 KiB（低可压缩单帧/双 4 MiB 拆两砖），均 ≤24,576 KiB。当前 workspace **227 个 Rust 测试**通过；预算与默认项细节见 [`docs/开发进度.md`](docs/开发进度.md)。
- **M2-S7（实现与 S7c 证据完成，全门禁通过；含 54.6 MB 派生语料与 10 GiB 五轮回归；已随 `f41d33f` 推送并由 CI `#51217081319` 覆盖）**：`verify`/`list`/`extract` 新增 `[--threads N]`（默认 1；仅接受非空纯数字且 `>=1`，缺值/重复/非法 `E_ARG`；其他命令拒绝），`pipeline.rs` 提供 `ReadOptions` 与有序槽位窗口：有效槽 `max(1, min(threads, bricks, 64, floor(budget / single_brick_limit_kib)))`，桌面显式多线程窗口预算 96 MiB（98,304 KiB），24 MiB 单砖下最多 4 槽；`threads<=1`/单槽内联不建 worker；worker 写自有槽位无阻塞 channel，取消停派发并全部 join，panic/guard 映射 `E_FORMAT`、`spawn_scoped` 创建失败映射 `E_LOCAL_BUDGET`。`verify_archive_source_with_options` 按砖号递增消费并保持后置校验顺序；`ArchiveReader::stream_file_with_options` 按成员内连续同砖 decode run 预取，写盘仍单线程按 extents 顺序；单遍 `content_hash` 继续协调线程串行。新增 12 项测试（pipeline 7 + stream 4 + CLI 1），工作区 **239 个 Rust 测试**通过。原始基准 `docs/bench-results/m2/m2-s7-threads-local-20261223.json`（54.6 MB 多砖派生语料、5 对、新进程、1/2/4/8 线程；PaktLZ t4 vs t1 probe verify 73.0 vs 178.6 ms、XZ 184.8 vs 506.1 ms；t=1/2/4/8 有效槽 1/2/4/4；RSS/堆样本均低于 98,304 KiB 窗口预留上界，但预算不是 RSS 上限）。`fuzz-manifest-multibrick` 单线程 10^6 与 threads=2/4 各 10^5 通过。**S7c 本地闭合（2026-12-23 补证）**：完成冻结 `m1-10gib` 10 GiB 语料 1/2/4/8 线程 × 五轮 probe/CLI verify、全量 extract、按成员 extract（80 新进程样本；t4 probe verify 中位 10,437.6 ms、t1 31,602.5 ms，约 3.03×；全量 extract t4 74,597.9 ms、t1 106,112.9 ms，受单线程落盘限制；t4 峰值 RSS 中位 72,208 KiB、堆 74,208.6 KiB 均低于 98,304 KiB 窗口上界；一次 t4 逐文件聚合 SHA-256 与冻结语料一致；原始 JSON `docs/bench-results/m2/m2-s7-threads-10gib-20261223.json`）。**已闭合**：已随 `f41d33f` 推送并由 CI `#51217081319` 覆盖；Android/macOS/iOS 仍未编译未实机验证；细节见 [`docs/M2-S7实现与证据记录-v1.md`](docs/M2-S7实现与证据记录-v1.md)。

- **M2-S7 F5（实验后回退；仅文档/证据）**：针对 `content_hash` 协调线程串行更新，做过 worker 并行 BLAKE3 hazmat 块树合并实验（局部单测通过、未提交未过全量门禁），本地共享 VM ABBA 交替中位下 PaktLZ t4 57.611→57.082 ms（约 −0.9%）、STORE 1 GiB t4 860.185→851.400 ms（约 −1.0%），收益与样本波动重叠且带哈希仍比无哈希高约 70–74 ms；按边际/无效优化回退，S7 保持协调线程串行更新，F5 转为条件触发项。原始探针 `docs/bench-results/m2/m2-s7-f5-parallel-hash-probe-20261223.json`，详见 [`docs/M2-S7-F5并行内容哈希攻关记录-v1.md`](docs/M2-S7-F5并行内容哈希攻关记录-v1.md)。

## 快速使用

```powershell
$env:PATH = "$env:USERPROFILE\.cargo\bin;" + $env:PATH
cargo build --release --locked -p pakt-cli

# 明文归档（未启用 --compete 时 --codec 默认 paktlz FAST；显式 store 为不压缩；可选 store|paktlz|zstd|xz；--filter 可重复 ≤8）
target\release\pakt.exe pack -o hello.pakt --plaintext hello.txt
target\release\pakt.exe pack -o hello-paktlz.pakt --plaintext --codec paktlz hello.txt
target\release\pakt.exe pack -o hello-zstd.pakt --plaintext --codec zstd hello.txt
# 可选帧级竞争（默认不启用）：在受支持编码之间优选帧，并用生产解码器复验
target\release\pakt.exe pack -o hello-compete.pakt --plaintext --compete hello.txt
# 文件内容哈希（默认开启），全档校验和成员读取都会验证该字段；--no-content-hash 可显式退出
target\release\pakt.exe pack -o hello-hashed.pakt --plaintext hello.txt
target\release\pakt.exe pack -o hello-no-hash.pakt --plaintext --no-content-hash hello.txt
target\release\pakt.exe pack -o hello-filtered.pakt --plaintext --codec zstd --filter delta:1 --filter shuffle:2 hello.txt
# 字典/固实组：--dict auto 按阈值（≥64 个符合小文件、总字节 ≥1 MiB、占清单 ≥30%）训练共享字典并固实打包，否则回退并打印原因
target\release\pakt.exe pack -o auto-dict.pakt --plaintext --codec paktlz --dict auto dir\
# --isolate 禁用共享字典/固实组/去重（与 --dedupe 冲突 E_ARG）；M2 单独 --dedupe 仅接受参数、暂不去重
target\release\pakt.exe pack -o isolated.pakt --plaintext --codec paktlz --isolate --dict auto dir\
# 过滤器语法：none、delta:0-3、shuffle:1-4、bcj-x86、bcj-arm64；解码自动逆序还原
# 宽松名称档（name_policy=0；不承诺跨平台，Windows 默认拒绝解压有碰撞归档）
target\release\pakt.exe pack -o loose.pakt --plaintext --loose-names hello.txt
target\release\pakt.exe inspect hello.pakt --all-fields
target\release\pakt.exe verify hello.pakt --plaintext
target\release\pakt.exe list hello.pakt --plaintext
target\release\pakt.exe extract hello.pakt -C out --plaintext
# 按成员提取（只校验目录/清单/目标砖，不扫全档；整档认证用 verify 或全量 extract）
target\release\pakt.exe extract hello.pakt -C out-one --plaintext hello.txt
# 读路径多线程（默认 1；verify/list/extract 支持 --threads N；N 是上限，实际槽数受 96 MiB 窗口与 24 MiB 单砖预算限制最多 4）
target\release\pakt.exe verify hello.pakt --plaintext --threads 4
target\release\pakt.exe list hello.pakt --plaintext --threads 4
target\release\pakt.exe extract hello.pakt -C out --plaintext --threads 4

# 口令归档（口令也可来自 PAKT_PASSWORD 或 --password-file；默认 KDF 256 MiB/t4/p2，KeySlot 自描述参数，旧归档仍可解锁）
target\release\pakt.exe pack -o secret.pakt -p "your-passphrase" hello.txt
target\release\pakt.exe verify secret.pakt -p "your-passphrase"

# 收件人归档（keygen 私钥不覆盖，公钥 bech32 小写 pakt1…；--recipient 可重复）
target\release\pakt.exe keygen --secret-out alice.key --public-out alice.pub
target\release\pakt.exe pack -o for-alice.pakt --recipient (Get-Content alice.pub -Raw).Trim() hello.txt
target\release\pakt.exe verify for-alice.pakt --identity alice.key
target\release\pakt.exe extract for-alice.pakt -C out-alice --identity alice.key

# M3-S1 双算法签名（Ed25519 + ML-DSA-65；PAKSIGN1 80 B 私钥不覆盖；verify --trust 仅身份信任判定）
target\release\pakt.exe sign-keygen --secret-out signer.key --fingerprint-out signer.fp
target\release\pakt.exe pack -o signed.pakt --plaintext --sign-key signer.key hello.txt
target\release\pakt.exe verify signed.pakt --plaintext --trust (Get-Content signer.fp -Raw).Trim()
target\release\pakt.exe sign hello.pakt -o signed2.pakt --plaintext --sign-key signer.key
target\release\pakt.exe list signed.pakt --plaintext
target\release\pakt.exe extract signed.pakt -C out-signed --plaintext

# FEC 需要足够的数据砖；此处假设 large.bin 用 STORE 产生至少 4 砖
# --fec 不带值默认 16,2；不加 --fec 时不生成冗余
target\release\pakt.exe pack -o resilient.pakt --plaintext --fec=4,2 large.bin
target\release\pakt.exe verify resilient.pakt --plaintext
# 原地修复：已知 2 号砖损坏时，可仅做结构恢复；此模式不验证真实性
target\release\pakt.exe repair resilient.pakt --missing 2
# 或对明文归档显式使用 --plaintext，自动定位损坏并在修复后完整校验
target\release\pakt.exe repair resilient.pakt --plaintext

# rekey 写出新文件，不覆盖源或既有目标；默认保留历史槽
target\release\pakt.exe rekey hello.pakt -o rotated.pakt --old-plaintext --new-plaintext
# 显式清零新输出的历史槽；不擦源或其他副本
target\release\pakt.exe rekey protected.pakt -o retired-slots.pakt --old-password-file old.txt --new-password-file new.txt --shred-old-slot --confirm-shred-old-slot

# KDF 档位实测（--json 输出原始样本与中位；desktop 档 256 MiB/t4/p2，目标区间 500–1000 ms）
target\release\pakt.exe bench kdf --tier desktop --runs 5 --json
# PaktLZ FAST 纯 codec 基准（输入按 4 MiB 切帧，热缓存单线程，输出原始样本与中位）
target\release\pakt.exe bench codec --input corpus.bin --codec paktlz --runs 5 --json
```

## 质量门禁

本地与 CI（`.github/workflows/ci.yml`：ubuntu-latest + windows-latest + supply-chain）同口径：

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v0
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v1
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v2
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v3
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v4
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v5
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v6
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v7
cargo run --release --locked -p pakt-conformance --bin pakt-vectors -- check vectors/v8
cargo build --release --locked -p pakt-cli
# 独立 Python 复现（干净 venv）
py -m venv .venv-verify; .venv-verify\Scripts\python.exe -m pip install -r tools\requirements.txt
.venv-verify\Scripts\python.exe tools\verify_vectors.py
.venv-verify\Scripts\python.exe tools\verify_vectors_v1.py
.venv-verify\Scripts\python.exe tools\verify_vectors_v2.py vectors\v2
.venv-verify\Scripts\python.exe tools\verify_vectors_v3.py vectors\v3
.venv-verify\Scripts\python.exe tools\verify_vectors_v4.py vectors\v4
.venv-verify\Scripts\python.exe tools\verify_vectors_v5.py vectors\v5
.venv-verify\Scripts\python.exe tools\verify_vectors_v6.py vectors\v6
.venv-verify\Scripts\python.exe tools\verify_vectors_v7.py vectors\v7
.venv-verify\Scripts\python.exe tools\verify_vectors_v8.py vectors\v8
# 供应链
cargo-deny check
cargo-audit audit --deny warnings
```

- 工具固定：Rust `1.100.1`（`rust-toolchain.toml` 固定，含 rustfmt + clippy；Windows 本地默认 `x86_64-pc-windows-msvc`）、Python `3.13`、cargo-deny `0.22.3`、cargo-audit `0.23.0`；GitHub Actions 固定到具体版本标签。
- 源码构建的 workspace 最低 Rust 版本为 `1.92`；开发与完整门禁仍固定 `1.100.1`。CI 配置了 Windows/Ubuntu 最低版本任务，锁定依赖构建 release，并对默认 codec 与 Zstd 做往返冒烟；当前新增任务已完成本地检查，尚无远端运行证据。
- 完整门禁另跑 release CLI 冒烟（pack → inspect → verify → extract → cmp）。

## 目录

- `crates/pakt-spec/`：PAKT-1 字节规范层（`#![no_std]` + `alloc`；路径折叠依赖 `caseless`/`unicode-normalization`）
- `crates/pakt-crypto/`：密码原语与协议层封装
- `crates/pakt-filters/`：M2 必选过滤器与链（长度保持原地变换 + 逆变换）
- `crates/pakt-conformance/`：黄金向量生成/校验（`pakt-vectors`）
- `crates/pakt-cli/`：命令行 `pakt`
- `crates/pakt-fuzz/`：确定性 fuzz 驱动（M0 证据）
- `vectors/v0/`：冻结向量与 `MANIFEST.txt`
- `vectors/v1/`：M1 起步向量（V1.00 多砖清单归档）与 `MANIFEST.txt`
- `vectors/v2/`：PaktLZ PZL1 向量（V2.00–V2.02）；`vectors/v3/`：M2-S5 DICTS/SOLID/字典固实归档（V3.00–V3.02）；`vectors/v4/`：T32 收件人路径向量（V4.00 `PAKTKEY1`/bech32、V4.01 kind4 槽）；`vectors/v5/`：M2-S3 过滤器与帧头链向量（V5.00–V5.02）；`vectors/v6/`：M2-S6 默认/退出 `content_hash` 归档（V6.00–V6.01）；`vectors/v7/`：M3-S1 SignatureBlock/双签/篡改/信任/结构负向（V7.00–V7.06），各含 `MANIFEST.txt`
- `tools/`：独立 Python 复现（v0 `verify_vectors.py`、v1 `verify_vectors_v1.py`、v2 `verify_vectors_v2.py`、v3 `verify_vectors_v3.py`、v4 `verify_vectors_v4.py`、v5 `verify_vectors_v5.py`、v6 `verify_vectors_v6.py`、v7 `verify_vectors_v7.py`、v8 `verify_vectors_v8.py`、内容哈希 `verify_content_hash.py`）、篡改审计、基准、fuzz 种子生成、M1 解码工作集探针、M2 固定语料/ G1 基准/解码与整砖内存脚本（`gen_m2_codec_corpus.py`、`bench_m2_s4.py`、`measure_m2_decoder_mem.ps1`、`measure_m2_s6_archive.py`、`bench_m2_s6_hash_large.py`、`bench_m2_s7_threads.py`）
- `docs/bench-results/m2/`：`m2-codec-v1` 清单、7z 基线、G1 原始 JSON 与 PaktLZ 解码内存探针证据
- `docs/spec-pakt-1.md`：**M0 冻结规范草案（PAKT-1）**
- `docs/M0签核记录-v1.md` / `docs/M1交接清单-v1.md` / `docs/M1签核记录-v1.md` / `docs/M2交接清单-v1.md`：阶段签核与交接
- `docs/M1范围冻结-v1.md` / `docs/Pakt-M1-勘误-v0.1.md` / `docs/M2范围冻结-v1.md` / `docs/Pakt-M2-勘误-v0.2.md` / `docs/M3范围冻结-v1.md` / `docs/Pakt-M3-勘误-v0.3.md` / `docs/M2-S7多线程设计-v1.md` / `docs/M2-S7多线程设计审查与定调报告-v1.md` / `docs/M2-S7实现与证据记录-v1.md` / `docs/fuzz记录-m2-s7.md` / `docs/backlog.md`：M1/M2/M3 范围与验收表、字节级口径、M2-S7 多线程与可移植性设计及审查定调、暂缓项
- `.github/workflows/ci.yml`：双平台 CI 与供应链门禁
- `docs/工程质量标准-v1.md` / `docs/开发节奏与实施计划-v1.md`（历史 M0 计划） / `docs/开发节奏与实施计划-v2.md`（当前 M3 首批与后续节奏） / `docs/开发进度.md`：质量门禁、节奏与进度
- `docs/m0-bench.md` / `docs/m0-deps-audit.md` / `docs/fuzz记录-m0.md`：M0 基准、依赖审计、fuzz 记录
- `CHANGELOG.md`：版本变更摘要

## 许可

- PAKT-1 规范与项目文档：许可见 [`LICENSE-CC-BY-4.0`](LICENSE-CC-BY-4.0)（CC-BY-4.0）。
- 参考实现、CLI、测试、工具与生成向量：适用 [`LICENSE-MIT`](LICENSE-MIT) 或 [`LICENSE-APACHE`](LICENSE-APACHE)（MIT OR Apache-2.0）；归属声明见 [`NOTICE`](NOTICE)。
