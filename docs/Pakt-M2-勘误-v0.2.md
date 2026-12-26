# Pakt — M2 勘误与实施约定 v0.2

日期：2026-12-23
状态：持续更新（M2-S0 建立；M2-S1 冻结并本地实现 PZL1；M2-S2 落地收件人路径与 PAKTKEY1；M2-S3 冻结并本地实现五个必选过滤器与帧头过滤链；M2-S4 落地 PaktLZ 0x01 FAST 编码器、CLI `--codec paktlz`/`bench codec` 与 G1 基准证据；M2-S5 落地 DICTS/SOLID、帧 `dict_ref`/原始字典、`--dict auto`/`--isolate`/`--dedupe` 与 `vectors/v3`；M2-S6 落地帧级竞争编码、`content_hash` 默认开启与 `--no-content-hash`、整砖解码内存预算、KDF 默认重标定与 `vectors/v6`；M2-S7 设计冻结多线程读取与可移植性约束并完成审查定调，S7a/S7b/S7c 本地实现与证据闭合：54.6 MB 多砖派生语料 + `m1-10gib` 10 GiB 五轮回归均已落盘；M2-S8 本地签核完成：全量门禁/11 入口确定性 fuzz/字典固实组补充基准/基准汇总/签核与 M3 交接文档已落盘，已推送 `f41d33f` 并由 CI run `51217081319` 三作业全绿闭合 A11（M2 已签核并关闭）；Android/macOS/iOS 仍未验证）；未注明的 v0/v1 冻结字节不变，M2 新增字节以本文件后续冻结条目为准
依据：`docs/Pakt-格式项目规划与技术规格-v0.7.md`、`docs/M2范围冻结-v1.md`、`docs/M1签核记录-v1.md`、`docs/Pakt-M1-勘误-v0.1.md`

> 公开文档说明（2026-12-25）：文中提到的内部规划、证据、进度、基准、fuzz 与签核文档已从公开仓库当前树移除，可在 Git 历史中查阅；本勘误的字节与错误码口径不变。

## 0. 变更记录

- 2026-12-22 M2-S0：建立本文件；登记 M2 范围决定/边界（E-M2-01..10）；PaktLZ 位流逐字节定义明确列为 **待 M2-S1 冻结**，在冻结前不得写 PaktLZ 编解码实现或生成 v2 向量。
- 2026-12-22 M2-S1：冻结 PaktLZ PZL1 位流（E-M2-02 逐字节定义、长度/距离编码、rANS 四流、阶 0/1 表、extra 位打包、记忆/预算/错误码表）；随后才允许实现解码器与生成 `vectors/v2`。冻结后只允许新增流版本/新向量集，不原地改 PZL1 或已冻结 v2 向量。**落地状态**：共用解码器（0x01/0x02）、参考 fixture 编码器、`vectors/v2` 3 条向量、独立 Python v2 校验、负向单测与 `fuzz-paktlz` 已本地落地；冻结定义未改动，待推送后以双平台 CI 闭合。
- 2026-12-22 M2-S2：落地 E-M2-06 收件人路径（`pakt keygen`、`PAKTKEY1`、bech32 `pakt1…`、`slot_kind=4` X25519+ML-KEM-768 封装/解封、多收件人槽、`--recipient`/`--identity`）；新增 `vectors/v4`（V4.00/V4.01）、`tools/verify_vectors_v4.py`、`fuzz-recipient`；收口依赖精确 pin 与实施约定（见 E-M2-06 落地区段）。本轮未改 v0/v1 冻结字节与 `docs/spec-pakt-1.md`。
- 2026-12-22 M2-S3：冻结 E-M2-03 公共约定/五过滤器伪代码/样本向量与 `vector_set=v5` 决定，随后落地 `pakt-filters`、帧头过滤链、归档/CLI `--filter` 接线、`vectors/v5`（V5.00–V5.02）、独立 `tools/verify_vectors_v5.py` 与 `fuzz-filters`；落实记录见 E-M2-03.3。本轮未改 `docs/spec-pakt-1.md` 与 `vectors/v0`、`v1`、`v2`、`v4`。
- 2026-12-22 M2-S4：按 E-M2-11 落地 PaktLZ 0x01 FAST 确定性编码器、CLI `pack --codec paktlz` 与 `bench codec`、固定语料 `m2-codec-v1`/7z 基线/G1 原始 JSON 与解码内存探针；随后完成热路径优化复测，最终 G1 PASS（解码 5 次中位 **583.480 MB/s**，体积 **1.072553×7z**）；落实记录、优化与边界见 E-M2-11 末尾。本轮未改 E-M2-02 冻结的 PZL1 位流、`vectors/v0`、`v1`、`v2`、`v4`、`v5` 或依赖。
- 2026-12-22 M2-S5：按 E-M2-12 落地 DICTS/SOLID 清单节与跨表校验、帧 `codec_params[0]` → `dict_ref`、PaktLZ/ZSTD 原始内容字典、固实组每帧独占一砖、`--dict auto` 阈值/回退、`--isolate` 三禁与 `--dedupe` 冲突、`vectors/v3`（V3.00–V3.02）、独立 `tools/verify_vectors_v3.py` 与 `fuzz-dict-solid`/扩展 `fuzz-paktlz`/`fuzz-manifest-multibrick`。为不改冻结 `vectors/v5`，`FrameHeader::decode_m1` 保持旧严格语义，新增 `decode_m1_with_dict` 供 M2-S5 解析使用。本轮未改 PZL1 位流、`docs/spec-pakt-1.md` 与 `vectors/v0`、`v1`、`v2`、`v4`、`v5`。
- 2026-12-22 M2-S6：落地 E-M2-04.1 帧级竞争编码（固定元数据下逐字节复现、`META.tier_id=2` 记录策略）与整砖解码内存预算；按 D-M2-09 将 `content_hash` 改为官方编码器默认写出、新增 `--no-content-hash` 显式退出，新增 `vectors/v6`（V6.00 默认写出/V6.01 显式退出）与独立 `tools/verify_vectors_v6.py`；按 D-M2-12 决定调参而非降低目标，将 `bench kdf` desktop 档与 `pack` 默认口令槽统一为 256 MiB/t4/p2，官方 5 次中位 669.161 ms 落入 [500,1000] ms；M0 v0.10b 金标构造器保留 64 MiB/t2/p1 原字节。本轮未改 `docs/spec-pakt-1.md` 与 `vectors/v0`、`v1`、`v2`、`v4`、`v5` 的冻结字节，未改 PZL1 位流。
- 2026-12-22 M2-S7 设计冻结（纯文档）：新增 `docs/M2-S7多线程设计-v1.md`，扩展 E-M2-07 冻结按砖有序滑窗、运行期 `ReadOptions { threads, max_inflight_mem_kib }`、桌面 CLI 显式多线程 96 MiB 窗口预算、确定性错误顺序与 Windows/Linux/Android/macOS/iOS 可移植性约束；未实现代码、未改规范/向量/依赖，Android/macOS/iOS 仍为未验证目标。
- 2026-12-22 M2-S7 设计审查定调（纯文档）：新增 `docs/M2-S7多线程设计审查与定调报告-v1.md`，修正设计中的错误优先级泛化、取消/异常回收协议、窗口内存与 RSS 口径、提取预取范围、内容哈希串行风险、fuzz/worker 资源与可移植性验证边界；设计总体有条件通过，按报告修订后进入 S7a，未改代码/规范/向量/依赖。
- 2026-12-23 M2-S7 实现与本地证据（未推送）：按 E-M2-07 落地 `pipeline.rs` 有序槽位窗口/运行期预算/取消与异常回收，`verify`/`list`/`extract` 接入 `--threads`，`ArchiveReader` 按连续同砖 decode run 预取；新增顺序/并发/panic/创建失败/取消/非砖号 extent 测试与 CLI 端到端测试，工作区测试 239 通过；新增探针与基准脚本，落盘 54.6 MB 多砖派生语料三组 1/2/4/8 线程五轮原始 JSON；`fuzz-manifest-multibrick` 单线程 10^6 与 threads=2/4 各 10^5 通过；fmt/clippy/向量 v0–v6（Rust+Python）/cargo deny/cargo audit/actionlint 通过。`m1-10gib` 10 GiB 五轮回归本轮未重跑，Android/macOS/iOS 仍未验证；落实细节见 `docs/M2-S7实现与证据记录-v1.md`。
- 2026-12-23 M2-S7 10 GiB 回归补证（未推送）：重生成冻结 `m1-10gib` 语料（743 文件、10,737,745,920 B、aggregate SHA-256 `77abad6f…487d8`）并打包默认哈希明文 STORE 归档（10,743,121,055 B、749 entries、1,282 砖），以回退 F5 后由 `6a11118` 构建的 release 完成 `tools/bench_m2_s7_threads.py` 1/2/4/8 线程 × 5 对 × 4 操作共 80 个新进程样本，原始 JSON `docs/bench-results/m2/m2-s7-threads-10gib-20261223.json`。t4/t1 probe verify 中位 10,437.6/31,602.5 ms（约 3.03×）、CLI verify 10,285.3/31,568.2 ms（约 3.07×）、全量 extract 74,597.9/106,112.9 ms（约 1.42×，写盘单线程与共享 VM 波动）；t4 峰值 RSS 中位 72,208.0 KiB/堆 74,208.6 KiB（均低于 98,304 KiB 窗口上界，但预算非 RSS 上限）；一次 t4 全量提取逐文件聚合 SHA-256 与冻结语料一致。S7c 本地证据闭合，仍待推送 CI；Android/macOS/iOS 未验证状态不变。另：F5 并行内容哈希实验已按要求回退并落盘 `docs/M2-S7-F5并行内容哈希攻关记录-v1.md`。
- 2026-12-23 M2-S8 本地收尾（未推送）：全量门禁复跑通过（239 tests、fmt/clippy/release、Rust 向量 v0–v6、干净 venv 独立 Python v0–v6、`verify_content_hash.py`、cargo deny/audit、actionlint）；11 个 `pakt-fuzz` 入口各 10^6 共 11,000,000 输入 0 panic（`docs/fuzz-raw-m2.txt`、`docs/fuzz记录-m2.md`）；新增 `tools/bench_m2_s8_dict_solid.py` 与 `m2-dict-solid-v1` 64 文件/8,000,000 B 语料基准（`docs/bench-results/m2/m2-s8-dict-solid-20261223.json`）：`--dict auto` 在该同质文本/日志语料对 PaktLZ 体积几乎无收益（1.000033×，+48 B）、Zstd 体积增 14.08% 且 pack 变慢 4.51×，继续默认关闭；发现并登记 `m2-codec-v1` 的 `records.sqlite` 随 SQLite 版本变化（E-M2-13）；落盘 `docs/M2签核记录-v1.md`、`docs/M2基准汇总-v1.md`、`docs/M3交接清单-v1.md` 并同步文档/CI；本地签核通过，A11 远程 CI/run ID 待闭合，未改源码/冻结规范/向量/依赖/错误码集合。
- 2026-12-23 M2-S8 远程闭合（后续补记）：用户确认后推送 `10a5b56..f41d33f`；GitHub Actions CI run `51217081319`（`gate (windows-latest)`、`gate (ubuntu-latest)`、`supply-chain`）三作业 `success`（2026-12-23T01:18:41Z–01:23:28Z）；Linux CI 实跑 `cli_keygen_posix_permissions_and_symlink_refusal ... ok`、CLI smoke `--threads 2`、Rust/Python v0–v6 全通过。M2-A11 闭合，M2 已签核并关闭；已同步签核记录/范围冻结/进度/README/CHANGELOG/M3 交接/错误码表与 backlog。
- 2026-12-26：E-M2-04.1 竞争编码追加归档层调整（不改 PZL1 位流、格式字节或冻结向量）：竞争归档帧上限由 8 MiB 收敛为 4 MiB（使 PaktLZ FAST 成为每帧合法候选）；大于 64 KiB 的帧在 64 KiB 样本比较中若所有非 STORE 候选样本均不严格优于 STORE 样帧，则直接写 STORE、不再整帧运行 Zstd/XZ/PaktLZ（平局归 STORE）。旧 8 MiB 竞争归档仍按帧头兼容读取；精确规则见 [Pakt-M3-勘误-v0.3.md](Pakt-M3-勘误-v0.3.md) E-M3-01.2.2。

## 1. 基线与适用范围

- M1 已关闭（`main@33102e3`，用户确认 CI 全绿，未记录 run ID）；M1 字节级口径见 `docs/Pakt-M1-勘误-v0.1.md`（E01–E10），本文件不重复修改。
- `docs/spec-pakt-1.md`、`vectors/v0/`、`vectors/v1/` 保持不动；M2 新向量进 `vectors/v2`（PZL1）、`vectors/v3`（DICTS/SOLID）、`vectors/v4`（T32 收件人路径）、`vectors/v5`（E-M2-03 过滤器与帧头链；因 `vectors/v2` 已冻结而另立）。
- 本文件在实现期间只记录**不改变既有冻结字节**的 M2 口径、字节布局冻结、默认策略和实测结论；若需要改 v0/v1 字节，必须另行升规范版本并附迁移/新向量说明（原则上不允许）。

## 2. M2 实施边界条目

### E-M2-01 M1 基线关闭与 CI 证据

M1 最终提交 `33102e3` 已于 2026-12-22 推送，用户确认 GitHub Actions 双平台 + supply-chain 三作业全绿；未记录 run ID，后续不得补造。M1 签核表中 A10 据此改为 PASS。M2 每次推送后必须补记 run ID/结论（见 R-M2-09）。

### E-M2-02 PaktLZ（0x01 / 0x02）位流与解码边界（2026-12-22 M2-S1 冻结 PZL1）

- 0x01 PaktLZ 与 0x02 PaktLZ-HC **共用同一解码实现**；0x02 仅编码策略不同，编码器可选；两者均为 1.0 必选解码。帧体（frame `body`）是独立自描述的 PZL1 流，解码只依赖帧头 `raw_len`/codec 与帧体本身，不依赖前帧窗口状态；M2-S1 解码器只支持无字典帧，字典引用按 E-M2-05 在 M2-S5 接入（M2-S1 帧头层对 PaktLZ 仅接受空参数或单个零参数）。
- 帧原始大小默认 ≤4 MiB（受超块 `max_frame_raw` 约束，且全局上限 `MAX_FRAME_RAW=16 MiB`）；窗口 `window_log` 12..=25（4 KiB..32 MiB）。`codec_params` 非零字典引用、带过滤器或非零 `frame_flags` 的帧在 M2-S1 由帧头层拒绝（`E_FRAME` 或按既有 `E_CODEC` 规则）。
- 下述字节布局自 2026-12-22 起冻结为 **PZL1**；实现、`vectors/v2` 与独立 Python 校验必须逐字节一致。任何布局变更必须使用新 magic（如 `PZL2`）并新增向量集，不得原地修改 PZL1 或已冻结的 v2 向量。

#### E-M2-02.0 公共约定

- 多字节整数均为小端（`u16 LE` / `u32 LE`）；`varint` 为 PAKT-1 既有 canonical unsigned LEB128（1..10 字节，拒绝 overlong 与非法第 10 字节）；PaktLZ 解码器把 varint 解析失败统一映射为 `E_CODEC`。
- 流由以下顺序拼接，**不得有尾部多余字节**：流头 → `block_count` 个块。
- 块之间：LZ77 历史与 rep 距离缓存跨块保留；rANS 概率表/状态每块重置；阶 1 字面量上下文每块从 `0` 重置；extra 位缓冲区每块独立。

#### E-M2-02.1 流头

| 字段 | 类型 | 约束 |
|---|---|---|
| `magic` | 4 B | 固定 `PZL1` = `50 5A 4C 31` |
| `flags` | u8 | 必须为 `0x00` |
| `window_log` | u8 | `12..=25`；`window_size = 1 << window_log` |
| `block_count` | varint | `1..=raw_len`，且 `block_count <= body_len` |

#### E-M2-02.2 块结构（按 `block_count` 顺序解析）

每块输出必须 ≥1 字节，单帧所有块输出之和必须恰为 `raw_len`。每块字段顺序：

| 顺序 | 字段 | 类型 | 约束/说明 |
|---|---|---|---|
| 1 | `seq_count` | varint | `>=1`；`match_count = seq_count - 1` |
| 2 | `literal_count` | varint | 本块字面量总字节数；`<= raw_len` |
| 3 | `literal_model` | u8 | `0`=阶 0，`1`=阶 1 稀疏行，其他值 `E_CODEC` |
| 4 | `extra_len` | varint | 后续 `extra_bytes` 字节数；必须恰好等于本块实际 extra 位占用字节（见 02.6） |
| 5 | `extra_bytes[extra_len]` | bytes | 见 02.6 |
| 6 | literal 概率表 | 见 02.3 | 即使 `literal_count == 0` 也必须存在合法表 |
| 7 | literal rANS 流 | 见 02.4 | `symbol_count = literal_count` |
| 8 | lit_len 概率表 | 阶 0 | 见 02.3 |
| 9 | lit_len rANS 流 | 见 02.4 | `symbol_count = seq_count` |
| 10 | match_len 概率表 | 阶 0 | 仅 `match_count > 0` 时存在 |
| 11 | match_len rANS 流 | 见 02.4 | 仅 `match_count > 0` 时存在，`symbol_count = match_count` |
| 12 | distance 概率表 | 阶 0 | 仅 `match_count > 0` 时存在 |
| 13 | distance rANS 流 | 见 02.4 | 仅 `match_count > 0` 时存在，`symbol_count = match_count` |

块头基本计数约束（分配/解码前预检）：`seq_count == 0` 为 `E_CODEC`；`min_output = literal_count + 3 * match_count` 必须无溢出且 `1 <= min_output <= raw_len - 已输出`，否则 `min_output == 0` 或乘法溢出为 `E_CODEC`，超出剩余 `raw_len` 为 `E_RAW_LEN`。`literal_count == 0 && seq_count == 1` 会导致零输出块，必须拒绝（`E_CODEC`）。

#### E-M2-02.3 概率表与归一化

- **阶 0 表**（literal_model=0 的 literal、lit_len、match_len、distance）：精确 256 个 `u16 LE` 频数，顺序 symbol 0..255，无其他头；频数之和必须等于 `4096`（scale bits=12）。`literal_count == 0` 的阶 0 literal 表也必须是合法 256×u16 表（向量编码器约定 `freq[0]=4096`，其余为 0；解码器只校验和为 4096）。
- **阶 1 literal 表**：`varint ctx_count`（0..=256）；随后 `ctx_count` 行，按 `context` 升序、不可重复：
  - `u8 context`；
  - `varint entry_count`（1..=256）；
  - `entry_count` 个 `(u8 symbol, u16 LE freq)`，symbol 严格升序、`freq >= 1`；
  - 每行频数之和必须等于 `1024`（scale bits=10）。
- 解码时上下文 `ctx` 从 `0` 开始（每块重置），每解出一个 literalsymbol `b` 后 `ctx = b`；`literal_count` 个符号都在本块同一 literal 流中。表内缺少当前 `ctx` 的行按 `E_CODEC` 拒绝。
- 任一表频数和不符、表项乱序/重复、`freq==0` 表项、symbol/context 越界或 `entry_count` 非法均 `E_CODEC`。解码表构造：按 symbol 升序累加 `start[symbol]`，把 `decode_slots[start..start+freq]` 填为 symbol。阶 0 与阶 1 表的 `start` 均 `< 4096`，可存入 u16。
- 参考向量编码器的频数归一化（仅约束向量生成，解码器不执行）：只对 count>0 的 symbol 保底 1，`remaining=M-k` 按 `floor(count_i*remaining/total_count)` 分配，余数按 `(fraction 降序, symbol 升序)` 各 +1；空直方图（仅空 literal 流）使用阶 0 约定 `freq[0]=M`。

#### E-M2-02.4 rANS 流（32 位状态、4 路交错）

- 常量：`RANS_L = 1 << 23`；阶 0 `M=4096, scale=12`；阶 1 literal `M=1024, scale=10`。
- 每个 rANS 流字节布局：`u32 LE state[4]`（4 个初态）→ `varint lane_len[4]`（4 条 payload 长度）→ `payload lane0` `payload lane1` `payload lane2` `payload lane3`（各 `lane_len[i]` 字节）。无额外头部。
- 符号按解码顺序索引 `i=0..symbol_count-1` 分配给 `lane = i % 4`。每个初态必须在 `[RANS_L, RANS_L << 8)` 内（`RANS_L << 8 = 2^31`），否则 `E_CODEC`。
- 每解码一个符号（从归属 lane 的当前状态）：
  ```
  slot = state & (M - 1)
  sym  = decode_table[slot]
  freq = freq_table[sym]; start = start_table[sym]
  new_state = freq * (state >> scale) + (slot - start)   // 无溢出 u32；溢出 E_CODEC
  state = new_state
  while state < RANS_L:
      if lane_cursor == lane_end: E_CODEC (截断)
      state = (state << 8) | payload[lane][lane_cursor]
      lane_cursor += 1
  ```
  状态更新后必须 `< RANS_L << 8`；`freq` 必为正数（decode_table 只填有正频数的 symbol）。
- 流结束时（必须恰好解出声明的 `symbol_count` 个符号）：4 个 lane 状态都等于 `RANS_L`，且 4 个 lane cursor 都恰好到达各自 payload 末尾；否则 `E_CODEC`。`symbol_count == 0` 时要求 4 个初态均为 `RANS_L` 且 4 个 `lane_len` 均为 0。
- 编码为解码逆过程：对每个 lane 的符号逆序编码，`x_max = ((RANS_L >> scale) << 8) * freq`；`state >= x_max` 时输出 `state & 0xff` 并 `state >>= 8`；再 `state = ((state / freq) << scale) + (state % freq) + start`。lane 输出字节按发射逆序写入 payload，使解码器正向读取。

#### E-M2-02.5 长度与距离符号

- 长度值 `v`（`lit_len` 直接为 v；`match_len` 编码 `v = match_len - 3`，所以 `match_len >= 3`）：symbol 为 u8：
  - `v < 64`：`symbol = v`，无额外位；
  - `v >= 64`：`t = v - 63`（≥1），`n = floor(log2(t))`，`symbol = 64 + n`（最大 `88`，即 `n <= 24`）；额外位 `n` 位，值 `t - (1 << n)`（LSB-first，见 02.6）。
  - 解码：`symbol < 64` → `v=symbol`；`64 <= symbol <= 88` → `n=symbol-64`，读 `n` 位 extra `e`，`v = 63 + (1<<n) + e`；`symbol > 88` 为 `E_CODEC`。
- 距离符号 u8：
  - `0..=3`：rep0..rep3。帧内 rep 缓存初始 `[0,0,0,0]`（0 无效，首次出现必须非 rep 或引用已更新过的非零项）。取 `dist = rep[r]`，要求 `dist > 0`；MTF 更新：`new[0]=old[r]`，`new[1..=r]=old[0..r-1]`，`new[r+1..]` 不变。`dist == 0` 为 `E_CODEC`。
  - `4..=29`：`slot = symbol - 4`（0..25）；`dist = (1 << slot) + extra`，其中 `slot == 0` 无额外位，`slot > 0` 读 `slot` 位 extra；随后 rep 缓存更新为 `[dist, old[0], old[1], old[2]]`。
  - `symbol >= 30` 为 `E_CODEC`。
  - 任何距离都必须满足 `dist <= window_size` 且 `dist <= 当前可用历史长度`（无字典 M2-S1 时 `历史长度 = 已输出字节数`；字典接入后为 `dict_len + 已输出字节数`），否则 `E_CODEC`。

#### E-M2-02.6 extra 位打包与序列解码

- 每块所有额外位按 sequence 顺序写入本块 `extra_bytes`：每个 sequence 先写 `lit_len` 的额外位（若有），若该 sequence 是匹配段再写 `match_len` 的额外位，再写 distance 的非 rep 额外位（若有）。**LSB-first**：先写入的位位于当前字节 bit0，依次 bit1..bit7，满 8 位进下一字节；末尾不足 8 位的高位补 0。
- 解码完本块所有 sequence 后：实际消费位数 `bit_pos` 必须满足 `ceil(bit_pos/8) == extra_len`，且 `extra_bytes` 中 `bit_pos` 之后的 padding 位全为 0；否则 `E_CODEC`。没有任何额外位时 `extra_len` 必须为 0。
- 每块 sequence 解码：`seq_count` 个 sequence 按序执行；前 `match_count = seq_count - 1` 个含匹配，最后一个为纯尾字面量段：
  1. 从 lit_len 流解 symbol → `lit_len`（含 extra）；
  2. 从 literal 流解 `lit_len` 个字节并追加到输出（阶 1 按上文更新 ctx）；同时校验本块累计字面量不超过 `literal_count`（超出 `E_CODEC`）、输出不超过 `raw_len`（超出 `E_RAW_LEN`）；
  3. 若 `seq < match_count`：从 match_len 流解 symbol → `match_len = v + 3`；从 distance 流解 symbol → `dist`；二者 extra 按 02.5 读取；校验 `输出+match_len <= raw_len`（超出 `E_RAW_LEN`）；用输出缓冲（及字典，若接入）作历史逐字节复制 `match_len` 字节并正确处理重叠（`dist < match_len` 允许，源位置随输出前进逐字节递增）。
- 块结束校验：`lit_decoded == literal_count`（否则 `E_CODEC`）；所有本块存在流的 rANS 状态/游标按 02.4 收尾；extra 按上段收尾；块输出 ≥1 字节。否则 `E_CODEC`。
- 帧结束：`block_count` 个块全部解析后必须恰好消耗完帧体（有尾部多余字节 `E_CODEC`），且总输出长度恰为 `raw_len`（否则 `E_RAW_LEN`）。输出超过 `raw_len` 一律 `E_RAW_LEN`。

#### E-M2-02.7 无效输入、内存预算与错误码映射

- 解码前先做帧头/长度/预算检查：`raw_len == 0 || raw_len > MAX_FRAME_RAW` 为 `E_FRAME`（实际路径帧头还会对 `raw_len > max_frame_raw` 报 `E_FRAME`）；解码工作集估算 `ceil(raw_len/1024) + 1024 KiB`（`PAKTLZ_FIXED_WORKSPACE_KIB=1024`，含阶 0/1 解码表、流状态与临时缓冲；M2-S5 字典接入时加字典长度），超过有效 `max_decoder_mem_kib` 为 `E_LOCAL_BUDGET`，必须在分配输出缓冲前拒绝。M2-S1 `codec.rs` 保持 M1 有效上限口径（`M1_LOCAL_DECODER_MEM_KIB=24576` 与超块声明取小）。
- `E_FRAME`：帧头层字段非法（`raw_len` 越界、`frame_flags`/`filter_count` 非零、codec 参数数量/取值非法、`body_len==0` 等）；`E_FRAME` 在 PaktLZ 帧头层对 0x01/0x02 仅接受空参数或单个零参数，非零参数留给 M2-S5 的 DICTS 语义前不启用。
- `E_LOCAL_BUDGET`：仅上述内存预算预检失败。
- `E_RAW_LEN`：任何写输出超过 `raw_len`（字面量段/匹配段/块最小输出超过剩余）或最终输出长度不等于 `raw_len`。
- `E_CODEC`：PZL1 magic/flags/window_log/block_count 非法；帧体截断或尾部多余字节；varint 非法/overlong；块计数非法（`seq_count=0`、零输出块、`literal_count` 与字面量流总和不符、`min_output` 溢出）；概率表非法（类型、阶、行/项顺序、频数和、零频项、行缺失）；rANS 初态越界、符号耗尽、lane 字节不足、更新溢出、结束状态/游标不符、保留符号（长度 >88、距离 >=30）；extra 位不足/多余/非零 padding；距离 0、rep 未初始化、距离超窗口或超历史；块/流解析任何其他结构错误。
- 向量编码器（参考辅助）必须写出与解码器一致的归一化表、4 lane rANS 流、LSB-first extra 与上述精确字节；它用于 M2-S1 `vectors/v2` 与单元测试，不代表 M2-S4 的 FAST 压缩率/速度实现。`vectors/v2` 至少覆盖：字面量-only 阶 0（单块）、含匹配/rep/长度与距离 extra/多 lane 的流、阶 1 字面量 + 多块（0x01 与 0x02 共用解码验证）。
- **M2-S1 实现记录（不改变本节冻结定义）**：解码器位于 `crates/pakt-cli/src/paktlz.rs`，`codec.rs` 对 0x01/0x02 共用分派；参考 fixture 编码器 `encode_fixture_blocks` 仅用于向量/测试，不是 FAST 压缩器。`vectors/v2/` 为 V2.00（字面量阶 0）、V2.01（匹配/rep/extra）、V2.02（阶 1 + 多块，codec_id 0x02），`tools/verify_vectors_v2.py` 独立重解析 PZL1，`fuzz_paktlz` 对解码路径做确定性变异。当前 PZL1 阶 0 表固定 256×u16，短输入向量体大于原文属格式开销，压缩率/速度定位待 M2-S4 基准实测。

### E-M2-03 必选过滤器与帧头（2026-12-22 M2-S3 冻结并本地实现）

- 必选 ID：`NONE=0x00`、`DELTA=0x01`（param=log2(stride) ∈ {0,1,2,3} → 1/2/4/8）、`SHUFFLE=0x02`（param=log2(width) ∈ {1,2,3,4} → 2/4/8/16）、`BCJ-X86=0x10`（param=0）、`BCJ-ARM64=0x11`（param=0）；`BCJ-RISCV=0x12` 可选、M2 不实现。
- 过滤器链长度 ≤8；编码按帧头顺序应用，解码逆序还原；`NONE` 只允许作为无操作占位（若出现须在链中不改变语义），每项 `(id,param)` 校验非法组合拒绝。
- M2-S3 须把每个过滤器的伪代码、参数语义与测试向量写入本文件（或独立附件）后再实现；未知/未实现且不在必选集的过滤器返回 `E_FRAME`。过滤器逆变换失败/长度不符不得 panic，按对应错误码拒绝。

#### E-M2-03.0 公共约定（M2-S3 冻结）

- 过滤器均为**长度保持**的原地双射：`len` 不变，任意字节序列（含空序列、尾部不足步长/字长）都必须可逆且不 panic；操作均在 256 模算术或 32 位模算术下进行，`u32` 小端读写。
- 帧头字段顺序冻结为：`codec_id u8 ‖ frame_flags u8=0 ‖ filter_count u8 ‖ (filter_id u8, filter_param u8)×filter_count ‖ varint param_count ‖ varint codec_params[param_count] ‖ varint raw_len ‖ varint body_len`。`filter_count <= 8`；`filter_count` 与每项 `(id,param)` 在解析 `param_count` 之前校验，非法链立即 `E_FRAME`；不足 `3 + 2*filter_count` 字节（即过滤项截断）按 varint/头部截断语义 `E_TRUNCATED`。
- `codec_params` 规则沿用 M2-S1：`STORE(0x00)`/`XZ(0x11)` 必须 `param_count=0`；`ZSTD(0x10)`/`PaktLZ(0x01)`/`PaktLZ-HC(0x02)` 接受 `param_count=0` 或单个值 0，`param_count>1` 或非零值分别 `E_FRAME`/`E_CODEC`（非零字典引用留 M2-S5）。`frame_flags != 0` 为 `E_FRAME`。
- 编码管线：`raw -> apply(chain[0]) -> ... -> apply(chain[n-1]) -> codec_encode -> frame body`；解码：`codec_decode -> invert(chain[n-1]) -> ... -> invert(chain[0]) -> raw`。`raw_len` 是过滤器前后共同的长度（因长度保持）；解码输出或逆过滤前后长度不等于 `raw_len` 报 `E_RAW_LEN`。
- 非法过滤器 ID（含未实现的 `0x12 BCJ-RISCV`、未定义 ID、实验 ID）或非法参数组合（`NONE.param != 0`、`DELTA.param > 3`、`SHUFFLE.param` 不在 `1..=4`、`BCJ-*.param != 0`）以及 `filter_count > 8` 均返回 `E_FRAME`。链中 `NONE(0,0)` 合法且为恒等变换；链为空等价无过滤器。

#### E-M2-03.1 五个必选过滤器伪代码（M2-S3 冻结）

1. **NONE (0x00)，param 必须为 0**：`apply/invert(data): return data`（恒等）。
2. **DELTA (0x01)，param p∈{0,1,2,3}，stride = 1 << p**：
   ```
   apply(buf, stride):
     for i = len(buf)-1 downto stride:
       buf[i] = (buf[i] - buf[i-stride]) mod 256
   invert(buf, stride):
     for i = stride to len(buf)-1:
       buf[i] = (buf[i] + buf[i-stride]) mod 256
   ```
   前 `stride` 字节不变；`len <= stride` 时不变；逆变换必须升序以保证 `buf[i-stride]` 已还原。
3. **SHUFFLE (0x02)，param p∈{1,2,3,4}，width = 1 << p**：
   ```
   q = len(buf) / width; tail_start = q * width
   apply(buf, width):   // q 行 × width 列按行读到 width 行 × q 列
     for i in 0..q-1: for lane in 0..width-1:
       new[lane*q + i] = old[i*width + lane]
     buf[tail_start..len] 原样保留
   invert(buf, width):  // width 行 × q 列转置回 q 行 × width 列
     for i in 0..q-1: for lane in 0..width-1:
       new[i*width + lane] = old[lane*q + i]
     buf[tail_start..len] 原样保留
   ```
   实现可用原地循环置换（不要求额外整帧拷贝），结果必须与上式逐字节一致；`q=0` 或 `q=1` 时恒等。
4. **BCJ-X86 (0x10)，param 必须为 0**：
   - 仅识别 `0xE8`（CALL rel32）与 `0xE9`（JMP rel32）立即数；参数（opcode）字节本身不修改，处理字段后跳过 5 字节，因此正逆扫描位置完全一致，对任意输入是双射。
   ```
   i = 0
   while i + 5 <= len(buf):
     op = buf[i]
     if op == 0xE8 || op == 0xE9:
       v = u32_le(buf[i+1 .. i+5])
       apply:  v = (v + (i + 5)) mod 2^32
       invert: v = (v - (i + 5)) mod 2^32
       buf[i+1 .. i+5] = u32_le(v)
       i = i + 5
     else:
       i = i + 1
   ```
   末尾不足 5 字节原样保留；相对位移是相对下一条指令地址 `i+5`。
5. **BCJ-ARM64 (0x11)，param 必须为 0**：
   - 仅识别 4 字节字对齐的 `BL imm26`（`word & 0xFC000000 == 0x94000000`）与 `B imm26`（`word & 0xFC000000 == 0x14000000`）；改写低 26 位立即数（相对 word 偏移 → 绝对 word 索引），高 6 位 opcode 不变，按 4 字节步进扫描保证双射。
   ```
   for i = 0; i + 4 <= len(buf); i += 4:
     w = u32_le(buf[i..i+4])
     op = w & 0xFC000000
     if op == 0x94000000 || op == 0x14000000:
       imm = w & 0x03FFFFFF
       idx = (i / 4) as u32
       apply:  imm = (imm + idx) mod 2^26
       invert: imm = (imm - idx) mod 2^26
       buf[i..i+4] = u32_le(op | imm)
   ```
   `len % 4` 的尾部字节原样保留。

#### E-M2-03.2 冻结示例向量（M2-S3 先行样本；完整 JSON 见 `vectors/v5`）

| 用例 | 参数 | 输入 hex | 正向输出 hex |
|---|---|---|---|
| NONE | param=0 | `00010203` | `00010203` |
| DELTA stride=1 | param=0 | `0103060a` | `01020304` |
| DELTA stride=2 | param=1 | `01020507090b` | `010204050404` |
| SHUFFLE width=2（含 1 B 尾巴） | param=1 | `0102030405` | `0103020405` |
| SHUFFLE width=4（9 B） | param=2 | `0011223344556677aa` | `0044115522663377aa` |
| BCJ-X86 CALL/JMP | param=0 | `e800000000e9fbffffff` | `e805000000e905000000` |
| BCJ-X86 非 opcode 前缀 | param=0 | `90e801000000` | `90e807000000` |
| BCJ-ARM64 NOP+BL | param=0 | `1f2003d504000094` | `1f2003d505000094` |

- 链式帧样本（V5.01 基础）：`raw = 0102102030405060`，链 `[DELTA(param=1), SHUFFLE(param=2)]`：DELTA 中间值 `01020f1e20202020`，正向过滤后 `012002200f201e20`。STORE 帧头为 `00 00 02 01 01 02 02 00 08 08`，完整帧 `00000201010202000808012002200f201e20`（共 18 B）；逆序还原必须得到原 `raw`。
- 负向表（帧头自身合法字节流、过滤器链非法 → `E_FRAME`）：`filter_count=9`；`NONE(0,1)`；`DELTA(1,4)`；`SHUFFLE(2,0)`；`SHUFFLE(2,5)`；`BCJ-X86(0x10,1)`；`BCJ-ARM64(0x11,1)`；未实现的 `BCJ-RISCV(0x12,0)`；未知 `(0x03,0)`/`(0x20,0)`/`(0xE0,0)`。截断过滤项（`filter_count=1` 但缺少 `param` 字节）→ `E_TRUNCATED`。
- 向量集决定：M2-S1 已冻结 `vectors/v2`（3 条 PZL1 向量），M2-S3 不原地修改 v2；过滤器与帧头链新增 `vector_set = v5` → `vectors/v5/`（`V5.00` 过滤算法样本、`V5.01` 帧头链完整帧、`V5.02` 非法过滤器链负向），配 `tools/verify_vectors_v5.py` 独立 Python 校验（纯 Python 重实现五过滤器与帧头解析，不调用 Rust）。该调整遵循 D-M2-11“新增能力另立 vector_set”，原冻结 `vectors/v0`、`v1`、`v2`、`v4` 均不变。

#### E-M2-03.3 落实记录（M2-S3 本地实现，不改变上述冻结定义）

- 新增 workspace 成员 `crates/pakt-filters`（`#![forbid(unsafe_code)]`，仅依赖 path `pakt-spec`，无新增第三方 crate/Cargo.lock 外部版本变化）：对外提供 `apply`/`invert`（单个 `FilterSpec`）与 `apply_chain`/`invert_chain`（整链先校验、正向按帧头顺序、逆向按逆序）；`NONE`/`DELTA`/`SHUFFLE`/`BCJ-X86`/`BCJ-ARM64` 按 E-M2-03.1 伪代码实现。`SHUFFLE` 用原地循环置换 + `ceil(n/64)*8` B visited 位图（16 MiB 帧上限对应约 2 MiB），不额外做整帧拷贝，`q<=1` 或尾部字节原样保留。
- 帧头与容器接线：`pakt-spec::frame` 新增 `FilterSpec`（含 `validate`）与 `FilterChain`（`new`/`empty`/`as_slice`/`validate`，长度 ≤8），`FrameHeader` 增加 `filters`；`encode_m1`/`decode_m1`/`validate_m1` 按冻结字段顺序编解码并严格校验（非法 ID/参数/超过 8 项/`frame_flags!=0`/`codec_params` 违规分别按 E-M2-03.0 映射；过滤项字节不足 `E_TRUNCATED`）。M0 `encode`/`decode` 仍拒绝任何非空过滤器链，原 `STORE("hello")` 字节 `000000000505` 不变。
- `pakt-cli`：`M1PackOptions.filters` 默认空链；`archive::encode_m1_frame` 对数据帧先应用过滤链再编码 codec body，清单帧固定空链；`archive.rs` 与 `stream.rs` 的数据帧接入 `options.filters`（未带过滤器时归档逐字节不变）；`layout.rs` 的单帧/多帧解码在 codec 输出后调用 `invert_chain`；`pack` 新增可重复 `--filter`，语法 `none`、`delta:0-3`、`shuffle:1-4`、`bcj-x86`、`bcj-arm64`，最多 8 项，顺序即帧头顺序，非法参数返回 `E_ARG` 退出 2；`pack --help` 同步列出该选项。
- 测试与负向：`pakt-filters` 7 个单测覆盖冻结样本、DELTA 4 档/长度/尾部、SHUFFLE 参考转置与往返、BCJ-X86/ARM64 任意尾部、链顺序与最大长度、非法 spec 不改缓冲；`pakt-spec::frame` 新增 3 个测试（+属性测试保持 4），`pakt-cli` 新增 `archive::tests::m1_builder_filter_chain_roundtrips_all_codecs_and_changes_frames`（Store/Zstd/Xz、多帧/单帧、链 `[DELTA:1,SHUFFLE:2,BCJ-X86,BCJ-ARM64]`）、`layout::tests::single_and_multi_frame_decoders_invert_filter_chains`（精确 V5.01 帧字节、混合砖、非法 `0x12` → `E_FRAME`）、`tests::cli_filter_chain_roundtrip_and_argument_errors`（三 codec pack/verify/extract 与非法参数/9 项链退出 2），并扩展流式 builder 与内存 builder 逐字节一致测试的带过滤断言。
- 向量与独立校验：`vectors/v5/` 落盘 `v500_filter_algorithms.json`（V5.00，26 个算法用例）、`v501_frame_filter_chain.json`（V5.01，5 个完整帧链：DELTA1+SHUFFLE2、五过滤器全链、8 项链最大、空链、仅 NONE）、`v502_filter_negative_headers.json`（V5.02，19 个头部负向用例）及 `MANIFEST.txt`/`README.md`；Rust `pakt-vectors check vectors/v5` → `ALL 3 VECTORS OK`；`tools/verify_vectors_v5.py` 纯标准库独立重实现五过滤器与帧头解析 → `V5.00 26 algorithm cases`、`V5.01 5 frame chains`、`V5.02 19 negative headers`、`ALL 3 V5 VECTORS OK`。
- fuzz 与 CI：新增 `crates/pakt-fuzz/src/bin/fuzz_filters.rs`（`fuzz-filters` bin），随机变异 `FrameHeader::decode_m1`、单过滤器 ID/参数与 0..10 项随机链的应用/逆变换往返；`--profile fuzz` 运行输出 `target=filters iterations=1000000 seed=0x50414b540000000d elapsed_ms=1160 max_len=2048 status=ok`，0 panic。`.github/workflows/ci.yml` 已扩展 Rust `check vectors/v5`、独立 Python `verify_vectors_v5.py vectors/v5` 与带 `--filter delta:1 --filter shuffle:2` 的 CLI smoke，`actionlint` 通过。
- 边界：BCJ-X86 仅识别 `E8/E9` 并跳过 5 字节字段，BCJ-ARM64 仅识别字对齐 `BL/B`（不是 xz 完整 BCJ 实现的逐项移植）；`BCJ-RISCV 0x12` 仍为预留拒绝（`E_FRAME`）；过滤器阶段临时工作内存（SHUFFLE visited 位图 ≤2 MiB/16 MiB 帧；编码端过滤后缓冲）已在 M2-S6 并入整砖解码内存预算公式与 `E_LOCAL_BUDGET` 预检（见 `docs/M2基准汇总-v1.md` §4）；`vectors/v0`、`v1`、`v2`、`v4` 与 `docs/spec-pakt-1.md` 均未改动；`f41d33f` 已推送并由 CI `51217081319` 覆盖。
- 2026-12-23 差异核查口径：规格 v0.7 §6.2 的“按内容自动检测过滤器”**未实现且不在当前范围**。官方编码器只在显式 `--filter` 时应用过滤链，默认空链，`--compete` 不隐式猜测链（与 E-M2-04.1 一致）；因此既有无过滤归档字节不变。自动选择器若后续立项，须先冻结选择器/预算/阈值/测试向量与收益证据，已登记 `docs/backlog.md`。

### E-M2-04 帧级竞争编码与默认档

- 候选集仅限必选 codec（STORE/PaktLZ/PaktLZ-HC(若启用编码)/ZSTD-PASSTHRU/XZ-PASSTHRU）；小帧全试，大帧可按样本预估后对候选复验；任何情况下不得选出超过 `max_frame_raw`/`stored_len` 限额的体。
- tie-break（规范 v0.5 D19）：体积相同取 `codec_id` 较小者；仍相同取过滤器链按 `(id,param)` 字典序较小者。归档必须可在固定 `archive_uuid`/`created_ns`/随机源测试注入下逐字节复现。
- BALANCED 1.0 默认仍为 `0x11 XZ-PASSTHRU`（单流 XZ、仅 LZMA2 filter、空 `codec_params`）；PaktLZ-HC 仅在同一固定语料上**体积与单核解码吞吐双胜**并留下原始 JSON 后，才可讨论切换默认档（切换须在 M2 勘误或 1.0 签核记录明确记录）。

#### E-M2-04.1 M2-S6 竞争模式的实现口径

- `pack --compete` 显式启用，未启用时保留既有 `--codec`、过滤链和默认 STORE；启用时 `META.tier_id=2`，单帧上限 8 MiB，`--codec paktlz` 仍维持 4 MiB FAST 分帧。`--codec` 在竞争模式用于确定 `--dict auto` 的字典归属，不限制候选集。清单帧和字典砖写法不变。
- 候选为 STORE、PaktLZ FAST（整帧至多 4 MiB）、ZSTD、XZ，各比较空过滤链与显式 `--filter` 链（若非空）；不隐式猜测链。字典只给匹配其 codec 的候选，其余写 `dict_ref=0`，固实帧同规则。已有格式字段可表示这些组合，不改既有向量。
- ≤64 KiB 的帧全试；更大的帧先编码前 64 KiB 样本，保留排名最前两个非 STORE 候选做整帧实测，并始终实测无过滤 STORE 作为后备。排名比较完整帧字节长度（包含头部，不计外层砖填充），然后 `codec_id` 和过滤链 `(id,param)` 字典序。淘汰超过砖容纳上限的候选；任何拟选中的帧都要用生产解码器和预算解开、逆过滤并逐字节复验，失败就不写入。不以样本大小直接写入，编码失败仍上报。
- M2-S6 收口决定：不扩展固定 META 结构，也不改变既有清单字节；`--compete` 写入 `META.tier_id=2`，各帧头记录实际选中的 `codec_id`、`codec_params` 与过滤链。完整候选/筛选策略不持久化到归档，复现需相同输入、显式 `--compete`/`--filter`/`--dict auto` 参数与固定随机源。`competition_reproduces_whole_archive_with_fixed_metadata` 验证固定元数据下两次打包逐字节一致、META `tier_id=2` 与成员提取一致；该边界作为 M2-A5 的最终记录。
- **2026-12-26 归档层调整（替代上述“单帧上限 8 MiB”与“不以样本大小直接写入”的旧口径）**：竞争模式实际写入统一使用 4 MiB 帧上限（有效值 `min(调用方 max_frame_raw, 4 MiB)`；原有 ≤8 MiB 的输入上界校验保留），使 PaktLZ FAST 在每帧都是合法候选，`--codec paktlz` 的分帧说明不再与竞争模式有 8 MiB/4 MiB 分歧。对 `raw.len() > 64 KiB` 的帧，先用 64 KiB 前缀比较 STORE 样帧长度与各非 STORE 候选的样本帧长度（完整帧字节长度含帧头）；若所有非 STORE 候选都不严格小于 STORE 样帧，直接选 STORE 写帧（不运行整帧 Zstd/XZ/PaktLZ 编码），平局归 STORE。若有候选样本胜出，仍按原规则保留排名前两的非 STORE 候选做整帧实测、预算检查与往返复验。≤64 KiB 帧仍全候选实测。`tier_id=2`、候选集合、混合 codec 砖与读取兼容不变；旧 8 MiB 竞争归档仍按超块/帧头读取。精确规则见 [Pakt-M3-勘误-v0.3.md](Pakt-M3-勘误-v0.3.md) E-M3-01.2.2。

### E-M2-05 DICTS / SOLID / 字典与隔离

- DICTS 节（按规格 v0.5 补全）：`varint dict_count`；每项 `u8 codec_id ‖ varint brick_index`；`dict_ref = 序号 + 1`；字典为普通加密砖。帧 `codec_params[0] = dict_ref`（`param_count=0` 等价无字典）；0x11 必须无参数（带参 `E_FRAME`）；STORE 不得使用非零字典引用。
- SOLID 节：`varint group_count`；每组 `varint member_count(≥1) ‖ member_count×varint file_entry_index（严格升序、互异） ‖ varint first_brick ‖ varint brick_count(≥1)`；组占用连续砖号 `[first_brick, first_brick+brick_count)`；成员文件按路径顺序拼逻辑流并按帧边界切分，单文件提取最多解 1 帧。
- `--dict auto` 默认关，阈值严格用规格 §6.4（≥64 个单文件、单文件 ≤1 MiB、这些文件总原始 ≥1 MiB、占清单条目 ≥30%，且输入可 seek）；不满足静默回退无字典并输出一行说明；`--isolate` 禁用共享字典/固实组/去重；CLI 拒绝 `--isolate --dedupe` 为 `E_ARG`。
- 认证边界：按成员提取不重算整档 Merkle 根、不检测未选砖篡改（M1 E10 延续）；固实组下若成员与其他文件共享帧，提取需解码该帧；这些边界必须写进 README/签核与测试说明，不静默弱化语义。

### E-M2-06 收件人槽与 `PAKTKEY1`（M2-S2 实现）

- `pakt keygen --secret-out FILE [--public-out FILE]`：私钥文件固定 2448 B：`magic[8]="PAKTKEY1" ‖ version u16=1 ‖ kind u16=1 ‖ reserved u32=0 ‖ x25519_sk[32] ‖ ml_kem_768_dk[2400]`（小端）；`ml_kem_768_dk` 必须是 FIPS 203 完整展开的解封装私钥，不得只写 64 B 种子；POSIX 权限 0600、不覆盖已存在文件、拒绝符号链接。
- 公钥文本：标准 bech32，HRP `pakt`、仅接受小写、标准校验和；解码后公钥 1216 B（X25519+ML-KEM-768 拼接布局按规格 §5.1 实现并在 M2-S2 冻结成测试向量）；坏校验和/大小写违规/长度不符报 `E_ARG`。
- `slot_kind=4`：`kdf_id=0`、`wrap_id=3`、`kdf_flags=0`、`m=t=p=0`、`salt=0^32`、`payload_len=1168`；payload=`eph_x25519_pk[32] ‖ mlkem768_ct[1088] ‖ wrapped_dek[32] ‖ tag[16]`；AAD 沿用 `"pakt/keyslot/v1" ‖ record[0..58+label_len]`。
- 解包：正确私钥成功；错误私钥/篡改槽返回 `E_UNLOCK_FAILED`（不泄露细节）；T32 向量进 `vectors/v4` 并由独立 Python 校验（至少覆盖 PAKTKEY1 布局、bech32 编解码、槽封装/解封与错误路径）。密码库只用成熟实现（候选 `x25519-dalek`、`ml-kem`、`bech32`），精确 pin 后跑 deny/audit；不自研原语。
- **M2-S2 落地约定与依赖**：
  - 依赖精确 pin：`ml-kem = "=0.3.8"`（`default-features=false, features=["alloc","zeroize"]`）、`x25519-dalek = "=3.0.0"`（`default-features=false, features=["static_secrets","zeroize"]`）、`bech32 = "=0.9.1"`（0.12 有 1023 字符长度上限，不适用 1957 字符公钥）、`getrandom = "=0.2.17"`；workspace `rust-version` 升到 `1.89`（`ml-kem 0.3.8` MSRV），未改外部冻结字节。所选 `pakt1…` 公钥字符串固定 **1957 字符**（1216 B → 5-bit 组 + 6 字符校验和），采用标准 bech32 校验和常数 1、全小写、无 90 字符上限；原始公钥布局为 `X25519 pk[32] ‖ ML-KEM-768 ek[1184]`。
  - CLI 约定：`pakt keygen --secret-out FILE [--public-out FILE]` 成功时 stdout 打印一行 `pakt1…`；`--public-out` 写入同一字符串加换行（POSIX 0644）；`--secret-out` 为 `create_new` 独占创建（POSIX 0600），目标已存在、与 `--public-out` 同路径或为符号链接均报 `E_ARG`（exit 2）且不覆盖。解锁参数统一为 `verify|list|extract --identity FILE`；`pack --recipient <pakt1…>` 可重复（1..65535 个槽，顺序尝试解封，任一收件人私钥可解锁）；`pack --identity` 报 `E_ARG`。`--plaintext`/`-p --password`/`--password-file`/`--identity`/`--recipient` 五选一互斥，`PAKT_PASSWORD` 仅在没有显式 secret flag 时生效。
  - `PAKTKEY1` 错误码映射：长度不符/`kind != 1`/`reserved != 0`/展开私钥 `H(ek)` 校验失败 → `E_FORMAT`；`magic` 不符 → `E_MAGIC`；`version != 1` → `E_VERSION`。bech32 校验和、大小写、HRP、长度、变体或非规范 padding 错误 → `E_ARG`。低阶 X25519 收件人公钥（`was_contributory()` 为假）在封装时拒绝并报 `E_ARG`；错误私钥、错误槽标签、篡改 kind4 槽（头部 AAD 或 payload）统一 `E_UNLOCK_FAILED`。
  - `slot_kind=4` 派生公式：`ss = X25519(eph_sk, recipient_x25519_pk) ‖ ML-KEM-768.Decaps(dk, mlkem_ct)`；`kek = HKDF-SHA-256(salt=0^32, ikm=ss, info="pakt/recipient-kek/v1" ‖ eph_x25519_pk ‖ mlkem_ct)`；`wrapped_dek‖tag = XChaCha20-Poly1305.Seal(kek, nonce=0^24, AAD=slot_aad, DEK)`；label 固定 `"recipient"`。
  - 向量与 fuzz：`vectors/v4` 含 V4.00（PAKTKEY1/bech32 身份与负向变异）与 V4.01（确定 kind4 槽及篡改/错误身份/低阶公钥负向）；独立 `tools/verify_vectors_v4.py` 使用纯 Python bech32 与 pycryptodome ML-KEM/X25519/XChaCha 重算；`fuzz-recipient` 对 `PAKTKEY1`、bech32 与 kind4 槽解码/解封做确定性变异 10^6 次 0 panic。

### E-M2-07 多线程与 CLI

- CLI 增加 `--threads <N>`（N≥1）；M2 默认 `1`（显式多线程）；读取只用 `BrickSource::read_at`/既有位置读接口，不使用共享 seek 游标、不引入全局锁。工作队列并发数受内存预算限制（单砖峰值×队列 ≤ 本地配置/声明预算），额外并发 RSS 作为单独指标记录。
- 同一归档单线程与 N 线程解出内容/校验结果必须逐字节一致；线程数不得改变归档字节、Merkle 校验结果或错误码（错误按确定性顺序返回/聚合）。若顺序不确定，按首次发现错误的砖号/错误码优先级固定并测试。
- 默认值改动（如 1.0 前启用自动线程数）须记录到勘误/签核并重跑内存与确定性证据。
- **M2-S7 设计冻结（2026-12-22，纯文档）**：完整设计见 `docs/M2-S7多线程设计-v1.md`；实施必须遵守以下已冻结约束：
  - **范围与参数**：`--threads <N>` 只接入 `verify`、`list`、`extract`；`pack`/`inspect`/`bench`/`keygen` 不接受该参数；旧 `verify_and_open_source` 与 `verify_archive_source_observed` 在 S7 保持单线程。非法/缺值/重复 `--threads` 报 `E_ARG`；N 表示并发上限，实际槽数可因预算、砖数与上限 64 更小，须在证据 JSON 记 `effective_slots`。
  - **调度**：任务粒度为完整砖；`std::thread::scope` 生命周期内 worker 共享只读 `BrickSource` 与元数据，调度簿记锁不得覆盖读砖/解封/解码/过滤；使用容量为 `W` 的槽位窗口，槽从派发到按砖号顺序消费释放只承载一个砖任务，禁止“运行队列 + 结果队列”双倍占用。`threads == 1` 不建 worker、内联执行。
  - **内存**：`max_decoder_mem_kib` 仍是单砖契约并沿用 E-M2-08 预检；调度核心只接受运行期 `ReadOptions { threads, max_inflight_mem_kib }`，不得写死桌面预算。每槽预留 `reserve = effective_mem_limit(sb.max_decoder_mem_kib)`，`W = max(1, min(threads, total_bricks, 64, floor(max_inflight_mem_kib / reserve)))`；M2 CLI 显式多线程桌面默认窗口预算 96 MiB（98,304 KiB，仅本地策略），默认 `threads=1`；后续移动端宿主可传更小预算。并发峰值 RSS/堆与单砖工作集分列。
  - **确定性**：错误按最小砖号优先，砖内沿用现有顺序；砖循环后的 Merkle → extent/SOLID → `content_hash` → `--expect-root` 顺序不变；`--threads` 不改变归档字节、输出内容、stdout 顺序、退出码或错误码。提取保持清单顺序单线程落盘；单遍 `content_hash` 由协调线程按砖顺序更新，交错布局回退路径 S7 不承诺并行。
  - **可移植性**：调度只用 Rust `std` 线程/同步原语，不调用平台专属线程或文件 API；文件读取只经 `BrickSource::read_at`（Unix `pread`、Windows `seek_read`，无共享游标、无全局锁）；不假设核数、页大小、栈大小或 `available_parallelism`。默认 `threads=1` 且不自适应并发/QoS；移动端预算与 SAF/文档选择器 FD 接入由宿主后续提供（可增 `FileSource::from_file` 类入口，S7 不实现）。仅 64 位目标，WASM 不在范围。当前仅 Windows/Linux 有 CI 与门禁；Android/macOS/iOS 仅确认源级可行，均未编译验证或签核，文档不得宣称已支持。
  - **M2-S7 设计审查定调（2026-12-22，纯文档）**：审查报告见 `docs/M2-S7多线程设计审查与定调报告-v1.md`，设计经修订后**有条件通过，同意进入 S7a**；以下为对前述冻结条目的修订/补强：
    - **错误优先级分阶段**：解锁/清单/DICTS 前置加载与后置 Merkle→extent/SOLID→`content_hash`→`--expect-root` 保持现有顺序，不承诺全局最小砖号；仅全档校验砖扫描阶段按砖号递增消费、最小砖号优先；`ArchiveReader::stream_file`/按成员提取按 manifest extent 顺序（连续同砖段）消费，预取错误不得越过更早 extent。
    - **取消与异常**：调度采用 W 槽位状态机，worker 将结果写入自己槽位并短临界区通知，禁止使用可能阻塞发送的结果通道；出错停止派发、关闭队列、等待已派发任务并全部 join 后才能返回。worker panic 须由 `catch_unwind`/Drop guard 标记失败并按确定顺序 fail-closed；使用 `Builder::spawn_scoped` 处理线程创建失败（S7a 前确认错误码，建议 `E_LOCAL_BUDGET`）。`W <= 1` 或解码段数 `<= 1` 必须内联不建 worker。
    - **内存与锁口径**：无全局锁指无跨调用全局数据锁、无序列化 `read_at`/解码的锁；调度簿记短时锁不覆盖数据路径。`W × reserve` 是砖槽位预留上界而非进程 RSS 上限；共享 DICTS 每槽保守重复计入、实际只分配一次，进程基线/清单/worker 栈/分配器保留不在窗口预算内，证据须分列并记录 `threads_requested`、`effective_slots`、`single_brick_limit_kib`、`window_budget_kib`、RSS/堆峰值及线程栈配置。24 MiB 档、96 MiB 窗口预算下有效槽数最多 4；窗口预算小于单砖预留时退化为 1 槽不代表单砖可低于 `reserve` 运行，移动端宿主后续需另加本地单砖上限/拒绝策略。
    - **提取与哈希**：S7b 预取调度单位限定为成员内最大连续同砖 extent 段（decode run），全量提取仍先并行校验再按清单顺序单线程落盘，不承诺跨文件预取或单砖成员提取加速；单遍 `content_hash` S7 保持协调线程串行更新，S7c 用默认哈希与 `--no-content-hash` 诊断 A/B 量化串行影响，未来可评估 worker 单砖哈希或 `blake3::hazmat` 子树合并（独立评审，不进 S7 验收）。
    - **测试与 fuzz**：保留单线程 `fuzz-manifest-multibrick` 10^6 回归；新增槽位/取消/panic/线程创建失败/顺序消费确定性测试、带同步屏障的延迟故障 `BrickSource` 顺序测试与 extent 非砖号顺序夹具；端到端多线程 fuzz 记录受限迭代数，不虚报 10^6 多线程覆盖。线程栈与 worker 创建失败处理在 S7a 实测。
  - **M2-S7 落实记录（2026-12-23，已实现并推送 `f41d33f`；详见 `docs/M2-S7实现与证据记录-v1.md`）**：
    - **调度与预算**：新增 `pakt-cli/src/pipeline.rs`，`ReadOptions` 默认/顺序为 `threads=1`，显式多线程 CLI 使用 `98_304 KiB` 桌面窗口预算；`effective_slots` 按线程、砖数、64 槽上限与 `budget / single_brick_limit_kib` 取小且至少 1；`for_each_ordered` 用槽位数组 + `VecDeque` + 短时 `Mutex`/`Condvar`，worker 结果写入自有槽位，无阻塞结果 channel；`capacity<=1` 内联调用线程。
    - **取消/异常**：消费错误或按序遇到错误结果后关闭窗口、清队并等待 `scope` 内全部 worker join；`catch_unwind` + `SlotGuard` 防止 worker panic/提前退出使槽位悬挂。worker panic 与 guard abort 均映射 `E_FORMAT`（上下文分别为 `brick worker panicked during decode` 与 `brick worker aborted before publishing a result`）；`spawn_scoped` 创建失败（含部分 worker 已启动）关闭窗口并映射 `E_LOCAL_BUDGET`（`failed to spawn brick worker thread`），不新增错误码。worker 使用平台默认栈（证据记 `worker_stack_bytes=platform_default_unset`），未设置 `stack_size`。
    - **路径**：`stream.rs` 新增 `verify_archive_source_with_options`，前置清单/DICTS 保持顺序，砖扫描按砖号递增消费，post Merkle→extent/SOLID→`content_hash`→`--expect-root` 顺序不变；`ArchiveReader::stream_file_with_options` 以成员内最大连续同砖 decode run 预取，按 extents/run 顺序写盘与报错；`verify_archive_source_full`/`verify_archive_source_observed`/`stream_file` 保持单线程包装。
    - **CLI**：`verify`/`list`/`extract` 接受 `--threads N`（缺省 1；仅非空纯数字且 `>=1`，缺值/重复/非法均 `E_ARG`），其余命令拒绝；`extract` 无成员走多线程全档校验后顺序落盘，指定成员走流式预取。
    - **证据**：`docs/bench-results/m2/m2-s7-threads-local-20261223.json`（54,611,144 B 派生语料；`paktlz`/`paktlz-nohash` 22,677,263 B/15 砖，`xz` 21,120,447 B/8 砖；1/2/4/8 线程 × 5 对 × 4 操作新进程；t=1/2/4/8 有效槽为 1/2/4/4，worker 为 0/2/4/4；PaktLZ t4 vs t1 probe verify 73.0 vs 178.6 ms、CLI verify 97.9 vs 198.8 ms；XZ t4 vs t1 184.8 vs 506.1 ms；最大 RSS/堆样本均低于 98,304 KiB 窗口预留上界，但该上界不是 RSS 上限，XZ t4 堆峰值 80,559.8 KiB 接近预算）。fuzz：单线程 10^6 `ok`，threads=2/4 各 10^5 `ok`（`docs/fuzz记录-m2-s7.md`）。
    - **门禁与闭合（2026-12-23 补证及推送后更新）**：工作区测试 239 通过、Rust/Python 向量 v0–v6、fmt/clippy/release/deny/audit/actionlint 通过；`m1-10gib` 10 GiB 五轮回归已于后续补跑并落盘 `docs/bench-results/m2/m2-s7-threads-10gib-20261223.json`（80 新进程样本，详见 `docs/M2-S7实现与证据记录-v1.md` §2.4）；`f41d33f` 已推送，CI run `51217081319` 的 windows-latest/ubuntu-latest/supply-chain 三作业全绿，S7c 远程 CI 闭合，Android/macOS/iOS 仍未编译未实机验证。

### E-M2-08 `content_hash` 默认与预算/默认档收口

- D-M2-09（M2-S6 收口）：官方编码器新归档默认写出 `content_hash`（FILES 条目 flags bit0，每文件 +32 B）；`pack` 提供 `--no-content-hash` 显式退出，`--content-hash` 仍可显式开启，二者重复或同时出现报 `E_ARG`。`M1PackOptions::default().content_hash=true`；M0 v0.10b 金标构造器保持旧字节，`vectors/v0`、`v1`、`v2`、`v4`、`v5` 原字节不变。
- 历史实施过程（原暂缓决定保留记录）：S6 中途曾保留 `pack --content-hash` 显式开启、暂缓 D-M2-09。固定小文件语料上单遍校验虽消除哈希新增的砖读取，全档校验耗时仍增加约 9%–15%。冻结 10 GiB 语料的明文 STORE 归档 A/B（`docs/bench-results/m2/m2-s6-content-hash-10gib.json`）中，全档校验五轮中位由 28.848 s 增至 31.058 s（耗时 +7.7%，换算吞吐约 −7.1%，超过 5% 复查线）；五对按成员提取均逐字节通过，归档增加 24,576 B。最终按项目“默认安全/按成员提取可校验”定位恢复默认开启；该 A/B 即 `--no-content-hash` 与默认开启的对比，旧结果保留为历史证据。新增 `vectors/v6/`：V6.00 默认写出（25,951 B、6 砖、`hashed_files=3`）与 V6.01 显式退出（21,807 B、5 砖、`hashed_files=0`）；`tools/verify_vectors_v6.py` 不调用 Rust 独立校验超块/目录/槽/MAC/Merkle/砖/清单/META/文件哈希与重组，Rust `pakt-vectors check vectors/v6` 输出 `ALL 2 VECTORS OK`；CI 接入 v6 与默认写出 smoke。
- XZ 32 MiB 字典实测：若解码工作集 >64 MiB 或体积目标 1.02–1.08×7z 明显不达，默认字典降到 16 MiB 并更新 `max_decoder_mem_kib` 声明/文档；只改档位参数与声明，不改冻结字节。
- M2-S6 初步实验：冻结 `m2-codec-v1` 拼接流经逐文件和聚合 SHA-256 核对，按 8 MiB 分成两个独立帧。`lzma-rust2` preset 6/CRC64 单 Block 的 8/16/32 MiB 字典均输出 5,273,028 B；五次解码中位 126.462/126.813/126.106 MB/s，满帧独立进程峰值 RSS 中位 24.730/24.730/24.711 MiB。原始数据见 `docs/bench-results/m2/m2-s6-xz-experiment.json`。现阶段保留生产 8 MiB 字典和 24 MiB codec 预检：较大字典在独立 8 MiB 帧边界下未带来体积收益。单独 XZ 探针不能代替完整砖（输入、解封、过滤、聚合）的预算门禁或 7z 端到端对比；BALANCED 资源契约尚未签核。
- KDF 标定（D-M2-12，M2-S6 收口）：决定**调参**而非降低 [500,1000] ms 桌面目标。原 desktop 档 128 MiB/t3/p2 实测中位 242.603 ms（`docs/bench-results/m2/m2-s6-kdf-pre-retune.json`，保留历史）；候选探针确认 256 MiB/t4/p2 可稳定落入目标后，将 `bench kdf` desktop 档与 `pack` 默认口令槽参数统一为 **256 MiB / t4 / p2**。官方 `bench kdf --runs 5` 新证据（`docs/bench-results/m2/m2-s6-kdf.json`，Windows release / i5-10400）四档中位：min 89.352 ms、android 126.430 ms、desktop **669.161 ms（`within_target=true`）**、paranoid 2785.424 ms。`pack` 默认口令槽自 S6 起写出 256 MiB/t4/p2；旧 64 MiB/t2/p1 归档因 KeySlot 自描述参数仍可解锁；M0 v0.10b 金标构造器保留 64 MiB/t2/p1 原字节不重算向量。新增默认 KDF 参数单测；dev profile 仅对 `argon2` 依赖开 `opt-level=3` 控制该测试耗时。边界：本机 release unlock 约 0.67 s、单次临时 KDF 内存约 256 MiB；这是单机标定，低内存 Android/弱设备需后续显式档位与跨设备评估，不当作跨设备结论。
- `max_decoder_mem_kib` 保持单砖峰值契约；解锁后复核清单 META 与超块的 `pad_unit`/`max_decoder_mem_kib` 一致性（已有）；多线程总 RSS 单独报告。
- 整砖预算收口公式（KiB 向上取整）：`open = ceil((P+16)/1024) + ceil(P/1024) + ceil(D/1024)`；`base = ceil(P/1024) + ceil(D/1024) + ceil(Σraw_len/1024) + (多帧 ? ceil(max_raw_len/1024) : 0)`；`peak = max(open, base + max(codec_workspace), base + max(filter_workspace)) + 2048`。`P` 为按 `pad_unit` 对齐的砖明文，`D` 为常驻 DICTS 表；codec 工作集 STORE=0、PaktLZ/HC=1024 KiB、Zstd=`window_size+dict_len`、XZ=`max(lzma2_get_memory_usage(dict), dict_KiB)`；SHUFFLE 位图为 `8 × ceil(raw_len/64)` 字节；多帧逻辑输出按精确 `Σraw_len` 预分配并加当前帧输出，单帧解码输出直接复用为逻辑输出。清单解析、KDF、Merkle/归档级元数据与进程启动基线不在预算内；多线程总 RSS 另行报告。
- 执行点：解码端在读取 payload 前检查 open 峰值（`read_brick_budgeted`），并在扫描全部帧头后、分配任何解码输出前检查整砖峰值（`parse_brick_frames_observed`）；字典砖与字典表累计、清单砖同样预检，超限返回 `E_LOCAL_BUDGET`。内存与流式编码器逐帧累计候选砖预算，超限先封砖；单帧仍超预算返回 `E_LOCAL_BUDGET`，竞争编码跳过超预算候选；PaktLZ/Zstd 非竞争路径使用 4 MiB 帧上限。XZ 低可压缩单帧按整砖口径估算后回退 4 MiB 字典。

- 生产路径实测（预算收口前历史口径）：Windows release 进程在打开归档前统计 Rust 活跃堆。固定 `m2-codec-v1` 的堆增量峰值为 20,932.87/21,180.87 KiB，工作集峰值中位 25,568/25,816 KiB（`docs/bench-results/m2/m2-s6-archive-heap-pre-budget.json`）；低可压缩 8 MiB 压测单帧/同砖双帧堆增量峰值为 24,648.78/20,553.04 KiB，单帧超出 24 MiB 约 73 KiB；分阶段探针定位峰值在 XZ 解码（`docs/bench-results/m2/m2-s6-archive-heap-phases-pre-budget.json`）。这些历史数据证明仅靠 codec 预检不足，原始压测样本已由新口径文件替换。
- 整砖预算收口后实测（Windows release，5 对交错、新进程）：默认哈希生效后最终二进制（pakt `05bb3d6b…`、archive_rss_probe `24600599…`）复测 `docs/bench-results/m2/m2-s6-archive-budget-default.json` 与 `m2-s6-archive-budget-stress.json`：固定语料无过滤/SHUFFLE 的堆增量峰值 20,933.28/21,181.28 KiB、工作集峰值中位 27,188/27,436 KiB；低可压缩 8 MiB 单帧回退 4 MiB 字典后堆增量峰值 20,553.20 KiB（工作集中位 26,832 KiB、打包约 4.4 s），双 4 MiB 文件拆成 2 个数据砖后堆增量峰值 12,361.52 KiB（工作集中位 18,596 KiB、打包约 1.8–1.9 s）；两组均未超过 24,576 KiB 的声明预算，归档体积与默认哈希前一致（清单增长落在既有砖填充内）。旧默认哈希口径样本保留为 `m2-s6-archive-budget-default-pre-default-hash.json` 与 `m2-s6-archive-budget-stress-pre-default-hash.json`（堆峰值 20,933.22/21,181.22、20,553.13/12,361.42 KiB），数值差在测量噪声内。堆与工作集均为经验样本，公式才是预检上界。
- 兼容决定：不改冻结规格或本地 24 MiB 上限。旧归档若按新整砖公式超过声明预算（典型为旧编码器写出的低可压缩 8 MiB XZ 单帧 + 8 MiB 字典），解码/校验返回 `E_LOCAL_BUDGET`，需用当前编码器重打包；常规旧夹具与冻结向量不受影响。XZ 回退代价是低可压缩大帧多一次编码（上例打包 2.73→4.50 s 历史对照，最终新口径样本 4.455 s）。编码重试耗时登记为已知代价，不改变默认策略。

### E-M2-09 向量、独立校验与测试纪律

- 新能力不原地改 v0/v1：`vectors/v2` 放 PaktLZ/必选过滤器最小向量；`vectors/v3` 放 DICTS/SOLID/固实组；`vectors/v4` 放 T32 keygen/收件人。各目录带 `MANIFEST.txt`；独立 Python 脚本分别校验（可命名 `verify_vectors_v2.py` 等），不复用 Rust 代码。
- 每步继续 60–120 分钟小步、一步一提交；本地/CI 门禁：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`、Rust 向量 v0/v1（新增 v2/v3/v4）、独立 Python 全部向量、release CLI 构建、`cargo deny check`、`cargo audit --deny warnings`、`actionlint`。
- 新解码面必须补确定性 fuzz 入口（≥10^6 无 panic，记录命令与结果）；coverage-guided fuzz 未做则不得宣称完成；错误码覆盖表只增不减，新增错误路径同步登记。

### E-M2-10 基准证据与降级触发

- 所有门禁数据用 `docs/bench-results/m2/` 原始 JSON + 5 次中位；必须写清语料版本/聚合 SHA-256、机器、工具链、档位参数、单线程/多线程、冷/热缓存；速度/体积/内存指标按 `M2范围冻结-v1.md` §6。
- PaktLZ FAST 门禁（G1）：0x01 在固定语料达到 500–1000 MB/s 单核解码与 1.15–1.30×7z `-mx9` 体积；若在规格 6 周硬门禁内未达标，触发 D-M2-01：记录实测与差距，FAST 暂用 `0x10 ZSTD-PASSTHRU`，优先独立验收 keygen/收件人槽，PaktLZ 必选解码仍须在 1.0 冻结前补齐；不得以降低安全/测试门禁换进度。
- 每次推送后补记 CI run ID（拿不到就写“用户确认全绿 + 日期，未记录 run ID”），不得编造。

### E-M2-11 M2-S4 PaktLZ 0x01 FAST 编码器、CLI 与 G1 基准口径（2026-12-22 实现约定）

- 本约定不改 E-M2-02 冻结的 PZL1 位流；只固定 M2-S4 生产编码器的确定性策略、CLI 档位映射与基准口径。0x02 PaktLZ-HC 编码器仍为可选项，本步不实现。
- CLI：`pack --codec paktlz` 映射 `0x01 PaktLZ`、META `tier_id=1`（FAST），默认档位参数 `max_frame_raw = 4 MiB (4,194,304 B)`、PZL1 `window_log=23`（8 MiB 窗口）、`max_decoder_mem_kib=24,576`；清单帧仍固定 `STORE` 空过滤链。未指定 `--codec paktlz` 的既有命令与归档字节不变；旧 `--codec store|zstd|xz` 映射不变。
- 编码器实现约定（FAST，确定性）：
  - 单帧 `raw_len` 为 1..=4 MiB；按输出 token 边界切成若干 PZL1 block，目标块原始量 512 KiB（单块输入 ≤512 KiB 时只有 1 块；块尾必须至少产生 1 字节输出）。帧内跨块共享历史窗口与 rep 缓存；块独立统计频率表与 rANS 流。
  - LZ 匹配：按 4 字节哈希链查找帧内历史（有效历史 ≤ `min(frame_len, 8 MiB)`），单次链深上限 64，距离 ≤ 8 MiB 且 ≤ 已有输出；先试 rep0..rep3，再查哈希链；新匹配最小长度 4，rep 匹配允许最小长度 3；长度与距离编码复用 E-M2-02 的 `encode_length_value`/`encode_distance_value`，忽略相等长度候选时优先较小距离。
  - 匹配选择采用一步懒惰：当前最佳匹配长度 < 48 且下一位置最佳匹配比当前长至少 2 字节时，当前位置输出 1 个字面量并在下一位置取匹配；否则取当前位置最佳匹配。匹配选中后按实际字节向前扩展到不一致或帧尾。所有平局规则固定，保证同输入重复编码逐字节一致。
  - 字面量模型：每块分别估算 order0 与 order1（稀疏表）编码代价，选择估算字节数更小者；代价相同时取 order0。order1 仅在实际减少总字节时使用；空字面量/单字面量等边界走确定性路径。litlen/matchlen/distance 流固定 order0。块内 rANS 频率归一化复用 E-M2-02 的 `normalize_counts`（确定性，按余数降序、符号升序分配）。
  - 编码失败/输入超限映射：空输入/超 4 MiB → `E_FRAME`（由帧层校验）；内部编码错误按 `E_CODEC`，不 panic、不写出半帧。
- 纯 codec 基准命令：`pakt bench codec --input FILE --codec paktlz [--runs N] [--json]`。输入文件按 4 MiB 切帧（最后一帧可小于 4 MiB），逐帧调用 `paktlz::encode_fast` 与 `paktlz::decode`，校验解码结果与原文件逐字节一致；JSON 含 `input_bytes`、`frame_count`、`compressed_bytes`、`compression_ratio`、`encode_samples_ms`、`decode_samples_ms`、`decode_mb_s_samples` 及中位数，单线程/热缓存口径，不含容器/加密/过滤器开销。`--runs` 范围 1..=100，默认 1。
- **2026-12-26 归档层补充（不影响上述纯 codec 函数与 G1 口径）**：纯编码器 `paktlz::encode_fast*`、本节的 `encode_fast` 策略、`pakt bench codec` 以及 E-M2-02 的 PZL1 位流全部不变，编码器 Oracle 字节摘要不变，G1 仍只衡量纯 codec。归档数据帧层在**非竞争 PaktLZ**（CLI 默认/`--codec paktlz`，或库 `Codec::PaktLz` 且 `compete=false`）且 `raw_len > 65,536 B` 时增加 64 KiB 采样预检与整帧 STORE 回退（完整 PaktLZ 帧严格小于 STORE 帧才保留，平局归 STORE；回退帧 `codec_id=0x00`、空过滤链、`dict_ref=0`）；`raw_len <= 65,536 B` 逐字节保持原 PaktLZ 结果，故 `vectors/v3/V3.02` 等全部冻结向量不变。精确规则见 [Pakt-M3-勘误-v0.3.md](Pakt-M3-勘误-v0.3.md) 的 E-M3-01.2.1。
- `m2-codec-v1` 固定语料与 G1 口径：
  - `tools/gen_m2_codec_corpus.py` 确定性生成，覆盖文本/日志、源码或二进制可执行形态、已压缩不可压数据、小文件集合、SQLite/结构化数据；输出目录仅用于临时基准（不提交大文件），文件清单（相对路径/字节数/SHA-256）、总字节、按路径排序拼接后的 `m2-codec-v1.bin` 聚合 SHA-256 冻结到 `docs/bench-results/m2/corpus-manifest.json`，后续不可修改（变更须升版本）。
  - 7z 基线：同机同语料拼接文件 `m2-codec-v1.bin` 用 `7z a -t7z -mx9 -mmt=1 -bd` 生成体积基线并记录 7z 版本/命令/归档大小/文件 SHA-256，落盘 `docs/bench-results/m2/7z-baseline-mx9.json` 后复用。
  - PaktLZ 体积：同拼接文件按 4 MiB 切帧调用 `encode_fast`（`window_log=23`、无容器/清单/加密/过滤器），`paktlz_bytes / 7z_bytes` 即“×7z”体积倍数；体积倍数越小越好：**≤1.30× 达标，低于 1.15× 为优于目标区间（不视为不达标，不触发降级）**，上限 1.30× 为达标阈值（对 M2-A3/M2-S4 的 1.15–1.30× 目标带作此单调性澄清）。单核解码吞吐取 `bench codec --runs 5` 的 `decode_mb_s` 中位，目标 500–1000 MB/s；原始 JSON（含每次样本、中位、目标、达标布尔与口径）落盘 `docs/bench-results/m2/`。
  - 解码内存：FAST 声明 `max_decoder_mem_kib=24,576`（4 MiB 帧 + 固定 1 MiB 工作区 + 余量），实际工作集另记；未达标按 D-M2-01 如实登记并触发降级预案（FAST 暂用 0x10），不降低测试/安全门禁，不编造或替代口径。

**首轮落实记录（2026-12-22，本地完成；未推送；最终数据见下方热路径优化复测）**

- 编码器与 CLI：`crates/pakt-cli/src/paktlz.rs` 新增 `encode_fast(raw)`（1..=4 MiB → 单 PZL1 流；8 MiB 窗口、4 字节哈希链深 64、rep0..rep3、新匹配最小 4/rep 最小 3、一步懒惰、每块 order0/order1 选小）；`codec.rs` 将 `--codec paktlz` 映射 `0x01`/`tier_id=1`，帧层限制 4 MiB；`pack`/`bench codec`/`cli` 用法与 `tests/cli.rs` 集成测试接通；`.github/workflows/ci.yml` 增 release paktlz pack/verify/extract/cmp 与 `bench codec --json` 冒烟。无新增第三方 crate，`Cargo.lock` 无改动。
- 语料与证据：`tools/gen_m2_codec_corpus.py` 确定性生成 55 文件 / 13,652,786 B（聚合 SHA-256 `3fa471ab6c516ef609b0343e48bb3791555306236afefd6e06b20239bd9876b1`）；冻结清单 `docs/bench-results/m2/corpus-manifest.json`；7z 26.06 `-mx9` 基线 5,279,118 B（`7z-baseline-mx9.json`，只记录一次复用）；`tools/bench_m2_s4.py` 落盘 `m2-s4-g1-bench-20261222.json`（`git.dirty=true` 为提交前事实）；`tools/measure_m2_decoder_mem.ps1` 落盘 `decoder-mem-20261222.json`。
- G1 实测（Windows 10 19045 / i5-10400 / rustc 1.100.1 / release / 单线程热缓存）：`bench codec --codec paktlz --runs 5` 解码样本 `[515.116, 517.802, 515.902, 516.373, 504.952]` MB/s，中位 **515.902 MB/s**（目标 500–1000，`decode_target_pass=true`）；编码中位 1685.742 ms（8.099 MB/s，非门禁项）；PaktLZ 压缩体 5,662,263 B，体积倍数 **1.072577×7z**（≤1.30 达标且 <1.15 优于目标带）；CLI roundtrip 归档 5,674,287 B（容器开销 12,024 B），解出聚合 SHA-256 与语料一致。解码工作集探针 4 MiB 帧：5 次 `delta_peak_kib` 中位/最大均为 **4,204 KiB**，远低于声明 24,576 KiB。
- 实现边界与收尾（如实登记，不改冻结字节）：① **已修正**：初版编码器只在匹配 token 后检查累计输出 ≥512 KiB 并 flush block，无匹配纯字面量长流可保持 1 block；热路径优化复测已在无匹配扫描达到块目标时按输出 token 边界提前 flush，并新增 `fast_encoder_splits_literal_only_run_at_block_target`（600,000 B 无匹配字面量 → 2 blocks；纯字面量 512 KiB 目标块生效）。② 字面量模型选择仍先用 order1 稀疏表字节数预判、再实际编码比较总字节（与 E-M2-11 “估算代价”措辞存在精度差异，结果与 tie-break 仍确定）。③ 0x02 PaktLZ-HC 编码器本步不实现。④ G1 仅证明 0x01 FAST 在 `m2-codec-v1` 上热缓存单核达标，不外推到其他语料/平台。⑤ 解码热路径首轮 A/B 试过 packed order0 表与单循环 rANS 归一化（509.811/491.468 MB/s），复测又试过合并 order0 `params` 表（440.4/796.3 MB/s 级别回退），均低于对应基线，已回退不保留。
- 首轮本地门禁（2026-12-22，Windows rustc 1.100.1/MSVC，历史）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo test --workspace --locked --offline`（**201 passed, 0 failed**）、release CLI/fuzz 构建通过；Rust/独立 Python 向量 v0 13/13、v1 1/1、v2 3/3、v4 2/2、v5 3/3；`fuzz-paktlz` 10^6 次 `status=ok`；`cargo deny check` 四类 ok、`cargo audit --deny warnings`（82 个依赖 crate）、`actionlint` 通过。

**热路径优化复测（2026-12-22，本地完成；未推送；覆盖首轮 G1 数字）**

- 背景：首轮 G1 PASS 但解码中位 515.902 MB/s 仅高于目标下限 500 约 3.2%，且编码器在不可压输入上约 8 MB/s；按“未达设计指标/余量不足再研究优化”要求，先以逐帧剖析定位解码 token/字面量路径与编码哈希链开销，再做 A/B 保留有效项；未改 PZL1 位流、向量集或依赖。
- 解码热路径优化（保留）：`decode_literal_run` 对 `lit_len == 0` 快速返回；`decode_length`/`ExtraReader::read_bits` 内联，`ExtraReader` 缓存 `bit_len` 去掉每次位边界乘算；字面量解码按 `LiteralModel` 单态化（把每 token 的枚举分派提升到每块一次，Order0/Order1 各自内联）；`literal_count` 剩余量检查替代 `checked_add`；`rep` 更新展开为 0..3 显式分支；非重叠匹配新增 4 B/8 B 固定短拷贝快路径（与既有 16/32 B 路径一致，越界由 `dst+n <= out.len()` 和 `dist>=n` 保护）。回退项：合并 order0 `params` 表（随机/短 literal 路径回退）、lane 掩码+`as usize` 试验（无增益）。
- 编码器优化（保留）：`PAKTLZ_FAST_MAX_HASH_BITS` 20→22 降低随机/碰撞链遍历开销（4 MiB 随机单帧编码耗时约 837→563 ms 探针观察；输出确定性改变但体积更小），并实现字面量扫描达到 512 KiB 目标块时提前 flush（修正首轮边界①）；未改变匹配选择规则、链深 64 上限、order0/order1 实际编码比较或冻结位流。
- 最终 G1（`docs/bench-results/m2/m2-s4-g1-bench-20261222.json`，Windows 10 19045 / i5-10400 / rustc 1.100.1 / release / 单线程热缓存；`date=2026-12-22T16:43:22+08:00`，`git.head=9bcbcd1`、`dirty=true` 为提交前事实）：`bench codec --codec paktlz --runs 5` 解码样本 `[583.480, 573.847, 575.106, 584.920, 584.777]` MB/s，中位 **583.480 MB/s**（较首轮 515.902 +13.1%，目标 500–1000，`decode_target_pass=true`，全部样本 ≥573.8 留出余量）；编码样本中位 1569.623 ms（8.698 MB/s，非门禁项；共享机噪声下另次复测 1493.026 ms）；PaktLZ 压缩体 **5,662,132 B**（较首轮 −131 B），7z 基线 5,279,118 B，体积倍数 **1.072553×7z**（≤1.30 达标且 <1.15 优于目标带）；CLI roundtrip 归档 5,674,287 B（容器开销 12,155 B），解出聚合 SHA-256 与语料一致。解码工作集探针 4 MiB raw/36,929 B 编码帧：5 次 `delta_peak_kib` 中位/最大均 **4,208 KiB**（样本 4208/4204/4204/4208/4208，≤ 声明 24,576 KiB）。
- 复测门禁（Windows，rustc 1.100.1/MSVC，最终格式化后代码）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo test --workspace --locked --offline`（**202 passed, 0 failed**：pakt-cli 单测 71 + CLI 集成 18 + codec 互操作 2 + conformance 14 + crypto 30 + pakt-filters 7 + pakt-spec 56 + 属性 4；较首轮 +1 新增纯字面量分块测试）、release CLI/fuzz 构建、Rust 向量 v0 13/13 + v1 1/1 + v2 3/3 + v4 2/2 + v5 3/3、独立 Python 全向量通过、`fuzz-paktlz` 10^6 次 `status=ok`（elapsed 2438 ms）、`cargo deny check` 四类 ok（6 组重复依赖 warning）、`cargo audit --deny warnings`（82 个依赖 crate，0 漏洞告警）、`actionlint .github/workflows/ci.yml` 通过。向量文件与 `docs/spec-pakt-1.md` 未改；`Cargo.lock` 未变。
### E-M2-12 M2-S5 DICTS/SOLID 落实约定（2026-12-22 实现前冻结）

- 本约定只落实 E-M2-05 的字节语义与错误码/实现边界，不改规格 v0.7 的既有字节布局、不改 v0/v1/v2/v4/v5 向量。
- **帧 `codec_params` / `dict_ref`**：`0x01/0x02/0x10` 允许 `param_count = 0`（等价 `dict_ref = 0`）或 `param_count = 1` 且 `codec_params[0] = uvarint dict_ref`（`0` = 无字典；`n>=1` 引用 DICTS 第 `n-1` 项）；`param_count > 1` → `E_FRAME`。`0x00 STORE` 与 `0x11 XZ` 必须 `param_count = 0`（带参 → `E_FRAME`）。编码器在 `dict_ref == 0` 时固定写 `param_count = 0`，保持既有无字典帧逐字节不变；`dict_ref > 0` 时写 `param_count = 1` + uvarint。
- **DICTS 校验/编码**：`varint dict_count`；每项 `u8 codec_id ‖ varint brick_index`。`codec_id` 仅允许 `0x01/0x02/0x10`，否则 `E_FORMAT`；`brick_index` 必须为数据砖（`< total_bricks`、不在 manifest 砖区间、不被任何 EXTENTS 引用），且各字典项 `brick_index` 互异，否则 `E_FORMAT`；节内条目顺序不作额外排序限制，`dict_ref = 序号 + 1`。帧引用字典时：无 DICTS 或 `dict_ref` 越界 → `E_FORMAT`；字段 `codec_id` 与帧 `codec_id` 不一致 → `E_CODEC`。字典砖必须是普通加密砖，内容固定为**单帧 STORE**（空过滤链、`dict_ref=0`、无参数、无尾随帧），解码后的 raw 字节即字典字节；不满足 → `E_FORMAT`（字典砖认证/解密/长度错误仍按原砖层错误码）。
- **SOLID 校验/编码**：`varint group_count`；每组 `varint member_count(>=1) ‖ member_count×varint file_entry_index ‖ varint first_brick ‖ varint brick_count(>=1)`。成员必须严格升序（重复/乱序 → `E_CANON`）、在 FILES 范围内、为普通文件且 `size > 0`（否则 `E_FORMAT`）；同一文件至多属于一个组（否则 `E_FORMAT`）。组按 `first_brick` 严格升序且砖区间互不重叠（否则 `E_CANON`/`E_FORMAT`）；每个组区间必须完全位于数据砖、不能覆盖 manifest 砖或 DICTS 字典砖（否则 `E_FORMAT`）。成员 EXTENTS 非空、全部落在本组砖区间内，且**同一成员的全部 EXTENTS 必须位于同一砖**（`E_FORMAT`）；组内砖号不得被非成员文件 EXTENTS 使用（`E_FORMAT`）。解码器不要求组内每砖只有一帧，但生产编码器固定**每个固实帧独占一砖**，从而单文件提取最多解码 1 帧；全量 verify 额外校验每个成员 EXTENTS 落在该组某一块的单帧内（否则 `E_FORMAT`）。
- **`--dict auto`**：默认关；仅显式开启且 `codec ∈ {paktlz, zstd}`、输入可 seek（CLI 输入均为常规文件；不可 seek 的库调用/管道回退）、且未 `--isolate` 时训练。阈值严格按规格 §6.4：符合条件的小文件为 `kind=1` 且 `1 <= size <= 1 MiB`；要求 `eligible_count >= 64`、`eligible_sum >= 1 MiB`、`eligible_count * 10 >= 总清单条目数 * 3`（≥30%）。任一不满足、或 `--isolate`、或 codec 不支持时**静默回退无字典/无固实组**，并由 CLI 输出一行说明（含 `--dict auto fallback:` 前缀与原因）。训练使用 `structured-zstd` 的 `create_raw_dict_from_slice` 生成 ≤128 KiB 原始内容字典（建议上限 ≤512 KiB；训练语料按路径顺序累计，最多读取 8 MiB），作为独立 STORE 字典砖置于第一个数据砖（`brick_index=0`，`dict_ref=1`）。触发时所有符合条件的小文件进入**一个**固实组：按路径顺序拼接，按 `max_frame_raw` 在成员边界贪心切帧（成员不跨帧，因此成员 `size <= max_frame_raw`），每帧独占一砖；非固实文件帧也引用同一 `dict_ref=1`。不触发时归档与未加 `--dict auto` 的既有字节完全一致。
- **`--isolate`**：禁用共享字典、固实组与去重，输出无 DICTS/SOLID 的普通归档，不训练字典（即使同时给 `--dict auto` 也回退无字典并打印一行说明）；当前 M2 尚无去重实现，`--isolate --dedupe` 必须报 `E_ARG`（exit 2）；单独 `--dedupe` 仅接受参数、不实现去重（M3 范围），文档如实标注。
- **随机访问/认证边界**：按成员提取不重算整档 Merkle 根、不检测未选砖篡改（M1 E10 延续）；固实组内成员共享帧时提取需解码该帧（生产编码器保证该帧独占一砖且成员不跨帧，故最多解码 1 帧）；字典砖需按 `dict_ref` 先解密再参与该砖帧解码，字典字节计入解码预算（PaktLZ 已有 `precheck_budget` 计入 dict KiB；ZSTD 预检按 window+dict+raw+overhead 计）。这些边界同步写入 README/测试说明，不弱化语义。
- **向量与校验**：新增 `vector_set = v3`（`vectors/v3/`）：V3.00 DICTS/SOLID 清单正负向（含 exact manifest 字节、越界/重复/未按序/非法 codec/非法砖区间负向）、V3.01 帧 `dict_ref`/参数头正负向、V3.02 带 DICTS+SOLID 的确定性 PaktLZ 固实归档（固定 UUID/时间/盐/DEK，含 3 个成员小文件，字典砖 + 固实帧），由 `tools/verify_vectors_v3.py` 独立 Python 校验（不复用 Rust 代码）。所有新增错误路径登记错误码覆盖表。

**M2-S5 落实记录（2026-12-22，本地完成；未推送；全门禁通过）**

- 清单与帧规范层：`pakt-spec::manifest` 完成 SOLID/DICTS 节编解码与 `encode_manifest_with_extensions`，严格校验条目形状、规范排序（重复/乱序 `E_CANON`）、未配对/非法节（`E_FORMAT`）；`pakt-spec::frame` 增加 `FrameHeader.dict_ref`，`encode_m1` 在 `dict_ref=0` 时仍写 `param_count=0` 保持旧字节。**兼容层**：为不改冻结 `vectors/v5` 的 `zstd_nonzero_codec_param_with_filter`（旧 M2-S1 语义要求非零参数即 `E_CODEC`），`FrameHeader::decode_m1` 保留旧严格实现（`decode_m1_impl(..., allow_dict=false)`），新增 `FrameHeader::decode_m1_with_dict`（允许 `param_count` 0/1，`codec_params[0]` 映射 `dict_ref`；`STORE/XZ` 带参仍 `E_FRAME`，`param_count>1` 仍 `E_FRAME`），归档/帧解析（`layout.rs`）改调新函数。
- 字典编解码：`paktlz::encode_fast_with_dict`（空字典与 `encode_fast` 逐字节一致；超过窗口 `E_CODEC`）与 `codec.rs` 的 PaktLZ/ZSTD 原始内容字典帧体编解码接通；`layout::decode_dictionary_frame` 校验字典砖为单帧无过滤 STORE；`parse_brick_frames_with_dicts` 对无 DICTS/`dict_ref` 越界 → `E_FORMAT`、DICTS `codec_id` 与帧不一致 → `E_CODEC`，字典字节按 PZL1 预算计入 `E_LOCAL_BUDGET`；单帧路径拒绝 `dict_ref != 0`。
- 流式打包/校验/随机读：`stream` 增加 `M1ArchivePlan{dictionary, solid_members}` 与 `M1StreamingArchive::new_with_plan`；`decide_dict_auto` 实现阈值（64 个 / ≥1 MiB / ≥30%）与 disabled/isolate/codec/seek/数量/字节/占比回退原因；`train_shared_dictionary` 按路径顺序最多读 8 MiB 训练 ≤128 KiB 原始字典；字典砖写在 brick0（`dict_ref=1`），固实成员按成员边界贪心切帧、每帧独占一砖；非成员帧也引用同一字典。`validate_manifest_against_superblock`/`verify_archive_source_full`/`ArchiveReader` 完成 DICTS/SOLID 跨表校验与带字典成员提取（先载入字典砖，固实成员至多解 1 帧）；库级 `verify_and_open` 带字典/固实归档委托全流式校验路径。修复固实成员循环内 `member_brick` 作用域 bug（多成员误报跨砖）。
- CLI：`pack` 新增 `--dict auto`（其他值/重复 `E_ARG`）、`--isolate`、`--dedupe`；`--isolate --dedupe` → `E_ARG` exit 2；`--dedupe` 单独接受为 M2 no-op（去重留 M3）；触发 `--dict auto` 时按 eligible 顺序读最多 8 MiB 训练并置字典+一个固实组，回退时打印 `--dict auto fallback: <reason>` 且字节与未加一致；喂入顺序先固实成员后普通文件；USAGE 同步。
- 向量与独立校验：`crates/pakt-conformance/src/vectors_v3.rs` 生成 `vectors/v3/`：V3.00 DICTS/SOLID 清单精确字节与 7 个节负向 + 9 个跨表负向、V3.01 帧 `dict_ref`/参数头 5 正 5 负（含非零引用旧严格 `decode_m1` 映射 `E_CODEC` 标记）、V3.02 确定性带字典 3 成员固实 PaktLZ 归档（3 砖、字典砖 STORE、固实帧 `dict_ref=1`、清单 STORE）；`tools/verify_vectors_v3.py` 纯 Python + 复用 v0/v2 独立原语，独立重建 V3.00 清单、手解帧头、解密归档砖并验证 AEAD/目录/槽/Merkle/MAC/清单/PZL1 字典解码，输出 `PASS`，不调用 Rust。
- 负向与 fuzz：`pakt-spec::frame::tests::m1_frame_header_encodes_dict_ref_and_rejects_store_xz_params`、`pakt-spec::manifest::tests::solid_and_dicts_extensions_roundtrip_and_reject_bad_shapes`、`pakt-cli::layout::tests::dict_ref_rejects_missing_out_of_range_and_codec_mismatch`、`pakt-cli::paktlz::tests::fast_dict_encoder_*`、`pakt-cli::stream::tests::{streaming_dict_solid_plan_roundtrips_and_verifies_random_access,dict_auto_decisions_cover_thresholds_and_isolation}`、`pakt-cli::tests::cli_dict_auto_trigger_and_fallback_contracts` 覆盖 T27/T29；新增 `fuzz-dict-solid`（变异清单/帧头并调用 `decode_manifest`/`validate_manifest_against_superblock`/`decode_m1`/`decode_m1_with_dict`）并把 `archive_v302.bin` 加入 `fuzz-manifest-multibrick`；`fuzz-paktlz` 扩展字典解码与 `encode_fast_with_dict` 往返属性；三个入口各 `10^6` 次 0 panic。
- 边界：`--dedupe` 单独使用仅接受参数、M2 不实现去重（不改变字节）；`--isolate --dict auto` 走 CLI 回退打印 + 无字典无固实；不可 seek 的 `--dict auto` 仅库函数单测覆盖，CLI 普通文件/目录输入均 seekable；固实成员随机提取仍不重算整档 Merkle 根/不检测未选砖篡改（M1 E10 延续）；0x02 HC 编码器未实现不变。
- 本轮门禁（Windows rustc 1.100.1/MSVC，最终格式化后代码）：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked --offline -- -D warnings`、`cargo test --workspace --locked --offline`（**211 passed, 0 failed**：pakt-cli 单测 76 + CLI 集成 19 + codec 互操作 2 + conformance 15 + crypto 30 + pakt-filters 7 + pakt-spec 58 + 属性 4）、release workspace 构建、Rust 向量 v0 13/13+v1 1/1+v2 3/3+v3 3/3+v4 2/2+v5 3/3、独立 Python 全向量（v3 PASS）、三入口 fuzz 10^6、`cargo deny check`、`cargo audit --deny warnings`、`actionlint .github/workflows/ci.yml` 通过；无新增依赖，`Cargo.lock` 未变，冻结向量与 `docs/spec-pakt-1.md` 未改。

### E-M2-13 M2-S8 收尾约定：冻结语料复现边界、字典/固实组补充基准与签核状态（2026-12-23）

- **冻结 `m2-codec-v1` 的唯一契约**：`docs/bench-results/m2/corpus-manifest.json` 冻结 55 文件 / 13,652,786 B / aggregate SHA-256 `3fa471ab6c516ef609b0343e48bb3791555306236afefd6e06b20239bd9876b1`。S8 复核发现 `tools/gen_m2_codec_corpus.py` 重新生成的 `structured/records.sqlite` 字节依赖运行环境 SQLite 版本（大小同为 1,568,768 B，哈希不同；其余文件一致；当前重生成 aggregate 为 `923e2c…`，不同于冻结值）。因此**不得**用重新生成目录覆盖或替代既有冻结语料/G1 证据；`m2-codec-v1` 的实际内容以冻结 manifest 与既有证据为准。
- **S8 字典/固实组补充基准语料**：新增 `tools/bench_m2_s8_dict_solid.py` 与 `m2-dict-solid-v1`（由 `gen_m2_codec_corpus.py` 的纯确定性 `gen_prose(4,000,000) + gen_logs(4,000,000)` 顺序切成 64 × 125,000 B = 8,000,000 B，aggregate SHA-256 `3ac85deb2b50f1f6dc03430d20637ec4145721cba6a8abe59ad0bd72671443d0`）。64 文件满足 `--dict auto` 阈值（≥64 小文件/≥1 MiB/≥30%），脚本明确加 `--dict auto`/`--isolate`，确认无 fallback 并逐文件核对提取聚合哈希。原始 JSON `docs/bench-results/m2/m2-s8-dict-solid-20261223.json`（5 对、新进程、pair 奇偶交替、明文、默认 `content_hash`）。
- **结论**：该同质文本/日志语料上 PaktLZ `--dict auto` 归档 1,467,647 B vs `--isolate` 1,467,599 B（1.000033×，+48 B），pack 中位 1,782.070 vs 734.594 ms，verify 60.962 vs 67.819 ms，extract 810.481 vs 996.562 ms；Zstd `--dict auto` 1,725,695 B vs 1,512,655 B（1.140838×，+14.08%），pack 540.703 vs 120.009 ms。字典/固实组在该语料没有普遍压缩收益，`--dict auto` 继续默认关闭；不得据此宣称普遍增益，也不把该 8 MB 语料基准替代冻结 `m2-codec-v1` 的 G1。
- **签核/CI 状态**：M2 本地门禁与证据闭合（239 tests、11 入口 fuzz 各 10^6=11,000,000 输入、Rust+独立 Python 向量 v0–v6）；后续 `f41d33f` 已推送，CI run `51217081319` 的 windows-latest、ubuntu-latest、supply-chain 三作业全绿，M2-A11 闭合，`docs/M2签核记录-v1.md` 已标记 M2 签核并关闭。Android/macOS/iOS 未编译未实机、0x02 HC 未实现、`--dedupe` M2 no-op 等边界保持不变。
- 本轮仅新增/同步文档、基准脚本、原始 JSON、fuzz 原始输出与 CI 文案/smoke；未改 `crates/` 源码、`Cargo.toml`/`Cargo.lock`、`docs/spec-pakt-1.md`、`vectors/v0..v6` 或 22 个错误码集合。
