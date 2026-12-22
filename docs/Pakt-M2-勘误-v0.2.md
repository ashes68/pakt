# Pakt — M2 勘误与实施约定 v0.2

日期：2026-12-22
状态：持续更新（M2-S0 建立；M2-S1 冻结并本地实现 PZL1；M2-S2 落地收件人路径与 PAKTKEY1）；未注明的 v0/v1 冻结字节不变，M2 新增字节以本文件后续冻结条目为准
依据：`docs/Pakt-格式项目规划与技术规格-v0.7.md`、`docs/M2范围冻结-v1.md`、`docs/M1签核记录-v1.md`、`docs/Pakt-M1-勘误-v0.1.md`

## 0. 变更记录

- 2026-12-22 M2-S0：建立本文件；登记 M2 范围决定/边界（E-M2-01..10）；PaktLZ 位流逐字节定义明确列为 **待 M2-S1 冻结**，在冻结前不得写 PaktLZ 编解码实现或生成 v2 向量。
- 2026-12-22 M2-S1：冻结 PaktLZ PZL1 位流（E-M2-02 逐字节定义、长度/距离编码、rANS 四流、阶 0/1 表、extra 位打包、记忆/预算/错误码表）；随后才允许实现解码器与生成 `vectors/v2`。冻结后只允许新增流版本/新向量集，不原地改 PZL1 或已冻结 v2 向量。**落地状态**：共用解码器（0x01/0x02）、参考 fixture 编码器、`vectors/v2` 3 条向量、独立 Python v2 校验、负向单测与 `fuzz-paktlz` 已本地落地；冻结定义未改动，待推送后以双平台 CI 闭合。
- 2026-12-22 M2-S2：落地 E-M2-06 收件人路径（`pakt keygen`、`PAKTKEY1`、bech32 `pakt1…`、`slot_kind=4` X25519+ML-KEM-768 封装/解封、多收件人槽、`--recipient`/`--identity`）；新增 `vectors/v4`（V4.00/V4.01）、`tools/verify_vectors_v4.py`、`fuzz-recipient`；收口依赖精确 pin 与实施约定（见 E-M2-06 落地区段）。本轮未改 v0/v1 冻结字节与 `docs/spec-pakt-1.md`。

## 1. 基线与适用范围

- M1 已关闭（`main@33102e3`，用户确认 CI 全绿，未记录 run ID）；M1 字节级口径见 `docs/Pakt-M1-勘误-v0.1.md`（E01–E10），本文件不重复修改。
- `docs/spec-pakt-1.md`、`vectors/v0/`、`vectors/v1/` 保持不动；M2 新向量进 `vectors/v2`、`vectors/v3`、`vectors/v4`。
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

### E-M2-03 必选过滤器与帧头

- 必选 ID：`NONE=0x00`、`DELTA=0x01`（param=log2(stride) ∈ {0,1,2,3} → 1/2/4/8）、`SHUFFLE=0x02`（param=log2(width) ∈ {1,2,3,4} → 2/4/8/16）、`BCJ-X86=0x10`（param=0）、`BCJ-ARM64=0x11`（param=0）；`BCJ-RISCV=0x12` 可选、M2 不要求实现。
- 过滤器链长度 ≤8；编码按帧头顺序应用，解码逆序还原；`NONE` 只允许作为无操作占位（若出现须在链中不改变语义），每项 `(id,param)` 校验非法组合拒绝。
- M2-S3 须把每个过滤器的伪代码、参数语义与测试向量写入本文件（或独立附件）后再实现；未知/未实现且不在必选集的过滤器返回 `E_FRAME`。过滤器逆变换失败/长度不符不得 panic，按对应错误码拒绝。

### E-M2-04 帧级竞争编码与默认档

- 候选集仅限必选 codec（STORE/PaktLZ/PaktLZ-HC(若启用编码)/ZSTD-PASSTHRU/XZ-PASSTHRU）；小帧全试，大帧可按样本预估后对候选复验；任何情况下不得选出超过 `max_frame_raw`/`stored_len` 限额的体。
- tie-break（规范 v0.5 D19）：体积相同取 `codec_id` 较小者；仍相同取过滤器链按 `(id,param)` 字典序较小者。归档必须可在固定 `archive_uuid`/`created_ns`/随机源测试注入下逐字节复现。
- BALANCED 1.0 默认仍为 `0x11 XZ-PASSTHRU`（单流 XZ、仅 LZMA2 filter、空 `codec_params`）；PaktLZ-HC 仅在同一固定语料上**体积与单核解码吞吐双胜**并留下原始 JSON 后，才可讨论切换默认档（切换须在 M2 勘误或 1.0 签核记录明确记录）。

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

### E-M2-08 `content_hash` 默认与预算/默认档收口

- M2 起官方编码器新归档默认写 `content_hash`（FILES 条目 flags bit0，每文件 +32 B；解码器 M1 已支持并负向验证）；v0/v1 向量与旧夹具保持原字节不重算；实现后补默认写出/校验/篡改负向测试与独立 Python 校验更新。
- XZ 32 MiB 字典实测：若解码工作集 >64 MiB 或体积目标 1.02–1.08×7z 明显不达，默认字典降到 16 MiB 并更新 `max_decoder_mem_kib` 声明/文档；只改档位参数与声明，不改冻结字节。
- KDF 标定：`bench kdf` desktop 240.602 ms 低于 [500,1000] ms；M2 收口前复测候选档位并在 M2 签核/勘误写明“调参或调整目标”的结论；未定前不改 `pack` 默认 KDF（64 MiB/t2/p1）。
- `max_decoder_mem_kib` 保持单砖峰值契约；解锁后复核清单 META 与超块的 `pad_unit`/`max_decoder_mem_kib` 一致性（已有）；多线程总 RSS 单独报告。

### E-M2-09 向量、独立校验与测试纪律

- 新能力不原地改 v0/v1：`vectors/v2` 放 PaktLZ/必选过滤器最小向量；`vectors/v3` 放 DICTS/SOLID/固实组；`vectors/v4` 放 T32 keygen/收件人。各目录带 `MANIFEST.txt`；独立 Python 脚本分别校验（可命名 `verify_vectors_v2.py` 等），不复用 Rust 代码。
- 每步继续 60–120 分钟小步、一步一提交；本地/CI 门禁：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets --locked -- -D warnings`、`cargo test --workspace --locked`、Rust 向量 v0/v1（新增 v2/v3/v4）、独立 Python 全部向量、release CLI 构建、`cargo deny check`、`cargo audit --deny warnings`、`actionlint`。
- 新解码面必须补确定性 fuzz 入口（≥10^6 无 panic，记录命令与结果）；coverage-guided fuzz 未做则不得宣称完成；错误码覆盖表只增不减，新增错误路径同步登记。

### E-M2-10 基准证据与降级触发

- 所有门禁数据用 `docs/bench-results/m2/` 原始 JSON + 5 次中位；必须写清语料版本/聚合 SHA-256、机器、工具链、档位参数、单线程/多线程、冷/热缓存；速度/体积/内存指标按 `M2范围冻结-v1.md` §6。
- PaktLZ FAST 门禁（G1）：0x01 在固定语料达到 500–1000 MB/s 单核解码与 1.15–1.30×7z `-mx9` 体积；若在规格 6 周硬门禁内未达标，触发 D-M2-01：记录实测与差距，FAST 暂用 `0x10 ZSTD-PASSTHRU`，优先独立验收 keygen/收件人槽，PaktLZ 必选解码仍须在 1.0 冻结前补齐；不得以降低安全/测试门禁换进度。
- 每次推送后补记 CI run ID（拿不到就写“用户确认全绿 + 日期，未记录 run ID”），不得编造。