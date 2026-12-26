# Pakt — M1 规格勘误与实现口径 v0.1

日期：2026-12-22
状态：M1 开工前冻结（M1-S0）；2026-12-22 M1-S2 补充 E03 EXTENTS 规范排序键修正说明；2026-12-22 M1-S5 补充 E10 流式归档与按成员提取语义；2026-12-22 M1-S6b 状态备注：仅补独立 Python v1 校验与签核文档，E01–E10 字节口径未变、不升版
适用：`Pakt-格式项目规划与技术规格-v0.7.md` 的 M1 里程碑；基线为 M0 签核（`docs/M0签核记录-v1.md`、提交 `e470c67`）与 M0 勘误 v0.4.1–v0.4.4。

> 公开文档说明（2026-12-25）：文中提到的内部规划、证据、进度、基准、fuzz 与签核文档已从公开仓库当前树移除，可在 Git 历史中查阅；本勘误的字节与错误码口径不变。

规则：本勘误只补全规格 v0.7 在 M1 实现前必须确定的字节级边界与错误码口径，**不改变任何 M0 冻结字节、偏移、公式和 `vectors/v0`**。与规格 v0.7 冲突处以本勘误为准，并在下文登记理由。M1 新增向量另立 `vectors/v1/`（`vector_set = v1`），不复用、不修改 `vectors/v0/`。

## 1. M1-E01 多砖清单（Multi-brick manifest）

规格 v0.7 §4.6 规定“清单原始字节流按 `max_frame_raw` 切片，每片进一块普通砖（各自有 FrameHeader、AEAD）”。M1 冻结如下：

1. 设完整清单字节流长度为 `L`（`L ≥ 1`，META 节至少 48 B）。清单砖数
   `M = manifest_brick_count = ceil(L / max_frame_raw)`，且 `M ≥ 1`。
2. 切片：第 k 片（k = 0..M−1）为清单字节流的 `[k·max_frame_raw, min((k+1)·max_frame_raw, L))`。
   因此非末片 `raw_len == max_frame_raw`；末片 `raw_len == L − (M−1)·max_frame_raw ∈ [1, max_frame_raw]`。
3. 每块清单砖恰含 1 帧，帧后为零填充至 `pad_unit` 整数倍：
   - M1 编码器固定用 STORE（`codec_id=0x00`、`body_len=raw_len`、`frame_flags=0`、`filter_count=0`、`param_count=0`）。
   - M1 解码器接受本里程碑已支持 codec（0x00 / 0x10 / 0x11），仍要求每砖恰 1 帧、无过滤器、无参数（0x10 的 `[0]` 例外见 §4）。
   - 解出各砖原始字节按砖号 `manifest_brick + k` 升序拼接，得到清单字节流；拼接长度必须等于 `L`，且必须满足第 1、2 条切片规则，否则 `E_FORMAT`。
4. 位置：`manifest_brick` 起连续 `manifest_brick_count` 块，不得跨出 `total_bricks`（`manifest_brick + manifest_brick_count ≤ total_bricks`），不得为 PARITY，不得被任何 FEC 条带引用；M1 无 FEC，`fec_table_len` 必须为 0。违规 `E_FORMAT`。
   - M1 编码器固定布局（generation = 1）：数据砖 `0..D−1` → 清单砖 `D..D+M−1`（`manifest_brick = D`）→ BrickDirectory → KeySlot 区 → 主/镜像超块。
   - 解码器必须按超块 `manifest_brick` 定位，不得假定清单砖在末尾或砖 1；M0 的单砖清单（`M=1`）是特例，原样兼容。
5. 清单节解析：节按 ID 升序、每个已知节至多一次；未知节（含 M1 未实现的 0x04–0x07）按长度跳过并忽略；缺少 META / FILES / EXTENTS 任一节 → `E_FORMAT`；节 ID 重复或非升序 → `E_CANON`。
   注：M0 的 `decode_manifest_min` 只接受恰好三节并在输入末尾结束；M1 的 `decode_manifest` 必须支持未知节跳过，同时保持对重复/乱序节的拒绝。

## 2. M1-E02 BrickDirectory 随机访问与静态区间校验

1. 位置读接口（实现约束，不改字节）：`BrickSource` 提供 `&self` 的 `read_at(offset: u64, buf: &mut [u8])`（线程安全，不使用共享文件游标）；M1 的文件实现用 `std::os::unix::fs::FileExt::read_at` / `std::os::windows::fs::FileExt::seek_read`，并提供内存实现供测试。M1 不单拆 `pakt-core` / `pakt-host` crate（实现放 `pakt-cli`，避免大迁移；拆 crate 留到多线程/库化需要时）。
2. 随机读取砖 i 固定三步，禁止顺序扫描全部砖定位：
   - ① `read_at(brick_dir_offset + 16·i, 16)` 读目录条目；
   - ② `read_at(entry.brick_offset, 16)` 读砖头并交叉校验 `brick_index == i`、`stored_len`、`flags`、`reserved == 0`（不符 `E_BRICK_HEADER`）；
   - ③ 仅在需要该砖内容时 `read_at(entry.brick_offset + 16, stored_len)` 读 payload。
3. 静态区间校验（在解锁后读任何 payload 前完成，覆盖全部 N 条目）：
   - `entry.reserved != 0`、未知 flags、`stored_len` 越界：`E_BRICK_HEADER`（沿用 M0 `DirectoryEntry::decode`）。
   - `brick_offset < brick_dir_offset`；`brick_offset + 16 + stored_len ≤ brick_dir_offset`（checked）；条目区间 `[brick_offset, brick_offset + 16 + stored_len)` 两两不重叠；不得与本版结构区（BrickDirectory、KeySlot 区、主/镜像超块）重叠。违规 `E_FORMAT`。
   - 非 PARITY 砖：`stored_len ≥ pad_unit + 16`、`(stored_len − 16) % pad_unit == 0`、`stored_len ≤ 20 MiB`；不满足 `E_FORMAT`（`stored_len` 自身越界仍按 `E_BRICK_HEADER`）。
   - M1 无 FEC/签名：超块 `flags.bit1`（FEC）或 `flags.bit0`（SIGNED）置位 → `E_SUITE_UNSUPPORTED`（沿用 M0）；因此 `flags.bit1 == 0` 时任何目录条目或砖头 `flags.bit0（PARITY）== 1` → `E_BRICK_HEADER`。
   - generation = 1：砖区从偏移 0 开始，按砖号 `0..N−1` 连续排列直至 `brick_dir_offset`（规格 v0.7 §4.1，沿用 M0 校验）。
   - generation > 1：见 §7；不额外要求砖区连续（按 §4.10 清单校验，完整性由 Merkle/AEAD 保证）。

## 3. M1-E03 多帧砖与 EXTENTS 映射

1. 普通砖明文（AEAD 解密后）= 帧序列 `F₀ ‖ F₁ ‖ … ‖ F_{k−1}`（k ≥ 1）+ 零填充；整段长度为 `pad_unit` 整数倍，填充长度为 `0..pad_unit−1` 且字节全为 0。每帧 = `FrameHeader ‖ body[body_len]`。
2. M1 帧头约束：`frame_flags = 0`、`filter_count = 0`（非 0 → `E_FRAME`；过滤器属 M2）；`param_count` 与 `codec_params` 按 codec 规则（§4、§5）；`raw_len ∈ [1, max_frame_raw]`（0 或超限 `E_FRAME`）；`codec_id ∈ {0x00, 0x10, 0x11}`（其它 `E_CODEC`）。STORE 要求 `body_len == raw_len`（否则 `E_FRAME`）。`body_len` 超出明文剩余 → `E_RAW_LEN`。
3. 解析循环：`pos = 0`，当 `pos < plain.len()` 时：若剩余字节全为 0x00 且 `plain.len() − pos < pad_unit` → 视为填充并结束；否则从 `pos` 解析一帧，校验/解码后 `pos += header_len + body_len`，把该帧原始输出追加到“砖逻辑字节流”。结束后：帧数 `k ≥ 1`（全零明文无帧 → `E_FRAME`）；填充全 0 且长度 `< pad_unit`（否则 `E_RAW_LEN`）。
4. 砖逻辑字节流 = 各帧原始输出按帧序拼接；帧 j 的区间为 `[Σ_{t<j} raw_len_t, Σ_{t≤j} raw_len_t)`。
5. EXTENTS 坐标与合法性：`raw_offset` 以该砖的逻辑字节流为坐标。每条 extent 必须：
   - `length ≥ 1`；
   - `brick_index < total_bricks`，且不得指向清单砖、不得指向 PARITY 砖；
   - `raw_offset + length ≤ Σ raw_len`（checked）；
   - **整条 extent 落在同一帧内**（不得跨帧边界）。
   违反以上任一 → `E_FORMAT`。
6. 全局一致性：
   - 所有条目的 extents 展平到 `(brick_index, raw_offset, length)`，同一砖内任意两条（含不同条目）不得重叠 → `E_FORMAT`；
   - `entry_index < FILES 条目数`；文件条目 `size == 该条目全部 extent.length 之和`；目录条目（kind=2）不得有 extent；`size == 0` 的文件必须零 extent → `E_FORMAT`；
   - extents 规范排序键为 **`(entry_index, brick_index, raw_offset)` 严格升序**（`E_CANON`）；FILES 条目按路径字节序严格升序（`E_CANON`）。
     - 2026-12-22 M1-S2 修正：规范 v0.7 与本节初稿将排序键写为 `(entry_index, raw_offset)`，但第 5 条已规定 `raw_offset` 是**砖内逻辑字节流坐标**且文件可跨砖；同一文件跨砖时下一条 extent 的 `raw_offset` 必然回到 0（或更小），原键无法满足严格升序。因此必须把 `brick_index` 纳入排序键；同一 `(entry_index, brick_index)` 内 `raw_offset` 仍严格递增。该修正只明确规范序的字节级判定，不改变任何 M0 冻结字节或 `vectors/v0`，M1 新向量的清单编码按此执行。
7. M1 编码器打包规则（确定性）：
   - 按 FILES 路径字节序遍历文件条目；文件按 `max_frame_raw` 切块，每块 1 帧（STORE 或选定 codec），帧不跨砖；
   - 依次把帧放入当前砖；若加入下一帧会使当前砖全部帧 `raw_len` 之和超过 `max_frame_raw`，则开新砖（所以小文件可共享一砖；单砖逻辑长度 ≤ `max_frame_raw`）；空文件不产生帧与 extent；全空归档 `D = 0`，`manifest_brick = 0`；
   - 每块数据砖 = 其帧序列 + 零填充至 `pad_unit` 整数倍。

## 4. M1-E04 ZSTD-PASSTHRU（0x10）参数子集与拒绝路径

1. 依赖：`structured-zstd = "=0.5.0"`（Apache-2.0，纯 Rust，无 C 依赖）；选型理由与回退路径见 §9。
2. 编码端（M1）：每个 Pakt 帧产出恰 1 个标准 zstd 帧（魔数 `28 B5 2F FD`），写入 Frame Content Size（等于 `raw_len`）；不使用字典（Dictionary_ID = 0）；不写 skippable frame；`codec_params` 为空（`param_count = 0`）；窗口 ≤ `max_frame_raw`（8 MiB 档）；压缩级别默认 3（M1 不暴露级别开关）。
3. 解码端（M1）：
   - `codec_params`：`param_count == 0`，或 `param_count == 1 && params[0] == 0`（规格 §4.5 的等价无字典写法）；`params[0] ≥ 1` → `E_CODEC`（M1 无 DICTS 节）；`param_count > 1` → `E_FRAME`。
   - `body` 必须恰为一个非 skippable 的 zstd 帧：`body[0..4]` 即魔数 `28 B5 2F FD`；不得含 skippable frame（`50..5F 2A 4D 18`）、不得串联第二帧、帧末尾必须恰为 `body_len`（无尾部多余字节）→ 违反 `E_CODEC`。
   - 帧头 `Dictionary_ID` 必须为 0（非 0 → `E_CODEC`）；按帧头声明的窗口大小预检：`window_size + 解码工作集 > max_decoder_mem_kib` 或超本地预算 → `E_LOCAL_BUDGET`（在分配窗口缓冲前拒绝；工作集口径在 M1-S4 实测记录并写进 bench 说明）。
   - 解压输出必须恰为 `raw_len` 且解码器不得写出超过 `raw_len` 字节（超长立即中止）：不符 → `E_RAW_LEN`；块结构/校验（若帧带 checksum）/截断错误 → `E_CODEC`。
4. 实现注（M1-S4）：`structured-zstd =0.5.0` 已满足上述约束，无需回退 C 绑定。编码用 `FrameCompressor` level 3 并写 FCS 与 content checksum，输出前校验 Dictionary_ID 缺省、窗口 ≤ `max_frame_raw`、FCS=`raw_len`；解码用 `read_frame_header_info` + `find_frame_compressed_size` 验证单帧/边界/字典/窗口，`FrameDecoder` 显式 `ContentChecksum::Verify`；FCS 允许 Unknown（输出仍按 `raw_len` 限制），预算预检在 `FrameDecoder` 分配前执行。

## 5. M1-E05 XZ-PASSTHRU（0x11）参数子集与拒绝路径

1. 依赖：`lzma-rust2 = "=0.27.0"`（Apache-2.0，纯 Rust）。若 M1-S4 实测其 API 无法满足下方字节级校验（恰 1 Block、仅 LZMA2、禁尾部填充、读取 dict_size），则按 §9 回退 liblzma 绑定并补审计记录；两种实现都必须隔离在 codec 接口后，不得把容器解析散落到其他模块。
2. 编码端（M1）：单流、恰 1 个 Block、仅 LZMA2 过滤器、`check_id = 0x04`（CRC64）、无流填充/尾部多余字节；`dict_size` 默认 8 MiB（= `max_frame_raw`）、上限 32 MiB；`codec_params` 为空。
3. 解码端（M1）：
   - `codec_params` 必须为空（非空 → `E_FRAME`）。
   - 流必须自 `body[0]` 起为一个完整 XZ 流：12 B Stream Header（魔数 `FD 37 7A 58 5A 00`，flags 合法且 CRC32 通过）；恰 1 个 Block；Block Header 过滤器链恰 1 项且为 LZMA2（ID `0x21`），其它过滤器（BCJ 等）或多项 → `E_CODEC`；check 类型取 XZ 标准值（0x00 None、0x01 CRC32、0x04 CRC64、0x0A SHA-256），未知 → `E_CODEC`；Index 与 Stream Footer（`YZ`）必须恰在 `body_len` 处结束，Footer 之后不得有流填充或多余字节，不得串联第二个流 → `E_CODEC`。
   - 由 LZMA2 properties 解析 `dict_size`；`dict_size + 解码工作集 > max_decoder_mem_kib` 或超本地预算 → `E_LOCAL_BUDGET`（在分配字典缓冲前预检）。
   - 解压输出必须恰为 `raw_len`（超出立即中止）→ `E_RAW_LEN`；截断、校验失败、索引不符、格式错误 → `E_CODEC`。
4. 实现注（M1-S4）：`lzma-rust2 =0.27.0` 已满足约束，无需回退 liblzma 绑定。编码默认用 `XzWriter` preset 6（`XzProfile::Max`）、CRC64、单 Block、清空 filters，LZMA2 字典取不小于 `max_frame_raw` 的 2 的幂（最小 4096、上限 8 MiB）；2026-12-26 起可选编码档位 `XzProfile::{Balanced,Fast}`：`Balanced` 为 Normal 模式 + HC4 匹配器 + `nice_len=32`（自动深度，以 preset 5 为种子并把字典覆盖为帧字典），`Fast` 保持 preset 1（Fast HC4）；`Max` 仍为历史 preset 6（Normal BT4），均保持 CRC64/单 Block/无尾部填充，读取路径接受全部标准 `.xz` 流；解码先用 `validate_xz_layout` 校验 Stream Header/Block Header（含可选 size 字段、padding 全零、单 LZMA2 过滤器）/Index/Stream Footer 与精确 `body_len` 边界并解析 `dict_size`，随后预检预算，再用 `XzReader::new_mem_limit` 读取至 `raw_len`（超长立即 `E_RAW_LEN`），结束时要求游标恰为 `body_len` 且输出长度恰为 `raw_len`。32 MiB 字典/窗口帧在预检阶段以 `E_LOCAL_BUDGET` 拒绝（分配前），不会进入高内存路径；编码默认 8 MiB 字典档。
5. 工作集口径与实测（M1-S4，供 M1-A11）：
   - 有效预算 = `min(超块 max_decoder_mem_kib, 24576 KiB)`；预检需求 = `ceil(window_or_dict / 1024) + ceil(raw_len / 1024) + CODEC_WORKSPACE_OVERHEAD_KIB(2048)`；超过有效预算 → `E_LOCAL_BUDGET`；XZ 另要求 `lzma2_get_memory_usage(dict) <= 有效预算`。预检先于窗口/字典/输出分配。
   - 探针口径：预读帧体后采样进程基线工作集，解码并持有输出后采样峰值工作集，取峰值增量；覆盖输出 `raw_len`、窗口/字典与解码器状态/分配器余量，不含 KDF、清单解析与输入帧体缓冲。
   - 2026-12-22 本机实测（Windows 10，i5-10400，release；原始 8 MiB，窗口/字典 8 MiB，5 次）：ZSTD 峰值增量中位 8,452 KiB（最大 8,452）；XZ 中位 17,588 KiB（最大 17,592）；均 ≤ 声明 24,576 KiB。按公式该档最坏预算 8,192 + 8,192 + 2,048 = 18,432 KiB ≤ 24,576 KiB；实测 XZ 在 dict+输出之外的增量约 1,204 KiB，由 2,048 KiB 余量覆盖。原始 JSON：`docs/bench-results/m1/decoder-mem-20261222.json`；复现：`pwsh -File tools/measure_m1_decoder_mem.ps1`（构建 `crates/pakt-cli/examples/mem_probe.rs`）。

## 6. M1-E06 路径策略：NFC、大小写折叠与 name_policy

1. 依赖：`unicode-normalization = "=0.1.26"`（许可证 `(MIT OR Apache-2.0) AND Unicode-3.0`，引入时把 `Unicode-3.0` 加入 `deny.toml` 白名单并记录）、`caseless = "=0.2.2"`（MIT，Unicode 默认完整大小写折叠）。
2. 组件键（`name_policy = 1`）：`K(c) = NFC(default_case_fold(NFC(c)))`；整条路径键 = 各组件键以 `/` 连接。
3. `name_policy = 1`（打包端与解码端）：
   - 每个组件必须是合法 UTF-8（Linux 非 UTF-8 文件名 → `E_PATH`）、`1..=255 B`、不等于 `.` / `..`，不得含规格 §7.1 的非法字符与控制字符（`< > : " / \ | ? *`、U+0000–U+001F、U+007F），不得以空格或 `.` 结尾，不得为 Windows 保留设备名（含扩展名与 `COM¹` 等上标变体）。
   - 每个组件必须已是 NFC：`NFC(c) == c`；打包端先归一化再写入，解码端遇非 NFC → `E_PATH`。
   - 路径键碰撞：任意两条目路径键相同（含文件与目录之间）→ `E_PATH`。
   - 前缀冲突：某条目的任一祖先路径（如 `a/b` 的 `a`）在 FILES 中是文件条目 → `E_PATH`（目录与文件不得同名）。
   - 全路径 ≤ 4096 B、深度 ≤ 256。
4. `name_policy = 0`（`pack --loose-names`）：
   - 仍强制上述所有平台安全规则（非法字符、控制字符、尾随空格/点、保留设备名、绝对路径、盘符、ADS 冒号、`.`/`..`、空组件、长度/深度上限），违规 `E_PATH`；
   - 不要求 NFC，不拒绝大小写/NFC 碰撞（归档可合法包含）；
   - 解包端：Linux 默认允许并落盘；Windows 默认遇到路径键碰撞返回 `E_PATH`（不落任何文件）；`--on-unsafe-name=skip|rename` 不在 M1。
5. 解包落盘沿用 M0 两阶段：同目录 `.pakt-tmp-*` 临时文件 → 写完校验 → 原子改名；目录后序设置 mtime；失败清理临时文件；目标已存在默认拒绝（`E_PATH`）不覆盖。
6. 实现注（M1-S3）：`name_policy=0` 仍拒绝完全相同的重复路径；Windows 解包 policy=0 在创建输出目录/写文件前检查路径键相等与“文件条目为祖先”的键冲突并返回 `E_PATH`；长路径在路径策略校验通过后经 `canonicalize` 的 `\\?\` verbatim 根目录落盘；mtime 与权限设置失败为非致命告警；解包按清单 mode best-effort 映射（Unix `chmod(mode & 0o777)`，不查询进程 umask；Windows 仅映射只读位，无 `0o200` 即只读），目录在子项完成且 mtime 设置后后序应用。官方打包器固定写规范缺省 mode（文件 `0o644`、目录 `0o755`），不采集源权限位、不查询 umask（保持既有归档/向量字节与跨平台确定性；与规格 §7.2 源权限映射的差异与理由见 `docs/规划实现差异核查与处置-v1.md`）。

## 7. M1-E07 世代链只读校验（§4.10 第 10 条）

1. M1 只读支持 `generation ≥ 1` 的当前世代归档校验；不写入追加世代、不提供历史世代视图（M3）。
2. 选中超块后：
   - `generation == 1 ⇔ prev_superblock == 0`（沿用 M0）；
   - `generation > 1`：要求 `prev_superblock != 0` 且 `prev_superblock + 1024 ≤ brick_dir_offset`（checked）；读取 `prev_superblock` 处 512 B：尾部魔数 `PAKTSB01` 不符 → `E_MAGIC`；`format_version != 1` → `E_VERSION`；`generation != 当前 generation − 1` → `E_FORMAT`。镜像超块不重复校验。
3. 目录/砖校验：条目区间仍须 `< brick_dir_offset`、两两不重叠、不覆盖本版结构区；旧世代元数据落在砖区历史段内是允许的（不被当前目录引用即可；若被引用，砖头交叉校验或 AEAD 会失败）。generation > 1 不要求砖区连续（§4.1 连续性为编码器不变量）。
4. `inspect` 不读取前代超块（保持只读展示）；`verify` / `extract` / `list` 执行上述校验。

## 8. M1-E08 边界（明确不支持）

- `suite_id = 2`（AES-256-GCM）：M1 不实现、不增依赖、不生成向量；遇 `suite_id = 2` 仍 `E_SUITE_UNSUPPORTED`（原 M0 v0.4 §9 的“M1 可选”由 M1-S0 决定推迟，理由见 `M1范围冻结-v1.md` D-M1-01）。
- 过滤器 `filter_count > 0` → `E_FRAME`（M2）；FEC/签名标志 → `E_SUITE_UNSUPPORTED`（同 M0）；COVER 砖、DICTS/SOLID/CHUNKS/XATTR 不产出；帧参数引用 DICTS → `E_CODEC`；未知节按长度跳过，不得改变解码行为。
- 32 位目标不在支持范围（维持现有编译期防线）。

## 9. M1-E09 依赖与工具版本固定

- 工具链：CI 固定 Rust `1.100.1`（含 rustfmt、clippy；2026-12-22 由 `1.100.0` 补丁升级，不改变格式字节与依赖）；仓库以 `rust-toolchain.toml` 固定同一版本；Python 固定 `3.13`（`tools/requirements.txt` 现有 pin：argon2-cffi 25.1.0、pycryptodome 4.8.0）；cargo-deny `0.22.3`；cargo-audit `0.23.0`。
- 本机：`rustc 1.100.1`（`1.100.1-x86_64-pc-windows-msvc`，rustup 默认；C 编译器为 VS Build Tools 2026 / MSVC 14.52，w64devkit GCC 16.2.0 备用）；本地复核可用 `python313`（3.13.18，与 CI 对齐）或 Python 3.15.3。
- M1 新增依赖表（在首次引入的步骤复核 cargo-deny/audit 并写入开发进度）：

| 用途 | crate | 版本（精确 pin） | 许可证 | 引入步骤 |
|---|---|---|---|---|
| ZSTD-PASSTHRU | structured-zstd | =0.5.0 | Apache-2.0 | M1-S4 |
| XZ-PASSTHRU | lzma-rust2 | =0.27.0 | Apache-2.0 | M1-S4 |
| NFC | unicode-normalization | =0.1.26 | (MIT OR Apache-2.0) AND Unicode-3.0 | M1-S3 |
| 大小写折叠 | caseless | =0.2.2 | MIT | M1-S3 |

- M1-S4 依赖落地（2026-12-22）：`structured-zstd =0.5.0`（Apache-2.0）与 `lzma-rust2 =0.27.0`（Apache-2.0）精确 pin 于 `pakt-cli`，均为纯 Rust、无 C 构建依赖；`deny.toml` 许可白名单无需再增项。`cargo deny check`：advisories/bans/licenses/sources 全 ok（新增传递依赖带来 `block-buffer`/`cpufeatures`/`crypto-common`/`digest`/`sha2` 双版本 warning，按 `multiple-versions="warn"` 仅告警）；`cargo audit --deny warnings`：55 包 0 漏洞。`structured-zstd` 保持默认 features（含 `cli`/`dict-builder`/`ldm` 等），本阶段不额外裁剪以降低回归风险。
- 偏离登记：规格 v0.7 §10 曾写“ZSTD-PASSTHRU 用 `zstd`（C 绑定）”。M1-S0 评估：本机 rustup 仅 `stable-x86_64-pc-windows-gnu`，无 C 编译器（无 gcc/cl/clang），任何 `*-sys` C 绑定都会让本地 `cargo test` 无法运行；且纯 Rust 依赖利于后续 Android/交叉编译。故 M1 首选纯 Rust `structured-zstd =0.5.0`（Apache-2.0，上游 CI 强制与参考 C zstd 双向互操作）。M1-S4 用参考 zstd 产物做互操作与负向向量；若其窗口上限/单帧校验接口不满足本勘误，则回退 `zstd` C 绑定（精确 pin + 本机补 C 工具链），并在 M1 签核记录披露。XZ 同理：首选 `lzma-rust2`，不满足则回退 liblzma 绑定。

## 10. M1-E10 流式大归档与按成员提取（实现口径，不改字节）

1. 流式打包（`pakt pack`）：
   - 两阶段：先遍历输入收集并按路径字节序规范排序元数据（规则同 E06/E03），再逐文件顺序读取，以 1 MiB 读缓冲调用 `M1StreamingArchive`。数据帧切片与装砖规则严格沿用 E03.7（每帧 ≤ `max_frame_raw`；下一帧加入会使当前砖 `raw_len` 之和超过 `max_frame_raw` 或明文超 `MAX_BRICK_STORED−16` 时开新砖；清单砖固定 STORE 按 `max_frame_raw` 切片）；输出写同目录 `.pakt-tmp-*` 临时文件，`finish`（写 BrickDirectory/KeySlot/双超块并 flush）后 `sync_all` 再原子改名，失败清理临时文件且不留最终归档。
   - 字节确定性：相同条目内容/选项/`created_ns`/UUID/salt/DEK/secret 下，流式编码器与内存 builder 输出逐字节相同（单测 `stream.rs::tests::streaming_builder_matches_in_memory_builder_byte_for_byte`）。
   - 内存边界：流式写端只保留条目元数据、已封砖目录项、Merkle 叶、extents 清单、当前砖帧和 1 MiB 读缓冲，不缓存全部输入或整档输出；内存随文件数/砖数增长，不随文件总字节数增长。库层内存 builder（`build_m1_archive_with_options`）为小档/测试 API，继续保留 M1-S2 的 32 MiB 总输入上限；**CLI `pack` 走流式路径，不受 32 MiB 上限约束**，且旧 CLI 的 64 MiB 整档读取上限随位置读/流式读取一并移除。输入文件在打包期间长度与初始元数据不符时返回错误、清理临时文件且不产出最终归档。
2. 全量校验与全量提取：
   - `pakt verify`、`pakt list` 与不带 `MEMBER` 的 `pakt extract` 使用 `verify_archive_source_full`：按位置读校验尾部超块对、key slot 区及哈希、`sb_mac`、世代链（E07）、静态目录与 `brick_dir_hash`，逐砖读取并 AEAD 打开/解析全部数据砖与清单砖，校验全部 extents（范围、落在单帧内、不重叠、文件长度和）、路径策略及文件内容哈希（若清单携带），重算 Merkle 根并与超块 `merkle_root` 比较（`verify --expect-root` 另作最后比较）。常驻内存只保留每砖帧边界/逻辑长度、Merkle 叶与清单元数据，不保留解压后的全部文件字节。
   - 全量 `extract` 在写目标目录前先完成上述全档校验（含 Merkle 根）；随后逐条流式落盘，文件沿用 E06.5 的临时文件两阶段写入，目录后序恢复 mtime。
   - `pakt inspect` 只读文件末尾 1024 B 超块对，不读取砖区、不需要密钥，语义保持未认证展示。
3. 按成员提取（`pakt extract ARCHIVE -C DIR [MEMBER]...`）：
   - 有 `MEMBER` 时，每个 `MEMBER` 必须与清单路径字节完全一致（UTF-8、`/` 分隔）且为普通文件；不存在、为目录或重复出现均在创建 `-C` 目录和写任何文件之前返回 `E_ARG`（退出码 2）。无 `MEMBER` 时保持全量提取语义。
   - 仅按位置读取尾部超块对、key slot 区、BrickDirectory、清单砖与所选文件引用到的目标砖；校验范围包括尾部超块校验、`sb_mac`、key slot 哈希、世代链、静态目录区间/哈希、清单砖 AEAD/格式/切片规则、路径策略与 extents 全局结构合法性，以及每个目标砖的目录-砖头交叉校验、AEAD 打开、帧解析、extent 边界/单帧包含、组装长度等于清单 `size` 及可选 `content_hash`。只落盘所选普通文件（及必要父目录），不落盘未选文件或目录条目；单个文件仍为临时文件原子落盘。
   - **完整性边界**：按成员提取不扫描/解密未选数据砖，也不重算整档 Merkle 根（当前格式无单砖 Merkle 包含证明）；因此与所选砖无关的数据砖损坏、替换或未选区域截断/改写在此模式下**不会**被发现，不能把按成员提取当作整档完整性校验。需要整档认证时使用 `pakt verify` 或不带 `MEMBER` 的全量 `extract`。口令归档下目标砖与清单受 AEAD 保护；明文归档本身无防篡改能力。若多个 `MEMBER` 中后续成员读取失败，先前已完成的成员文件保留（不做输出目录级回滚）；成员选择类错误均在建目录前返回。
4. 证据与基准口径：流式/随机读单测与 CLI 集成测试覆盖上述边界（`cli_streaming_archive_over_old_memory_caps_roundtrips` 覆盖 65 MiB 单文件超旧 32 MiB 上限；`cli_extract_selected_member_isolation_and_member_errors` 覆盖只落选中成员与建目录前 `E_ARG`）；10 GiB 混合语料基准、随机成员提取 5 次中位、峰值 RSS 与 `pakt bench kdf` 原始结果落盘见 `docs/bench-results/m1/s5-bench-20261222.json` 与 `s5-kdf-20261222.json`（数据摘要与实测值见 `CHANGELOG.md` / `docs/开发进度.md`）。