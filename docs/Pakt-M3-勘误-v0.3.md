# Pakt — M3 勘误与实施约定 v0.3

日期：2026-12-23
状态：草案（M3-S0 建立；**M3 新字节尚未最终冻结**，各子步在实现前把对应条目冻结为逐字节定义并生成向量；M3-S0 不改任何既有冻结字节）
依据：`docs/Pakt-格式项目规划与技术规格-v0.7.md`、`docs/M3范围冻结-v1.md`、`docs/M2签核记录-v1.md`、`docs/Pakt-M2-勘误-v0.2.md`、`docs/M3交接清单-v1.md`

规则：本文件只记录 M3 首批（签名、FEC/repair、rekey）的口径、字节冻结草案与实测结论；不修改 `docs/spec-pakt-1.md`、`vectors/v0..v6` 或 22 个冻结错误码。每个子步必须先冻结对应 E-M3 条目，再实现并生成新 `vector_set`。

## 0. 变更记录

- 2026-12-23 M3-S0：建立本文件；登记 M3 首批范围边界（E-M3-01..07）；SignatureBlock、FEC/repair、rekey 的精确字节/CLI/错误映射分别列为 **待 M3-S1/S2/S3 冻结**；M3-S0 不写实现代码、不改依赖/规范/向量/错误码集合。

## 1. 基线与适用范围

- M2 已签核并关闭：`main@3dd4fcd` 与 `origin/main` 同步；实现/证据提交 `f41d33f` 的 CI run `51217081319` 全绿；纯文档提交 `3dd4fcd` 的 CI run `51218341102` 三作业全绿（supply-chain 01:26:56Z、ubuntu 01:30:17Z、windows 01:32:12Z 完成）。
- M0 冻结规范 `docs/spec-pakt-1.md` 与 `vectors/v0/`、`vectors/v1/` 自 `33102e3` 无 diff；M2 冻结向量 `vectors/v2..v6` 不改。M3 新向量按 `v7`=签名、`v8`=FEC/repair、`v9`=rekey 预分配（只增不复用）。
- 本文件在 M3-S0 只做范围与设计审查记录；未冻结的字节/CLI/错误映射不得先写实现或生成向量。

## 2. M3 实施边界条目

### E-M3-01 首批范围、优先顺序与默认不变量（M3-S0 冻结）

- M3 首批只包含三项：**M3-S1 签名**、**M3-S2 FEC/repair**、**M3-S3 rekey**；随后 M3-S4 全量回归/签核/交接。其余规格 v0.7 M3 候选全部暂缓并写入 `docs/backlog.md`：Shamir、硬件密钥槽 `slot_kind=5`、CHUNKS/`--dedupe` 实现、追加新砖的增量快照与历史世代视图、COVER 迷雾砖、0x02 HC 编码器、suite 2、PaktCM、`pakt-core`/`pakt-host` 拆 crate、Android/JNI/SAF、macOS/iOS、coverage-guided/24h fuzz、外部审计与发布工程。
- 默认与兼容不变量（整个 M3 首批必须保持）：
  1. 未使用 M3 新选项时，官方 `pack` 输出与 M2 默认逐字节一致；既有 v0–v6 与 M2 生成的默认/哈希/字典/固实/多线程归档继续可读。
  2. `content_hash` 默认开、`--dict auto`/`--dedupe` 默认关、`--threads` 默认 1、`--isolate` 三禁与 `--isolate --dedupe` 的 `E_ARG` 不变；`--dedupe` 在 M3 首批仍为 no-op（不改变字节）。
  3. FEC 与签名默认不启用；新增能力只能由显式选项触发。
  4. 22 个冻结错误码集合与退出码规则不变（不加不改）；`0x16 E_SIGNATURE` 在 M3-S1 补齐运行时触发与负向断言，目标为 22/22 可运行时触发。
  5. 不静默弱化 M1 E10 按成员提取的认证边界；新能力/新选项的认证边界写入文档与负向测试。
- 顺序纪律：每个子步先在对应 E-M3 条目冻结字节/CLI/错误映射/预算，再实现、生成 `vectors/v7+`、独立 Python 校验、负向与确定性 fuzz；每步全绿才进下一步；发现规格冲突先停码改勘误/范围，不先绕过。

### E-M3-02 M3 子步验收与证据口径（M3-S0 冻结）

- M3-S1 签名：`vectors/v7` + 独立 Python + 负向/fuzz；`E_SIGNATURE` 运行时负向覆盖；新依赖精确 pin、许可证/审计/MSRV 通过；签名密钥文件与 `pakt sign`/`verify --trust` 语义在 E-M3-03 冻结。
- M3-S2 FEC/repair：`vectors/v8` + 独立 Python + T12/T24 相关正负向 + fuzz；无密钥擦除/有密钥定位边界、修复后校验、预算与错误映射在 E-M3-04 冻结。
- M3-S3 rekey：`vectors/v9` + 独立 Python + T25 相关正负向 + fuzz；追加世代布局、`--shred-old-slot` 范围、签名/FEC 组合与 CLI 在 E-M3-05 冻结。
- 性能/体积/内存声明一律原始 JSON + 5 次中位、新进程、区分共享 VM 噪声；不把库调用/CLI/热缓存/持久存储/单线程/多线程混写；无实测不宣称。G1（解码 583.480 MB/s、1.072553×7z）、KDF desktop 669.161 ms、整砖 24,576 KiB 预算与 M2 10 GiB/54.6 MB 线程证据作为回归对照，任何新默认或新特性不得静默回退。
- 新解析面（签名块、FEC 表/条带、rekey 世代链/槽区）各补确定性 fuzz 入口，每入口 ≥10^6 无 panic；不冒充 coverage-guided/24h。新路径逐条补 `docs/错误码负向覆盖表-v2.md`，断言具体错误码而非仅“失败”。

### E-M3-03 SignatureBlock 与双签名（待 M3-S1 冻结精确字节/CLI）

M3-S0 已确认的边界（设计参考规格 v0.7 §4.8/§4.10）：

- **布局**：SignatureBlock 固定 5405 B：`u16 alg_count (=2)`、`u16 reserved (=0)`、Ed25519 条目（`alg_id=1`，`pk_len=32`，`sig_len=64`）、ML-DSA-65 条目（`alg_id=2`，`pk_len=1952`，`sig_len=3309`），固定按 `alg_id` 升序，之后 `key_fingerprint[32] = BLAKE3(pk_ed25519 ‖ pk_mldsa65)`；总长校验 `signature_len == 5405`。校验必须拒绝 `alg_count`/`reserved`/`alg_id` 顺序/长度/指纹不符/尾随字节等结构错误（精确错误码映射与 `E_FORMAT`/`E_SIGNATURE` 分界在 S1 冻结）。
- **签名消息**：选定超块的 `superblock[0..272)`（包含 `[0,240)` 字段、CRC32C、三个结构 hash 与 `sb_mac` 240..272）；主/镜像逐字节相同时任一份等价。签名覆盖 `signature_offset`/`signature_len`/`flags.bit0` 等最终超块字段，写入签名必须先解锁算 `sb_mac`，按“改超块字段 → 重算 CRC → 重算 `sb_mac` → 双签”顺序生成，再写签名块与主/镜像超块。
- **验证语义**：签名块存在即必须验签（`verify`/全档校验路径）；Ed25519 与 ML-DSA-65 **两者均通过**才有效；任一失败/被篡改/公钥指纹不符声明的失败返回 `E_SIGNATURE`。`verify` 默认只检查自洽并打印 `key_fingerprint`；`--trust <fingerprint>` 只决定身份是否受信，不改变完整性验签；无 `--trust` 不宣称受信身份。签名字段结构错误与验签失败的具体错误码映射、`--trust` 不匹配/缺失签名的退出码在 S1 冻结并写测试。
- **签名密钥与写入 CLI**：规格未定义签名私钥文件格式与签名命令。S1 必须先在 E-M3-03 冻结：签名密钥文件格式（建议 `PAKTSIGN1` 魔数 + 版本/类型 + Ed25519 seed + ML-DSA-65 seed 或展开密钥，需独立 Python 可复算）、密钥生成/导出、`pakt sign`/`pack --sign` 与 `verify --trust` 参数、对已有签名归档的替换/拒绝语义、对 generation≥2/带 FEC 归档的写入顺序与输出文件策略；实现须复用成熟纯 Rust 签名库并精确 pin（候选 `ed25519-dalek`/`ml-dsa` 类，精确版本在 S1 依赖 spike 后决定），禁止自研原语。
- **能力边界**：签名只证明当前超块来源与完整性；**不防整档回滚到旧已签版本**（需外部单调记录/`--expect-root` 类锚定，`--expect-root` 自身语义不变），也不防整段截断后攻击者用旧版替换；文档/输出不得夸大。
- **验收关联**：`vectors/v7`（至少：合法双签归档、单签/双签篡改、指纹不符、结构负向、签名覆盖 `sb_mac` 的 T22 相关负向）；独立 Python 验签（不调用 Rust，可使用锁定 Python 依赖或独立实现 Ed25519/ML-DSA 验证）；fuzz 入口解析签名块不 panic；M3-A2。

### E-M3-04 FEC 表、RS(2^8) 条带与原地 repair（待 M3-S2 冻结精确字节/CLI）

M3-S0 已确认的边界（设计参考规格 v0.7 §4.7/§4.10）：

- **数学/表**：GF(2^8) 本原多项式 `0x11D`、本原元 α=2、评估点 `x_i=α^i (i=0..k+r−1)`；对每字节位置按系统 Reed-Solomon `RS(k+r,k)` 插值/求值；规范测试向量 `k=4,r=2`：数据 `(0x01,0x02,0x03,0x04) → 校验 (0xD6,0x36)`；`(0xFF,0x00,0xAA,0x55) → (0x58,0xBD)`；随机删 ≤r 块擦除译码恢复原数据，删 >r 报不可恢复。FEC 表明文：`u32 entry_count` + `entry_count × 64 B`（`stripe_id` u32、`data_count` u16、`parity_count` u16、`data_start_brick` u64、`parity_start_brick` u64、`block_len` u32、reserved u32=0、`parity_mac[32] = BLAKE3_keyed(HKDF-Expand(DEK,"pakt/fec/v1"‖u32_le(stripe_id),32), 全部 r 块 parity 字节连接)`）。
- **砖与跨表**：PARITY 砖 `BrickHeader.flags=0x0001`、`stored_len=L`（裸奇偶数据、不加密、无 AEAD、无填充标签），计入 `total_bricks`/目录/Merkle 根；`stripe_id` 严格升序互异；`k∈[4,64]`、`r∈[1,8]`、`k+r≤255`；条带 data/parity 区间在 `total_bricks` 内且互不重叠；不引用清单砖、不跨固实组；FEC 表 hash/目录 hash/超块 flags.bit1 与偏移布局按规格 §4.10；`fec_table_len` 为 64 的整数倍（bit1=1 时 ≥64）。
- **编码开关与切分**：`pack` 提供显式 `--fec`（默认关闭；具体语法例如 `--fec k,r`、默认建议 `16,2`、对不足 k/固实组边界/无数据砖的行为与 PARITY 砖在砖号布局中的位置、`stripe_id` 起始值、`block_len` 取整/上限，在 S2 冻结后写入本节并生成 `vectors/v8`）。不得改变未加 `--fec` 的默认字节。
- **修复语义（原地）**：本批 `repair` 只修复既有砖位置上的损坏/缺失 payload（重建 16 B 砖头，保持砖号/偏移/长度/目录/FEC 表/清单/超块不变；不追加新砖、不创建新世代；需新砖号迁移或目录/超块/FEC 表损坏的路径明确报不支持/错误并在文档登记）。修复后必须能通过正常 AEAD/结构校验流程（有密钥）或由后续持钥者验证。
- **无密钥/有密钥边界（设计审查发现，必须写死）**：无 DEK 时无法验证密文砖 payload，因此**无密钥修复只能处理已定位擦除**——由显式缺失砖号列表或可判定的不可读/结构缺失定位，不能凭密文内容检测静默位翻转；无密钥不验证 `parity_mac`，修复结果不提供真实性，文档与 CLI 不得表述为“无口令验证归档完好”。有密钥时用 AEAD 定位损坏砖、验证 `parity_mac`，并可在修复后做正常全档校验；`parity_mac` 失败/超 r 损坏/表与 hash 不一致的错误映射在 S2 冻结（仅用既有错误码）。
- **CLI/预算/验收**：`repair ARCHIVE` 的参数、是否要求显式 `--missing`/无密钥模式/是否支持 `--dry-run`、修复内存公式与是否计入 `max_decoder_mem_kib`（或单独声明）在 S2 冻结；`vectors/v8` + 独立 Python（GF(2^8)/RS/表/砖/目录/Merkle/parity_mac）+ T12/T24 相关负向 + fuzz ≥10^6；性能/开销仅按原始 JSON+5 次中位；M3-A3。

### E-M3-05 rekey、追加世代与 `--shred-old-slot`（待 M3-S3 冻结精确字节/CLI）

M3-S0 已确认的边界（设计参考规格 v0.7 §4.1/§4.4/§4.10/§5.1）：

- **核心语义**：`rekey` 保留 DEK 与全部数据/清单砖字节（不重写、不重新加密数据），用新凭据（口令/密钥文件/收件人，具体组合由新选项决定）在新的 KeySlot 区重新包装同一 DEK，然后写**追加的新世代**：`generation = 旧 generation + 1`、`prev_superblock = 旧主超块偏移`；本代不新增数据砖（rekey 首批不做增量快照），新砖区空，`brick_dir_offset = prev_superblock + 1024 = 旧文件末尾`（按规格 §4.1/§4.10 世代链），新目录复制全部既有砖条目（砖偏移不变），随后依次为新 FEC 表（如保留）、新 KeySlot 区、可选新签名块、新主/镜像超块；新超块更新 `brick_dir_offset`/`key_slots_offset`/`key_slot_count`/`key_slots_hash`/`fec_table_offset`（如保留）/`signature_offset`/`signature_len`/`flags`/`sb_crc32c`/`sb_mac`，`merkle_root`/`total_bricks`/`manifest_brick`/`manifest_brick_count`/`pad_unit`/`max_decoder_mem_kib`/`max_frame_raw` 不变。精确字节布局、目录/FEC 表复制策略与校验顺序在 S3 冻结并写入 `vectors/v9`。
- **旧世代兼容与边界**：旧世代字节保留在历史区；未 `--shred-old-slot` 时旧超块（及其旧槽区）仍可解锁旧口令，**rekey 不撤回旧口令**，文档明确“旧 DEK 泄露后旧口令仍可解密历史/当前数据，需重打包换 DEK 或配合销毁旧槽/介质”。`--shred-old-slot` 默认关闭、显式开启并警示不可恢复；S3 冻结其覆盖范围（旧世代的 KeySlot 区字节，是否仅上一代/全部历史槽区）、对旧超块 `key_slots_hash` 一致性的影响、旧口令解锁失败测试与新凭据不受影响测试；不能误伤新槽区/砖/目录/超块。
- **输出与原子性**：S3 冻结 `rekey` 输出策略（安全默认写新文件/两阶段落盘，不原地覆盖输入；若支持替换需明确风险）；失败不得留下半成品或破坏原归档。
- **组合语义**：带 FEC 归档：S3 冻结是否保留 FEC 表/parity 砖并复制到新世代（至少不得产生引用不一致；若首批不支持则明确拒绝并返回既有错误码）；带签名归档：rekey 改变超块与 `sb_mac`，**不得沿用旧签名**——S3 冻结为“提供新签名密钥则重签新世代；否则显式丢弃签名并警告/输出未签名新世代”，并加组合负向（旧签名块残留不得被新超块 flags 引用）。FEC/签名与 rekey 的精确组合在 `vectors/v9` 覆盖。
- **CLI/错误映射/验收**：旧解锁选项、新凭据选项、`--shred-old-slot`、输出路径与 `-p`/`--identity`/`--recipient` 等参数命名在 S3 冻结；错误使用既有错误码（旧/新凭据错 `E_UNLOCK_FAILED`、输出已存在/参数冲突 `E_ARG`、结构/链错误 `E_FORMAT`/`E_MAGIC`/`E_HASH_MISMATCH`/`E_SB_MAC` 等，具体在 S3 表列）；`vectors/v9`（至少 rekey 后新凭据可解、旧凭据未 shred 可解旧超块、shred 后旧凭据不可解且新凭据可解、generation 链/目录/清单不变、超块字段/哈希/MAC 校验）+ 独立 Python + T25 相关负向 + fuzz ≥10^6；M3-A4。

### E-M3-06 依赖、错误码、测试与 fuzz 实施约定

- **依赖**：M3-S0 不新增依赖。M3-S1 若引入签名库，必须在 E-M3-03 记录候选版本、许可证、维护状态、MSRV/平台/`no_std`/unsafe 评估、`cargo deny check` 与 `cargo audit --deny warnings` 结果，精确 pin 并同步 `Cargo.toml`/`Cargo.lock`；不通过则停止该步回 S0 决策，不得手写密码原语或其他绕过。
- **错误码**：沿用 22 码与现有命名，不新增；各 E-M3-03/04/05 必须列出“触发条件 → 错误码 → 断言测试名”，禁止只断言“失败”。`E_SIGNATURE` 在 M3-S1 前仍仅登记（M2 复核 21/22 运行时显式断言）；S1 完成后更新覆盖表为 22/22 并记录。
- **向量**：`vectors/v7` 签名、`vectors/v8` FEC/repair、`vectors/v9` rekey，各含 `MANIFEST.txt`、README、独立 Python 复验（不调用 Rust）；`vectors/v0..v6` 与 `docs/spec-pakt-1.md` 原样保留，CI 向量/Python 步骤扩展为 v0–v9。
- **fuzz**：新增解析面各补入口并运行 ≥10^6 次无 panic（`--profile fuzz`），记录原始输出/耗时/输入数；仅确定性变异口径，不宣称 coverage-guided/24h。
- **性能/回归**：每步复跑 fmt/clippy/tests/release/向量/Python/deny/audit/actionlint；未使用新选项的默认 `pack` 字节回归（至少 v6 默认哈希夹具与 M2 默认 STORE/PaktLZ/Zstd/XZ 夹具）；G1/KDF/整砖预算/线程证据不退化或复测说明；共享 VM 噪声/热缓存边界披露。
- **文档/推送**：每步更新 `docs/开发进度.md`、README、CHANGELOG、错误码表、`docs/backlog.md`；新行为/边界同步 `docs/M3范围冻结-v1.md` 状态；远程推送前须用户明确确认并记录 CI run ID/结论。

### E-M3-07 明确暂缓项（回写 backlog，不纳入 M3 首批签核）

- Shamir 分片恢复与硬件密钥槽 `slot_kind=5`（FIDO2/TPM）：保持编号预留与拒绝路径，不实现。
- CHUNKS / `--dedupe` 实际去重、跨信任域限制深化、XATTR、`--on-unsafe-name=skip|rename`：`--dedupe` 在 M3 首批继续 no-op；T29 中“去重不泄漏块相等性”的完整覆盖留后续。
- 追加新砖的增量快照写入、`list --generation N` 历史世代视图、COVER 迷雾砖；rekey 仅做元数据新世代。
- 0x02 PaktLZ-HC 编码器、suite 2 AES-256-GCM、PaktCM。
- `pakt-core`/`pakt-host` 拆 crate、Android JNI/SAF/AAR、macOS/iOS、Windows ARM64/musl 发行构建、coverage-guided/24h fuzz、独立实现/外部安全审计/发布工程。
- 任何默认压缩档位/字典/线程/哈希行为变更与大规模 10 GiB 全 codec 回归；仍按触发式风险补测。