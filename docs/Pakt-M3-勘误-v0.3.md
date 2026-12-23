# Pakt — M3 勘误与实施约定 v0.3

日期：2026-12-23
状态：草案（M3-S0 建立；**M3-S1 已按 E-M3-03 冻结并完成实现/验证/推送，CI run `51231463344` 三作业全绿**；E-M3-04/05 的字节/CLI/错误映射待 M3-S2/S3 实现前冻结；不修改任何既有冻结字节）
依据：`docs/Pakt-格式项目规划与技术规格-v0.7.md`、`docs/M3范围冻结-v1.md`、`docs/M2签核记录-v1.md`、`docs/Pakt-M2-勘误-v0.2.md`、`docs/M3交接清单-v1.md`

规则：本文件只记录 M3 首批（签名、FEC/repair、rekey）的口径、字节冻结草案与实测结论；不修改 `docs/spec-pakt-1.md`、`vectors/v0..v6` 或 22 个冻结错误码。每个子步必须先冻结对应 E-M3 条目，再实现并生成新 `vector_set`。

## 0. 变更记录

- 2026-12-23 M3-S0：建立本文件；登记 M3 首批范围边界（E-M3-01..07）；SignatureBlock、FEC/repair、rekey 的精确字节/CLI/错误映射分别列为 **待 M3-S1/S2/S3 冻结**；M3-S0 不写实现代码、不改依赖/规范/向量/错误码集合。
- 2026-12-23 M3-S1 前置：**冻结 E-M3-03**（SignatureBlock 校验、`PAKSIGN1` 签名密钥文件、`sign-keygen`/`pack --sign-key`/`sign`/`verify --trust` 语义、签名写入顺序与错误映射）；实现与 `vectors/v7` 以本节为准。E-M3-04/05 仍未冻结。
- 2026-12-23 M3-S1 落实：按 E-M3-03 实现 SignatureBlock/`PAKSIGN1`/双签验签/CLI 接入，落盘 `vectors/v7` 与独立 Python、CLI 负向测试与 `fuzz-signature-block`（10^6），错误码覆盖表更新为 22/22；本地门禁全过（Windows 251 tests）、`cargo deny` 四类 ok、`cargo audit` 86 deps 0 漏洞；详见 E-M3-03.6。
- 2026-12-23 M3-S1 闭合：已推送 `19c800b`/`d6324db` 至 `origin/main`；CI run `51231463344` 三作业全绿；本机 WSL Ubuntu-26.04 与云主机 Linux 实跑 `cargo test --workspace --locked` 255 passed / 0 failed（`cfg(unix)` 符号链接用例通过）、fmt/clippy/release、Rust/Python v0–v7、`fuzz-signature-block` 10^6 全过；M3-S2 与 M3-S3 待开始，E-M3-04/05 未冻结。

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
  - 适用范围：S1 支持 generation ≥ 1 的无 FEC 归档（含已有签名归档重签）；带 FEC 归档（`flags.bit1=1`）在 M3-S2 完成前仍按 `E_SUITE_UNSUPPORTED` 拒绝，S2 再冻结签名+FEC 交互；rekey 与签名交互留 S3（E-M3-05）。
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