# 契包 Pakt — M0 勘误 v0.4.3（M0-S8 独立复现口径）

日期：2026-12-21
适用：`契包Pakt-M0-详细设计-v0.4.md` §3 V0.01/V0.03/V0.06/V0.13/V0.14；`契包Pakt-格式项目规划与技术规格-v0.7.md` §4.7 / §7.1

本勘误只澄清 M0-S8 落盘向量与独立复现的边界，不改动任何已冻结字节（V0.07–V0.10b 保持原样）。

## 1. V0.01 非法 varint 用例为 5 条

M0 v0.4 §3 表格写“非法 4 例”，冻结向量文件 `vectors/v0/v001_varint.json` 实际包含 **5 条**：

| hex | 期望错误码 | 原因 |
|-----|-----------|------|
| `8000` | `E_CANON` | overlong（0 编码非最短） |
| `80` | `E_TRUNCATED` | 缺少终止字节 |
| `ffffffffffffffffff02` | `E_FORMAT` | 第 10 字节超出 u64 范围 |
| `ffffffffffffffffff81` | `E_FORMAT` | 第 10 字节仍带续位 |
| `ffffffffffffffffff00` | `E_CANON` | 第 10 字节为 0 的 overlong / 非规范结尾 |

实现与独立 Python 脚本均按这 5 条校验。

## 2. `name_policy` 的 M0 范围（V0.13 子集）

规格 v0.7 §7.1 要求 `name_policy=1` 在打包端执行完整 **NFC 归一化** 与 **Unicode 大小写折叠**。M0 只冻结并实现 V0.13 覆盖的子集（`pakt-spec::name_policy`）：

- UTF-8、路径长度 1..4096 B、无首尾 `/`、深度 ≤256、组件非空且 ≤255 B；
- 拒绝 `.`/`..`、组件尾随空格或点、控制字符、`< > : " \ | ? *`；
- 拒绝 Windows 保留设备名（含 `CONIN$`/`CONOUT$`、带扩展名如 `CON.txt`、上标变体 `COM¹²³`/`LPT¹²³`）；
- `name_policy=1` 时以 Unicode 简单小写映射（`char::to_lowercase`）检测大小写碰撞（如 `A.txt` 与 `a.txt`）；`name_policy=0` 允许该碰撞，V0.13 的宽松清单 META body 中 `name_policy` 字节 = 0（清单 106 B）。

边界：
- **未实现**完整 NFC 与完整 Unicode 大小写折叠（如 `ß`/`ss`、NFD 组合字符对）；这些留到 M1，M1 实现前不得宣称 `name_policy=1` 已满足规格 §7.1 全部规则。
- M0 CLI `pack` 仍只做 S7 的单文件 basename 检查，**尚未接入**该纯函数；完整路径校验随 M1 多文件归档接入。

## 3. V0.14 RS 参考实现仅用于一致性验证

`pakt-conformance::rs` 按规格 v0.7 §4.7 实现 GF(2^8)（本原多项式 `0x11D`、生成元 `alpha=2`、评估点 `x_i=2^i`）的奇偶校验字节与擦除恢复，只用于生成和测试 V0.14。生产 FEC 集成仍属 M3，未进入 `pakt-spec` 生产 API。

V0.14 擦除用例的 `missing` 下标同时覆盖数据片与奇偶片：`[0,1]`、`[1,4]`、`[2,3]`、`[0,5]`；恢复结果按完整 `k+r` 分片校验后再取前 k 个数据分片。

## 4. 向量 JSON 字段与生成口径

- V0.03 常量 JSON 使用键 `SUPERBLOCK_TAIL_LEN = 1024` 表示末尾主超块 + 镜像总长；`SUPERBLOCK_LEN = 512` 表示单份长度。数值与规格一致，只是 JSON 键名澄清。
- V0.06 kind 3 的 salt 使用向量固定值 `salt_vec`（结构/密钥派生验证用）；生产编码器必须使用 CSPRNG。
- 独立复现脚本 `tools/verify_vectors.py` 不调用任何 Pakt Rust 代码；内置纯 Python BLAKE3、CRC32C、LEB128、HKDF-SHA-256、GF(256) RS 参考实现，仅依赖 `tools/requirements.txt` 锁定的 `argon2-cffi==25.1.0` 与 `pycryptodome==4.8.0`。
- V0.12 的逐字节翻转审计由 `tools/audit_tamper.py` 调用构建出的 `pakt verify` 执行；该脚本在本地 Windows 受杀毒软件逐进程启动扫描影响耗时可拉长，但审计样本数、期望值与判定不变，CI 环境以同一脚本运行。