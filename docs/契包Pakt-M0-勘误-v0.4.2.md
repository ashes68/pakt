# 契包 Pakt — M0 勘误 v0.4.2（0 字节文件布局与 verify 校验顺序）

日期：2026-12-21
适用：`契包Pakt-M0-详细设计-v0.4.md` §0 / §2.5 / §2.7 / §4 / §3 V0.11 / §6

## 1. 0 字节文件的 1 砖布局

### 问题

M0 v0.4 §0 与 §2.7 把最小归档固定为“恰含 2 块砖：砖 0 数据砖、砖 1 清单砖”，但 §6/§7 的 round-trip 验收要求 **0 字节文件也通过**；同时 §2.5/§2.6 的 `STORE` 帧要求 `raw_len ≥ 1`，空文件无法生成合法的数据帧。空文件在清单里 `EXTENTS.count = 0`、`FILES[0].size = 0`，本身不需要数据砖。

### 裁定（实现以本条为准）

0 字节文件采用 **1 砖布局（仅清单砖）**：

- 仅存在砖 0 = 清单砖：`total_bricks = 1`、`manifest_brick = 0`、`manifest_brick_count = 1`；
- `FILES` 仍为单条目，`size = 0`，`mode = 0o644`；`EXTENTS` 节 `count = 0`；
- 以路径 `"a.txt"` 为例，空文件清单长度 = META 节 48 B + FILES 节 29 B + EXTENTS 节 3 B = **80 B**，帧头 `STORE(80)` = `00 00 00 00 50 50`；砖经 4096 B 填充后 `stored_len = 4112`（与普通砖相同）；
- 布局顺序不变：`[砖 0 清单砖][BrickDirectory 16 B][KeySlot][Superblock 512 B][SuperblockMirror 512 B]`。明文模式总长 5231 B（砖区 4128 + 目录 16 + 槽 63 + 1024），口令模式总长 5282 B（槽 114）；
- `verify` / `extract` 要求：`total_bricks ∈ {1, 2}`，且 **空文件必须恰为 1 砖、非空文件必须恰为 2 砖**；不满足均为 `E_FORMAT`（砖头/帧长不一致时按实际命中错误码返回）；
- 非空文件布局不变（砖 0 数据、砖 1 清单），V0.10a/V0.10b 黄金向量不受影响。

## 2. `verify` 校验顺序：逐砖 AEAD/帧校验先于 Merkle 根比对

### 问题

M0 v0.4 §4 写的是 `目录↔砖头一致 → Merkle → 逐砖 AEAD + 帧头 + raw_len 精确校验`。但 §3 V0.11 期望：翻转砖密文任一字节 → `E_BRICK_AUTH`；翻转砖头 index → `E_BRICK_HEADER` 或 `E_BRICK_AUTH`。若先比对 Merkle 根，这两类篡改会先命中 `E_MERKLE`，与 V0.11 冲突。

### 裁定（实现以本条为准）

`verify` 成功路径上的实际顺序为：

1. 末尾 1024 B 双超块选择（CRC/trailer 自愈规则见 §2.7）；
2. 解锁 KeySlot（kind 不匹配、口令错误、槽被篡改 → `E_UNLOCK_FAILED`；槽结构先由 KeySlot 解码校验）；
3. 选定超块 `sb_mac` 比对（`E_SB_MAC`）；
4. 三个结构 hash（目录 `E_HASH_MISMATCH`、空 FEC 表 `E_HASH_MISMATCH`、KeySlot 区 `E_HASH_MISMATCH`）；
5. 目录/砖头结构一致（`E_BRICK_HEADER`）、brick 区间连续且无空洞/重叠（`E_FORMAT`）、`pad_unit` 规则；
6. 逐砖 XChaCha20-Poly1305 解密（`E_BRICK_AUTH`）→ 帧头解析（`E_FRAME` / `E_CODEC`）→ `raw_len` 精确匹配与零填充检查（`E_RAW_LEN`）；
7. Merkle 根比对（`E_MERKLE`）；
8. 清单解码与结构/元数据一致性检查（`E_FORMAT` / `E_RAW_LEN` / `E_HASH_MISMATCH` 等）；
9. 若提供 `--expect-root`，最后比对 Merkle 根（`E_MERKLE`）。

以上步骤在成功路径上全部执行；任一步失败即按该步错误码返回，不存在“先报后面的错”。M0-S7 的 `pakt-cli` 按此顺序实现并用 V0.11 代表性用例与 V0.12 全量逐字节翻转验证。

补充：M0 v0.4 §3 V0.11 括号中把 `merkle_root` 列入超块 `[144,272)` 不准确——`merkle_root` 位于 `SB[56..88)`，属于 CRC 覆盖区 `[0,140)`。因此主/镜像同一相对偏移同时翻转时，该区按 CRC 规则返回 `E_FORMAT`；`[144,272)`（三个结构 hash 与 `sb_mac`）返回 `E_SB_MAC`。这与 V0.12 的区间分布（`[0,144)` `E_FORMAT`、`[144,272)` `E_SB_MAC`/`E_MERKLE`、`[272,504)` `E_FLAG_UNKNOWN`、`[504,512)` `E_MAGIC`）一致；实测 512 次双份同翻分布为 144 / 128 / 232 / 8。

## 后续动作

- `pakt-cli` 已按本勘误实现；V0.12 审计在 `crates/pakt-cli/src/archive.rs` 单测中覆盖（304 次自愈、720 次 `E_FORMAT`、512 次双份同翻全失败），M0-S8 再由独立 Python 脚本复核。
- 在 M0 收口前把本勘误与 v0.4.1 并入规格 v0.8 / M0 v0.5 正文；旧版 v0.4 原文保留不改。