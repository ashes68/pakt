# 契包 Pakt — M0 勘误 v0.4.4（本地预算预检与 0x16 覆盖口径）

日期：2026-12-21
适用：`契包Pakt-M0-详细设计-v0.4.md` §2.8 / §6 / §7；`契包Pakt-格式项目规划与技术规格-v0.7.md` §4.11 / §6.5

本勘误不改变任何冻结字节或黄金向量。

## 1. `E_LOCAL_BUDGET` 的 M0 触发点

规格 v0.7 §6.5 允许解码器在解锁前用超块中未认证的 `max_decoder_mem_kib` 做本地预算预检，超限报 `E_LOCAL_BUDGET`。M0 CLI 的本地解码器预算固定为 `M0_MAX_DECODER_MEM_KIB = 24576 KiB`（与打包端写出的声明值一致）：

- `pakt verify` / `pakt extract` 在双超块选择成功之后、解锁 KeySlot 之前读取选定超块的 `max_decoder_mem_kib`；
- 若其值 `> 24576`，直接返回 `E_LOCAL_BUDGET`（退出码 21），不执行 Argon2、不分配解码缓冲；
- 该检查只使用未认证提示，不替代后续解锁、`sb_mac` 与结构 hash 校验；值不超过预算时后续流程不变；
- `pakt inspect` 不执行该拒绝（只读展示字段，不做解码）；
- 该错误码表示“本地资源预算不足”，不代表归档字节非法。

对应测试：`pakt-cli::archive::tests::local_decoder_memory_budget_is_enforced_before_unlock`。

## 2. `0x16 E_SIGNATURE` 在 M0 的覆盖口径

M0 v0.4 §2.8 对 `0x16` 明确写“签名块验签失败（M0 不产生签名，错误码先登记）”。因此 M0 的退出门禁中“每个冻结错误码至少 1 个断言用例”对 `0x16` 按**登记覆盖**执行：

- `pakt-spec::error::tests::error_codes_match_frozen_table` 显式断言 `ErrorCode::Signature = 0x16` 与名称 `E_SIGNATURE`；
- M0 不生成签名块、不实现验签路径，不伪造 `E_SIGNATURE` 的运行时触发；
- 携带 SIGNED/FEC 标志的归档在 M0 CLI 中按“不支持的签名/FEC 归档”返回 `E_SUITE_UNSUPPORTED`，而非 `E_SIGNATURE`；
- 验签失败路径（含 `superblock[0,272)` 覆盖检查）在 M3 签名功能实现时补齐负向用例。

其余 21 个冻结错误码均在 M0 有实际可触发路径的显式负向断言，完整映射见 `docs/错误码负向覆盖表-v1.md`。