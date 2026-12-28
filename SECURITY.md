# Pakt 安全政策

## 私密报告漏洞

请将疑似安全漏洞发送到维护者指定的邮箱：[goro_chiu@outlook.com](mailto:goro_chiu@outlook.com?subject=%5BPakt%20Security%5D)。建议邮件主题以 `[Pakt Security]` 开头。不要在 GitHub Issues、Pull Requests 或讨论区发布漏洞详情；仓库公开后这些内容对所有人可见。

首次邮件请简述影响、受影响版本或提交 SHA、操作系统和必要的复现信息。只使用最小化、脱敏的示例，不要发送真实口令、私钥、令牌、生产数据或敏感归档。如需提供敏感材料，请先通过邮件协商安全传输方式。邮件不是端到端加密通道。

请在修复或披露安排确定前保持报告私密。普通使用问题或功能建议不走此渠道。

## 报告范围

接受关于本仓库源码以及稳定版 `v1.0.1`（以及 `v1.0.0`；含 crates.io 上对应版本的 `pakt-spec` / `pakt-crypto` / `pakt-filters` / `pakt-engine`）的安全报告。`v1.0.0` 由预览线直接转正：`ml-dsa 0.1.3` 集成未完成独立安全审查、coverage-guided / 24h fuzz 未完成、`A5-WIN-STARTUP` 未修复等已知未完成项见 [功能、风险与验证状态报告](docs/预览版功能与风险报告-v1.md)，不表述为已通过。`1.x` 线内的安全修复按维护者能力在 CHANGELOG 与本文件中披露，不构成 SLA；请仅用可丢弃数据试用并保留独立备份。
