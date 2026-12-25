# PaktLZ：PZL1 兼容重构执行指南 v1

## 目标与边界

先用同输入、同切分和逐字段账本确认体积差在哪里，再用可独立撤回的 Encoder-only 改动来压缩 HC 的帧体。评估 PZL2 是否值得立项，不在本轮设计或注册新位流，也不改写旧位流。

- PZL1 的 magic、字段顺序、四路 rANS 序列化、解码器、冻结错误码及 `vectors/v0`–`v9` 不变。只允许 HC 为现有字段选用已定义的表示。FAST `0x01` 字节必须原样保留，HC `0x02` 仍显式选择；普通 CLI 默认 FAST、库默认 STORE、BALANCED 默认 XZ、`--compete` 及未指定 codec 时的内部 STORE 基线均不变。
- 保持 24 MiB 单砖本地上限、96 MiB 并行读取窗口、PZL1 固定 1024 KiB 解码工作区。保留 AEAD、Merkle、FEC parity MAC、签名、extent、内容哈希与预算检查。编码临时空间、解码预算和进程峰值分别报告。
- 只用主工作区和已有离线依赖。保留已有未提交改动和旧验收目录；本轮报告放在 `target/acceptance/pzl1-compat-v1/`。重跑时使用新目录，不覆盖历史样本。

## 1. 锁定基线，先对账再归因

1. 小语料使用 `docs/bench-results/m2/corpus-manifest.json` 的 55 个文件；主语料使用 `target/acceptance/paktlz-main-20261225-01/default-10gib-win/` 的 743 个文件。逐文件核对长度和 SHA-256，不重造数据。主语料总量 10,737,745,920 B；冻结路径/大小/哈希摘要 `77abad6f14fa02725fcf1cb5ebe0d080412f57196af3ab43be7a2b6e668487d8`。
2. 用现有生产 codec API 分别跑 HC 4 MiB、XZ 4 MiB 和 XZ 8 MiB，逐文件切分，短尾帧保留，不跨文件。两臂 XZ 均指定 8 MiB 的 `max_frame_raw`，保持请求字典策略、preset 和检查类型不变；生产预算可能触发内部回退，尤其不能把随机类别的差值全算作帧重置。纯帧对照不使用过滤器或外部字典。XZ 4/8 MiB 对照只做体积分解时，不报告速度。
3. 账本按帧记录 PZL1 流头、块头、字面量表、字面量 rANS 流、序列三张表、序列各 rANS 流、extra 字节（含末字节填充）；同时记录块、匹配、字面量和模型计数。每帧分项总和必须等于帧体长度，每帧必须实际解码并还原输入。XZ 作为黑盒只记帧体、帧数和分类；不推测其内部熵开销。
4. 按 `bin`、`json`、`logs`、`probe`、`random`、`zeros` 对比：`HC4 − XZ8 = (HC4 − XZ4) + (XZ4 − XZ8)`。后者是 XZ 自身的切分对照，不是 PZL1 放大窗口的收益预测。旧整档与帧体以外的差额另计，不和纯帧结果混用。

## 2. 兼容实现与筛选

- 保留匹配器与 FAST 模型选择；将 HC 的字面量选择与 PZL1 块序列化分开。短流指少于 1,024 个字面量；只对至多 16 个活动上下文尝试现有稀疏阶 1 表。空流和单字面量使用专门路径。按完整「表＋rANS 流」计费，只有实际大小严格更小（或已小于原表示的大小下界）才采用；平局、宽上下文和长流保留原策略。限制编码端临时空间，不扩大解码预算。
- 用同一串匹配做字节消融，逐帧核对序列本体、extra 和帧数不变。覆盖空/单字面量、阈值边界、高基数退回、长流不变、同输入确定性、字典重叠和跨块 rep。先用小语料与主语料代表样本验证，再接受全量跑分。
- 只有在账本显示压缩不足来自匹配或额外位、且有能单独验证的假设时，才试第二臂：有预算的 rep/长度/距离定价。不得借机放宽搜索、加大帧或改格式。若候选体积无收益、分类回退或纯编解码可重复地回退，先定位；不能消除就不保留该臂。

## 3. 验收与结论

| 口径 | 做法与判定 |
| --- | --- |
| 帧体 | 基线与候选用同一锁定输入计划；比较每帧和分类，不允许仅模型变更导致体积回退。保留分项、帧数和输出摘要。 |
| 纯编解码 | 单线程，每帧一次预热后五次，计时只含 codec 调用；保留各次原始累计纳秒与中位 MB/s。A/B 顺序轮换；候选相对上一版 HC 的编码和解码吞吐均不得低于 0.95×。只做体积对账的 XZ 切分试验不参与此项。 |
| CLI 整档 | `pack`、`verify`、`extract` 分开；在固定语料上对照既有整档，固定输入/选项，记录体积、墙钟和可采集的进程峰值。验证旧读端能读新 HC；提取内容逐文件核对，不从墙钟反猜 codec、I/O 或同步成本。 |
| 格式兼容 | `cargo fmt --all -- --check`、严格 Clippy、工作区测试、release 构建、FAST 字节 oracle、Rust/Python `v0`–`v9`，加固定元数据的 CLI 行为验证。冻结向量只读。 |
| 竞争门槛 | 锁定 XZ 整档 277,480,607 B。候选主语料最多 274,705,800 B（至少小约 1%），同批单线程纯解码中位吞吐至少 1.05×，固定小语料方向一致。达不到就分别报告未过哪些线；兼容优化的局部收益不等于可以替换 XZ。 |

PZL2 的立项依据是同切分后仍有可解释且足够的缺口。固定表计费给出收回字节数的上界，不是 PZL2 的实测收益；归档对齐、填充及非帧体部分必须另验。本轮不切换默认档，即使通过竞争门槛也不自动切换。

## 4. 实测结果与结论

主语料锁定为 743 个文件、10,737,745,920 B，清单摘要为 `77abad6f14fa02725fcf1cb5ebe0d080412f57196af3ab43be7a2b6e668487d8`。帧体对账使用同一 4 MiB 切分，共 2,565 帧：

| 测量项 | 基线 | 候选 | 结果 |
| --- | ---: | ---: | --- |
| HC 帧体总字节 | 282,057,427 | 281,895,507 | 省 161,920 B（0.0574%）；320 帧采用不同字面量模型，候选没有帧增长，其他序列与 extra 不变 |
| 同切分帧体 | XZ4：277,778,656 | HC：281,895,507 | HC 比 XZ4 多 4,116,851 B（1.4821%） |
| 整档 vs 历史 HC | 285,951,135 | 285,951,135 | 实测整档未缩小；两者的 4 KiB 对齐设置及砖目录摘要一致 |
| 整档 vs 锁定 XZ | 277,480,607 | 285,951,135 | 候选大 8,470,528 B（3.0527%）；竞争上限 274,705,800 B，超出 11,245,335 B，体积门槛未通过 |

320 个变化帧全部来自 `zeros`：每帧字面量表由 512 B 降为 6 B，字面量 rANS 流不变。其他五类字节数不变。历史整档数据来自 `target/acceptance/paktlz-hc-v2/results-v2/main.json` 的 `archives.candidate` 和 `archives.xz`；其中历史 HC 的 `archive_decode.candidate.framed_sha256` 与本轮 HC 基线帧体摘要一致。161,920 B 是帧体收益，不能算作整档收益。

主语料同进程纯编解码每帧预热一次、计时五次并交替 AB/BA，两臂用同一 PZL1 解码器。编码中位吞吐从 312.951 MB/s 到 314.819 MB/s，候选/旧 HC 为 1.0060×；解码从 3,887.404 MB/s 到 3,846.974 MB/s，比率为 0.9896×，两项均通过主语料的 0.95× 回退线。`main-paired-r1.json` 保留五次累计纳秒。本轮未做同批 HC/XZ 纯解码计时，故 **1.05× XZ 竞争线未验收**；不能用 0.9896× 或历史异批数据判定它。

小语料两轮都省 404 B（55 个文件、55 帧），但时序方向不一致：第一轮编码/解码比率为 1.0053/1.0226；修正配对探针后的第二轮为 0.9878/0.9064，第二轮解码低于 0.95 回退线。因此小语料只能作为波动记录，不能作为稳定通过证据，也不满足竞争门槛要求的方向一致。

验收阶段 CLI 曾用 `--plaintext --codec paktlz-hc` 打包，新旧读端均完整 `verify`。当前 CLI 已从 `pack` 和 `bench` 的帮助与参数入口隐藏 HC，内部编码器、0x02 解码和已有归档读取测试保留。旧读端全量 `extract` 后，743 个文件逐文件大小与 SHA-256 均匹配锁定语料，合计 10,737,745,920 B；临时全量提取目录已清理。以下为单次 CLI 墙钟和峰值工作集，不是纯 codec 吞吐，也不用于判定新旧 reader 的性能差异。

| CLI 工序 | 读写端 | 墙钟（s） | 峰值工作集（KiB） |
| --- | --- | ---: | ---: |
| `pack` | 当前 CLI | 59.648 | 65,904 |
| `verify` | 当前 CLI | 8.211 | 13,772 |
| `verify` | 旧 CLI | 8.341 | 13,708 |
| `extract`（全量） | 旧 CLI | 28.691 | 14,024 |

格式和工作区门禁通过：格式检查、严格 Clippy、全工作区测试、release 构建、FAST 字节 oracle，以及 Rust 和 Python 的 `v0`–`v9` 检查；冻结向量未改。保留这项 HC 局部优化：逐帧不增长，主语料吞吐未触发回退线，旧读端可完整读出新归档。**不切换默认档，不引入 PZL2。**

### 未完成与不稳定项

- 主语料的 XZ 8 MiB 切分臂到达 3,600 秒任务上限后超时。`main-xz8.tsv` 是部分账本，空的 `main-xz8.json` 已清理，`XZ4 − XZ8` 未验收。不用部分账本或历史 XZ 整档替代这项同语料切分对照。
- `main-candidate.json` 是旧探针接口误调用留下的空文件，已清理。有效主语料候选摘要是 `main-candidate-r1.json`，复核或引用时使用该文件。

## 5. 执行命令与证据位置

以下是本轮实际成功执行的入口。验收脚本和探针报告使用排他创建；已有 r1 路径不能原地重跑。复跑时复制/改用新 r2 目录和新报告文件名，并保持同一锁定清单与切分。

主语料配对探针先显式启用锁定的基线快照，再执行纯编解码及汇总：

```powershell
cargo rustc --locked --offline --release -p pakt-engine --example pzl1_pair -- --cfg pzl1_pair_snapshot

& 'target/acceptance/pzl1-compat-v1/pzl1-pair-r2.exe' `
  'target/acceptance/pzl1-compat-v1/main.plan.tsv' `
  'target/acceptance/pzl1-compat-v1/main-paired-r1-encode.jsonl'

python -B tools/pzl1_probe.py paired `
  'target/acceptance/pzl1-compat-v1/main-paired-r1-encode.jsonl' `
  'target/acceptance/pzl1-compat-v1/main-paired-r1.json' `
  --base-ledger 'target/acceptance/pzl1-compat-v1/main-base.tsv' `
  --base-size 'target/acceptance/pzl1-compat-v1/main-base.json' `
  --candidate-ledger 'target/acceptance/pzl1-compat-v1/main-candidate-r1.tsv' `
  --candidate-size 'target/acceptance/pzl1-compat-v1/main-candidate-r1.json'
```

主语料整档 CLI 和旧读端全量提取对账：

```powershell
& '.venv/Scripts/python.exe' -B 'target/acceptance/pzl1-compat-v1/cli-main-r1.py'
& '.venv/Scripts/python.exe' -B 'target/acceptance/pzl1-compat-v1/cli-extract-check-r1.py'
```

严格门禁：

```powershell
cargo fmt --all -- --check
cargo clippy --locked --offline --workspace --all-targets -- -D warnings
cargo test --locked --offline --workspace
cargo test --release --locked --offline -p pakt-engine --test paktlz_fast_oracle -- --nocapture
cargo build --release --locked --offline -p pakt-cli -p pakt-conformance --bin pakt --bin pakt-vectors

for ($i = 0; $i -lt 10; $i++) {
  & 'target/release/pakt-vectors.exe' check "vectors/v$i"
}
$vector_verifiers = @(
  'tools/verify_vectors.py',
  'tools/verify_vectors_v1.py',
  'tools/verify_vectors_v2.py',
  'tools/verify_vectors_v3.py',
  'tools/verify_vectors_v4.py',
  'tools/verify_vectors_v5.py',
  'tools/verify_vectors_v6.py',
  'tools/verify_vectors_v7.py',
  'tools/verify_vectors_v8.py',
  'tools/verify_vectors_v9.py'
)
for ($i = 0; $i -lt 10; $i++) {
  & '.venv/Scripts/python.exe' -B $vector_verifiers[$i] "vectors/v$i"
}
```

关键产物均在 `target/acceptance/pzl1-compat-v1/`：逐帧对照与分类为 `main-compare-r1.json`、`main-decomp-xz4-r1.json`；纯编解码原始样本与汇总为 `main-paired-r1-encode.jsonl`、`main-paired-r1.json`；整档与全量提取报告为 `cli-main-r1/report.json`、`cli-extract-check-r1/report.json`；门禁日志在 `gates-r4/`，Python 向量日志在 `python-vectors-r1/`。主语料候选归档保存在 `cli-main-r1/main-hc.pakt`。

