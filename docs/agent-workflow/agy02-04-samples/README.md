# AGY-02/04 首项样例：离线快照清单、SYS-20 异常组与回执丢失（指向 CTRL-04/08）

- 交付日期：2026-12-17 ｜ 证据基线：本仓 HEAD a96d618 ｜ 性质：静态离线样例
- 边界（v0.6-delta.md 回执已确认）：不调用 agy 生产实例 pi-review，零写入
  受保护运行时路径；仅 docs/ 下新增文件。
- 上游契约：agent-workflow docs/contracts.md 服务协作表「交付与应用」行
  （请求 = 来源、工作区、基线/预期 HEAD、文件允许范围、包版本与摘要；
  回执 = 已验证清单、应用前后版本与变更路径；部分发布或不一致不应用；
  应用和传输是两个不同回执）；验收锚 SYS-20 四态与 SYS-08/18。

## 1. 文件清单

| 路径 | 内容 |
| --- | --- |
| `README.md` | 本说明：字段对齐表、取舍说明、使用方法 |
| `check-manifest.py` | 清单自洽性离线校验器（只读，含 `--selftest` 夹具自测） |
| `consistent/snapshot.manifest.json` | 组 1：正常交付形态清单 |
| `consistent/files/testdata/...` | 组 1：与清单逐项对应的随包文件（小型虚构补丁内容，存于 testdata 避免被 Go 工具链当作本仓包） |
| `consistent/simulated-worktree-head.txt` | 组 1：模拟目标 worktree HEAD（= baseline_head，供基线核验重放） |
| `sys20/s20-a-missing-file/` | 组 2 态一：清单缺文件（清单列 3 文件，包内少 1） |
| `sys20/s20-b-hash-mismatch/` | 组 2 态二：摘要错误（等长篡改，sha256 不匹配） |
| `sys20/s20-c-baseline-mismatch/` | 组 2 态三：基线不符（模拟 worktree HEAD 前进） |
| `sys20/s20-d-path-outside-allowed/` | 组 2 态四：路径越界（清单含 allowed_paths 外路径） |
| `sys20/*/expected.md` | 各态说明：场景、与一致形态差异、CTRL-08 预期行为、校验命令 |
| `receipt-loss.md` | 组 3：SYS-08 回执丢失样例（agy 侧可观测状态、幂等重发答复、原键对齐） |

## 2. 快照清单字段对齐表（contracts「交付与应用」请求列）

| contracts 请求列 | 清单字段 | 对齐说明与取舍 |
| --- | --- | --- |
| 来源 | `source.agy_job_id` | 本仓 manager `newID()` 实际形态（UnixNano-24hex）；样例为合成值。取该形态使 CTRL-04 关联（ExternalJob 联合身份 execution_seq+job_id）可直接落键 |
| 来源（agent 身份） | `source.agent_id` | 对应本仓 `conversation_id`（受管部署下为 agy 下发的不透明续话句柄）。contracts 原行未细分 agent 身份，此为落地补充，非偏离 |
| 工作区 | `worktree` | 用逻辑标识（样例 `wt-ef41`），不用物理路径；生产由控制层 PWEB-05 两层绑定解析到具体 worktree。避免清单携带路径，符合「不整目录盲拷」边界 |
| 基线/预期 HEAD | `baseline_head` | 40 位小写十六进制，语义 = 应用时目标 worktree 必须处于的 HEAD；S20-c 提供反例。合成值，不指向真实提交 |
| 文件允许范围 | `allowed_paths` | 采用目录前缀规则（见 §3），未用通配或否定表达式。contracts 原行允许「闭集列表或前缀规则」，本样例取前缀规则并固定表达方式 |
| 包版本与摘要 | `package_version`、`files[].sha256`、`files[].size` | 版本用语义版本字符串；摘要为 SHA-256（64 位小写 hex），size 为字节数。逐文件摘要而非整包摘要，使 CTRL-08 可逐项定位失败并满足「部分发布不应用」 |
| （交付回执侧） | `files[].path` | 相对目标 worktree 根的 POSIX 相对路径；校验器强制拒绝绝对路径、`..`、反斜杠 |

取舍汇总（总控对齐用）：

1. 未新增契约外字段（无 `manifest_version`、时间戳、备注等）；保持清单与
   contracts 行同构，字段演进走契约变更流程。
2. `allowed_paths` 固定为「以 `/` 结尾的目录前缀」单一表达法；无通配符、
   无否定、无精确文件条目的混合语法（校验器同时接受精确条目以便未来闭集
   场景，但样例全部用前缀）。
3. `source` 拆为 `agy_job_id` 与 `agent_id` 两键，均来自本仓可观测事实
   （job_id、conversation_id），是 contracts「来源」的落地细化。
4. `worktree` 为逻辑标识；物理路径与写边界由控制层持有，清单不承载。
5. 清单本身不携带整包摘要字段；包级完整性由「逐项核验 + 全列齐」达成。
   若总控裁定需要包级摘要，建议走契约变更，不在本样例内私加。
6. 夹具内容物理上存于 `files/testdata/` 之下（Go 工具链忽略 testdata，
   夹具 .go 文件因此不进入本仓包图，`go list ./docs/...` 匹配零包，
   全仓构建不受影响）；清单 `files[].path` 语义不变，仍为相对目标
   worktree 根的路径，校验器按该根解析。

## 3. allowed_paths 表达方式（本样例固定）

- 条目为相对 worktree 根的目录前缀，以 `/` 结尾，如 `internal/example/`。
- 匹配规则：目标路径以条目开头即在内；否则越界。
- 路径本身必须是干净的 POSIX 相对路径（无前导 `/`、无 `..` 段、无 `\`）。

## 4. SYS-20 四态与预期（CTRL-08 适配器行为）

| 编号 | 目录 | 触发异常 | 预期 |
| --- | --- | --- | --- |
| S20-a | `sys20/s20-a-missing-file/` | 清单列 3 文件，包内缺 `docs/notes/greeting-notes.md` | 应用前拒绝，目标未变化 |
| S20-b | `sys20/s20-b-hash-mismatch/` | `greeting.go` 实际 sha256 不等于清单（等长篡改 hello→hullo） | 拒绝，目标未变化 |
| S20-c | `sys20/s20-c-baseline-mismatch/` | `baseline_head` 不等于模拟 worktree HEAD | 拒绝；SYS-14 冲突保留现场，禁止自动覆盖，失败中断后核对工作区，禁止盲重放 |
| S20-d | `sys20/s20-d-path-outside-allowed/` | 清单含 `cmd/agreet/main.go`，在 `allowed_paths` 外 | 拒绝；不裁剪、不部分应用 |

## 5. 使用方法与自校验

```sh
# 全组夹具自测（5 个样例目录对照各自预期，应输出 all match）
python3 check-manifest.py --selftest .

# 单目录核验（S20-c 需给模拟 HEAD 文件以触发基线核验）
python3 check-manifest.py consistent --worktree-head-file consistent/simulated-worktree-head.txt
python3 check-manifest.py sys20/s20-c-baseline-mismatch --worktree-head-file sys20/s20-c-baseline-mismatch/simulated-worktree-head.txt
```

校验器覆盖的检查：manifest 形状、baseline_head/摘要十六进制形状、路径形
状、allowed_paths 前缀匹配、逐项存在性（S20-a）、逐项 sha256/size
（S20-b）、包内未列文件（反向完整性）、基线比对（S20-c）。退出码 0 = 无
异常；1 = 检出异常（整包不得应用）。每个异常都以编号命名（如
`path-outside-allowed`），便于 CTRL-08 实现直接对表。

## 6. 回执丢失样例（SYS-08）

见 `receipt-loss.md`。核心答复摘要：**agy CLI 自身不提供幂等重发语义；
本服务层（agy-mcp）原生支持**：run 工具的 `idempotency_key` 同键同请求返
回原 job，同键异请求拒绝（与 runtime §2.1「同键同摘要返回原结果，异摘要
冲突」同构）；键生存期 = job 存储存续期（JobTTL 默认 24h，状态预算清扫可
提前回收）；重放绑定项目快照版本，重部署后旧键拒绝。控制层原键
`(caller, project, source_event_id)` 的映射与建议协议见该文 §5。
