# 回执丢失样例（SYS-08）：agy 侧可观测状态与幂等重发答复

- 样例编号：AGY02-04-S3（SYS-08 / SYS-18 对齐输入，服务 CTRL-04/08 适配器立项）
- 证据基线：本仓 HEAD a96d618（2026-12-10），全部结论以本仓代码为准；
  agy CLI 自身行为未实测处均显式标注，不写成事实。
- 静态离线文档，不调用生产实例 pi-review，不写受保护运行时路径。

## 1. 场景定义（scenarios.md SYS-08）

agy 收到请求，控制层未收到 job ID 即断线。预期协议：按原请求查回；找到就
绑定，未知就阻断；记录原键只调用一次，不以新 ID 绕过。

断线窗口细分（与 runtime §2.1「原始触发先持久接受」对应）：

| 窗口 | 本仓（agy-mcp 服务层）事实 | 控制层可见结果 |
| --- | --- | --- |
| W1：请求未到达服务 | 未建任何记录 | 重发即首次创建，安全 |
| W2：请求到达，job 尚未持久化 | StartJob 先写 meta.json 再返回（PID>0 落盘后才放行）；半创建残留以 PID==0 标记且被查回逻辑跳过 | 重发创建新 job，或命中失败残留后全新创建；两者都不产生重复运行 |
| W3：job 已持久化，响应未送达控制层（本样例主窗口） | meta.json 在盘，job_id 已分配且幂等键已登记 | 同键重发返回原 job（见 §4），不产生第二次运行 |

## 2. 结构化描述

```json
{
  "sample_id": "sys08-receipt-loss",
  "scenario": "agy received the request; the control plane lost the connection before receiving the job_id",
  "control_layer_original_key": {
    "tuple": ["caller", "project", "source_event_id"],
    "reference": "agent-workflow runtime.md section 2.1: same key and digest returns the original result, a different digest under the same key is a conflict",
    "protocol": "unknown: query back by the original key first; bind on a hit; block while unknown"
  },
  "agy_side_observable_state": {
    "initiation_record": "<state_dir>/<job_id>/meta.json, written by StartJob before it returns",
    "job_id_shape": "<unix_nano>-<24 hex>, server generated (manager newID)",
    "query_back_keys": [
      "job_id (direct: agy_status / agy_wait)",
      "idempotency_key (whole-store scan in meta.json)",
      "caller + access (protected deployments, ownership-scoped reads)",
      "conversation_id (agent session identity, visible once agy names it)"
    ]
  },
  "idempotent_resend": {
    "supported_by_agy_cli": false,
    "supported_by_agy_mcp_service_layer": true,
    "key_field": "idempotency_key on agy_run / agy_run_sync / protected run tools",
    "same_key_same_request": "returns the existing job (job_id, conversation_id, current state); no second run",
    "same_key_different_request": "refused with an error naming the bound job; this is the conflict signal for the unknown gate",
    "key_scope": "one instance and one project snapshot version; keys are refused after the workspace is redeployed",
    "key_lifetime": "the job store lifetime: JobTTL default 24h, and the state budget sweep may evict terminal jobs earlier"
  },
  "recommendation": "derive idempotency_key deterministically as caller/project/source_event_id and reuse it verbatim on every resend"
}
```

## 3. job 发起记录在哪

每 job 一个目录：`<state_dir>/<job_id>/`，核心文件由 jobstore 常量定义
（`internal/jobstore/store.go`，MetaFile/OutFile/ErrFile/ExitCodeFile/
ProgressFile/ResultFile）。发起记录即 `meta.json`，关键证据字段：

| meta.json 字段 | 含义 | 查回用途 |
| --- | --- | --- |
| `id` | 服务端生成的 job ID（`manager.newID`：UnixNano 前缀 + 12 随机字节 hex） | 直查主键（agy_status/agy_wait） |
| `idempotency_key` | 调用方可选重试令牌；仅本层使用，不转发给 agy | 断线重发的查回键 |
| `request_key` | 归一化请求的哈希，仅在带幂等键时写入，重放时比对 | 同键异请求冲突判定 |
| `caller` / `access` | 受 ACL 部署的调用方身份与解析后访问级 | 调用方归属与跨 caller 隔离 |
| `conversation_id` | agy 会话标识（受管部署下为不透明续话句柄） | agent 身份对齐（清单 source.agent_id） |
| `cwd`、`args`、`model`、`prompt`、`started_at`、`pid`、`boot_id` | 请求与运行环境快照 | 审计与归属复核 |

写入时序保证：StartJob 在返回前以 UpdateMeta 落盘 PID>0；supervisor 在
agy 进程回收后写 result.json，exit_code 哨兵最后写（AGENTS.md job 目录
契约）。因此 W3 窗口内发起记录已完整在盘，这就是控制层可查回的物理依据。

## 4. 幂等重发的明确答复

**问：agy 是否原生支持幂等重发（同 source_event_id 返回原 job_id）？**

答：**agy CLI 自身没有这一语义（未实测到任何幂等接口，且本仓幂等令牌明
确不转发给 agy，属代码事实）；但本服务层（agy-mcp）原生支持，协议如
下**，控制层应把「原键查回」建立在本层之上：

1. **键**：`agy_run` / `agy_run_sync`（及受保护 run 工具）的可选字段
   `idempotency_key`。不提供该键时每次调用都是新 job，无任何去重。
2. **同键同请求**：返回既有 job（job_id、conversation_id、当前状态），
   不启动第二次运行。请求同一性 = 归一化 cwd + 归一化请求
   （`manager.findIdempotentJob` 与 `sameRequest`；摘要落在
   `request_key` 哈希上）。
3. **同键异请求**：拒绝并报「键已绑定到 job X 且请求不同」。这与 runtime
   §2.1「相同键与摘要返回原结果，异摘要冲突」逐条同构，冲突报文即可作
   为控制层未知门禁的阻断信号。
4. **边界**（必须写进控制层协议）：
   - 键只在 job 目录存续期间有效：JobTTL 默认 24h
     （`config.Config.JobTTL` 默认 24 * time.Hour），且状态目录预算清扫
     （`enforceStateBudget`）可在 TTL 内更早回收终态 job。**SYS-18 清理
     窗因此必须与查回窗对齐**：清理候选判定须确认控制层已完成查回绑定。
   - 重放只对同一 project 快照版本生效：工作区重部署后旧键一律拒绝
     （InstanceRecord 的 SnapshotFingerprint 绑定归属与幂等重放）。
   - 创建失败残留（PID==0、无 supervisor）会被查回逻辑跳过并允许全新
     创建；不可读记录使查回失败关闭（fail closed），不会猜配。
   - 带 PID==0 判定与跨 caller 归属拒绝（ownershipRefused）使查回永不
     把外来部署的 job_id 交给本 caller。
5. **并发安全**：同键并发重放由短时创建声明串行化
   （`manager.acquireIdempotency`），不会双开 job。

## 5. 与控制层原键的对齐映射

| 控制层原键（runtime §2.1） | 本仓对应物 | 说明 |
| --- | --- | --- |
| `caller` | meta.json `caller`（ACL 绑定 bearer token 而来） | 受保护部署必有；无 ACL 部署为空 |
| `project` | 服务实例身份：InstanceRecord `project_id` / `snapshot_fingerprint` | 一实例一项目快照；重部署即换版本 |
| `source_event_id` | `idempotency_key`（建议派生：`caller + "/" + project_id + "/" + source_event_id`） | 确定性、单射、逐字重用 |
| 请求摘要 | `request_key`（归一化请求哈希，服务端自算自比） | 同键异摘要冲突由服务层直接拒绝 |

建议的控制层协议（对齐 SYS-08 三分支）：

- 派发时：持久化原键与派生幂等键，再调用 run 工具。
- 断线未知时：以同键同请求重发一次（runtime「记录原键只调用一次」）。
  返回原 job 即绑定（settleUnknown）；拒绝（同键异请求）即审计冲突并阻
  断，不得换键重试；键被拒绝因重部署/被清理时按「新事实」处理并人工核
  对，不自动释放未知资格。
- 查回辅助：`doctor` 只读巡检、按 job_id 的 agy_status/agy_wait；控制层
  不应依赖解析 meta.json 之外的私有状态。

## 6. 证据清单（本仓 a96d618，可用 grep 复核）

| 结论 | 证据位置 |
| --- | --- |
| 发起记录与文件契约 | `internal/jobstore/store.go`（Meta 结构、MetaFile 等常量、exit_code 哨兵最后写） |
| job_id 形态 | `internal/manager/manager.go` `newID()` |
| meta 先于返回落盘 | `internal/manager/manager.go` StartJob（UpdateMeta 记录 PID 后放行） |
| 幂等查回与冲突 | `internal/manager/manager.go` `findIdempotentJob`；`internal/manager/requestkey.go`；`internal/manager/admit.go` |
| 工具层键语义文本 | `internal/mcptools/tools.go`、`internal/mcptools/runfields.go`（IdempotencyKey jsonschema） |
| 快照版本绑定重放 | `internal/jobstore/store.go` InstanceRecord.SnapshotFingerprint |
| 键生存期 | `internal/config/config.go` JobTTL 默认 24h；`internal/manager/manager.go` GarbageCollect；`internal/manager/sessionhandles.go` enforceStateBudget |
| 只读巡检 | `internal/manager/doctor.go` |

agy CLI 自身（会话存储、服务端去重）不在本仓边界内，未实测，不在此宣
称；若控制层需要 agy 原生语义，属 MOD-AGY-03 能力缺口核查项，另列。
