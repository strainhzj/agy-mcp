# W2 live 形态生产实机演练证据 (pi-review 宿主, 2026-12-08)

运行方式: 生产实例临时切换 `PI_WORKSPACE_KIND=live`，代际事务承载切换与回退，
演练后已恢复 copy+ops 基线（`W1_VALIDATION_PASS` 全绿）。
live 源: `run/pi-review/live-src`（专用真实 git 树 fixture——不用受保护源仓库，
维持"源仓库不得被 worker 写入"契约；含 `.agents`、干净 `.git/config`、0 symlink、0 硬链接）。

## 代际链

| 步骤 | 模式 | epoch | 结果 |
|---|---|---|---|
| B | downgrade-to-readonly (live+RO 正向启动, 设计验收项) | `861e7b34…` | PASS |
| D | fresh-state (恢复 ops → live+RW) | `f01935f7…` | PASS |
| F | fresh-state (切回 copy + workspace-src) | `36f18f81…` | PASS, 回归全绿 |

instance-id 全程 `63c6d700…` 不变；每次切换备份齐备
（`backups/generation-downgrade-20261208-152817`、`generation-fresh-20261208-153224`、`-153754`）。

## live+RO 实测 (manifest `workspace_kind:live`)

- RO 作业读 live 树哨兵：`LIVE_SENTINEL_v1` 逐字一致。
- RO 作业写 live 树：`read-only file system`（内核级保护真实树），宿主树零泄漏。
- opsd inactive（RO 降级预期）。

## live+RW 实测

- RW 作业写入 `/workspace/LIVE_RW_MARKER.txt`（内容 `LIVE_RW_OK`）→ **真实树落盘**
  （非 copy），worker 内 `git status` 显示 untracked marker，宿主侧一致。
- RW 作业写 `.git/config` → `read-only file system`（恒 RO 挂点），`.git/config` 内容零污染。
- live 树上 mounts（docs ro / build rw）继续生效（与 W2 挂载矩阵同套机制）。

## 边界与备注

- live 形态下 worker 写入直接作用于所服务真实目录——RESIDUAL-RISK 按设计单列；
  本演练用专用 fixture 树承载，未 endanger 受保护源仓库。
- 生产恢复后默认形态保持 copy（设计推荐默认）；live 仅为可选部署形态。
- `snapshot_fingerprint` 在 live 代随源目录变化（`6012cbc…`），属 launcher 对所服务树的
  指纹重算，与部署记录一致，非漂移。
