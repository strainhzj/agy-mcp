# S20-c 基线不符样例说明（SYS-20 态三）

<!-- expected-anomaly: baseline-mismatch -->

## 场景

清单 `snapshot.manifest.json` 的 `baseline_head` 为
`3fa0c1e29b7d54a618f0e5c2a7b9d8416f03c2ea`，但目标 worktree 已前进到
`9d4b77e0a1c3f5628b0d9e4f7a2c6b8d1e3f5a70`（离线夹具用
`simulated-worktree-head.txt` 模拟该实际 HEAD；生产中由适配器对目标
worktree 权威回读取得）。清单与包内容本身自洽，异常只存在于清单与目标
工作区之间。

## 与一致形态（../consistent/）的差异

仅一处：`simulated-worktree-head.txt` 与 `baseline_head` 不同。清单、包
内容与 consistent 完全相同。

## CTRL-08 适配器预期行为（SYS-20 + SYS-14）

拒绝。基线不符即冲突：保留现场，禁止自动覆盖（SYS-14：另一个候选即使
无文本冲突也不能复用旧授权，冲突交回控制层人工裁决）。失败中断后核对
工作区，禁止盲重放。

## 离线校验

```sh
python3 ../check-manifest.py . --worktree-head-file simulated-worktree-head.txt
# 预期：FAIL baseline-mismatch
```
