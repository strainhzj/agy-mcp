# S20-a 缺文件样例说明（SYS-20 态一）

<!-- expected-anomaly: missing-file -->

## 场景

清单 `snapshot.manifest.json` 列出 3 个文件，但交付包内只随附 2 个：
`docs/notes/greeting-notes.md` 在清单中登记，包内缺失。

## 与一致形态（../consistent/）的差异

仅一处：`files/testdata/docs/notes/greeting-notes.md` 未随包交付。清单内容与
consistent 完全相同（同一 baseline_head、同一摘要表）。

## CTRL-08 适配器预期行为（SYS-20）

应用前拒绝，目标未变化。核验顺序上完整性检查（清单逐项对包）先于落盘，
因此 worktree 不产生任何写入。

## 离线校验

```sh
python3 ../check-manifest.py .
# 预期：FAIL missing-file（docs/notes/greeting-notes.md listed but absent）
```
