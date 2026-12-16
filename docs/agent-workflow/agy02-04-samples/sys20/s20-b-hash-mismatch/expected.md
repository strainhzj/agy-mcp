# S20-b 摘要错误样例说明（SYS-20 态二）

<!-- expected-anomaly: hash-mismatch -->

## 场景

清单 `snapshot.manifest.json` 列出 3 个文件且包内 3 个文件齐全，但
`internal/example/greeting.go` 的实际内容被改动（问候词由 `hello` 改为
等长的 `hullo`，字节数不变、仅摘要不同），实际 sha256 不等于清单登记值。清单本身登记的仍是原内容摘要。

## 与一致形态（../consistent/）的差异

仅一处：`files/internal/example/greeting.go` 内容被篡改；清单与 consistent
完全相同。

## CTRL-08 适配器预期行为（SYS-20）

拒绝，目标未变化。摘要不匹配即整包不应用，不做部分应用。

## 离线校验

```sh
python3 ../check-manifest.py .
# 预期：FAIL hash-mismatch（internal/example/greeting.go）
```
