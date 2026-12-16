# S20-d 路径越界样例说明（SYS-20 态四）

<!-- expected-anomaly: path-outside-allowed -->

## 场景

清单 `snapshot.manifest.json` 的 `allowed_paths` 只覆盖 `internal/example/`
与 `docs/notes/`，但 `files` 额外登记了 `cmd/agreet/main.go`（越界路径），
且该文件随包交付、摘要自洽。异常不在完整性而在允许范围。

## 与一致形态（../consistent/）的差异

清单多登记一个越界文件 `cmd/agreet/main.go`，包内多一个对应文件；
`allowed_paths` 与 consistent 相同。

## CTRL-08 适配器预期行为（SYS-20）

拒绝。清单含 allowed_paths 外路径即整包不应用，即使其余文件全部合法；
不做裁剪后部分应用（部分发布不应用）。

## 离线校验

```sh
python3 ../check-manifest.py .
# 预期：FAIL path-outside-allowed（cmd/agreet/main.go）
```
