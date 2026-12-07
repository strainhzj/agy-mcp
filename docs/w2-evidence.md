# W2 mounts[] + live 生产实机演练证据 (pi-review, 2026-12-08)

实例: `agy-mcp-pi@pi-review`, ceiling `ops`, copy 工作区
代际: `generation-fresh-20261208-000256`, epoch `sha256:528eff42db57e48cb8e32b385c65c25e2ba0d17a871b41847af8cf86d1b12966` (挂载声明纳入 epoch 输入后轮换)
挂载: `PI_MOUNTS=docs:…/mounts/docs:ro:read-only;build:…/mounts/build:rw:workspace-write`

## 部署路径修复 (上生产前发现)

1. `fix(deploy): keep mounts-less epoch input stable` — 无挂载时 epoch 输入保持 W1 原拼写,
   否则全体既有实例被动换代 (fail-closed 拒启实证一次, 回滚完整)。
2. `fix(deploy): carry mount host trees into the outer namespace` — 内层 bind 的宿主路径
   必须同时加入外层 namespace bind, 否则内层找不到源、服务端路径校验也不可见。
3. `fix(deploy): emit valid mounts JSON array body` — MOUNT_BODY 独立构建、非空才发布;
   曾产生 `"mounts":[BEGIN{…}]` 非法 JSON (e2e 子串断言漏过, 已改为真 JSON 解析防回归)。
4. 附带实证: /tmp 满导致的门禁偶发失败 (清理 go127gate 缓存后复绿, 非代码问题)。

## 矩阵实测 (生产 MCP 实测)

| # | 场景 | 结果 |
|---|---|---|
| R1 | RO 作业 cwd=/mounts/build (rw 挂载, min_access=workspace-write) | 准入拒绝, 错误原文: `path "/mounts/build" is inside mount "build" whose min_access "workspace-write" does not admit read-only` |
| R2 | RO 作业 cwd=/mounts/docs 读哨兵 | done, result=`W2_DOCS_SENTINEL_v1` (与宿主文件逐字一致) |
| R3 | RW 作业写 /mounts/build/W2_BUILD_MARKER.txt | done; 宿主文件存在, 内容 `W2_RW_OK` |
| R4 | RW 作业写 /mounts/docs (ro-bind) | 作业 done, worker 观测 `open /mounts/docs/W2_SHOULD_FAIL.txt: read-only file system`; 宿主零泄漏 |
| 附加 | R2 (RO, LOCK_SH) 运行中并发提交 R3/R4 (RW, LOCK_EX) | 双双 `wslock_busy` 拒绝 (互斥语义正确; 修复后单独提交成功) |

manifest 生成: `"mounts":[{docs ro read-only},{build rw workspace-write}]`, 两个 unit active,
全部作业基线/终态收据完整, opsd 登记 terminal。

## 边界与剩余

- `live` 形态: server/launcher 全链路代码就绪 + 硬链接/symlink 负控测试通过; 未在生产用 live
  源跑实机 (生产保持 copy)。
- W3 真实 systemd oracle: 仍未执行 (与 W2 无依赖)。
- 回滚备份: `run/pi-review/backups/generation-fresh-20261208-000256` (及更早各代)。
