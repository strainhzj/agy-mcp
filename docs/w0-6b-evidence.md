# W0-6b: 持久 runner 内 kill manager (生产 pi-review, W1 载体)

日期: 2026-12-07 (UTC 12:36-12:38)
注入: `sudo kill -9 <manager pid>` (agy-mcp -http 127.0.0.8:8765 主进程)
前置: 在途 RW 作业 1796646977355030273-eba30f65e87c2a27654b9531 (sleep 240, state=running, 22s)

## 观测 (kill +8s)
- MCP_ALIVE: systemd Restart= 拉起新 manager, 新 manager initialize 成功。
- agy_status(在途作业): state=failed, failure_reason=interrupted。
  - 恢复扫描判定 supervisor 已死且无终态 payload → interrupted (契约字段正确)。
  - audit.json 存在, phases 含 terminal_captured (补写审计), terminal/receipt.json 存在。
  - exit_code 哨兵仍 absent (W0-6a-1 同语义; 管理面恢复与哨兵写入为两阶段)。

## 结论
- PASS: 锁/工作区未旁路——job 域随 supervisor 死亡被清点, 新 manager 未继承任何
  在途作业的锁, 后续作业在新代正常创建 (恢复后 MCP_ALIVE)。
- FAIL 判据 (锁旁路/crash-loop) 均未出现; unit active, 无重启风暴。

## W0-6b-2: 存活 detached supervisor 重跑 launcher (宿主复验)

日期: 2026-12-07 (UTC ~12:40)
入口: 以 piagent 直接重跑 `launch-pi.sh` (继承生产 pi.env)。
观测:
- 立即退出: `another launcher or supervisor already owns .../control` (实例锁 fail-closed)。
- bwrap.log 无新增 probe 调用; stage/bin/agy-mcp mtime 20:37 未变 (零 staging 变更)。
- 生产 unit/opsd 均 active; 重跑后 RO 作业 `B2_STAGE_INTACT_OK` state=done。
结论: PASS——probe 零次、旧 stage 保全、旧实例服务连续。

## W0-6b-3: cgroup 域空检查 (宿主复验)

jobs/ 域当前无残留 job 子组 (清点为空, populated 判据不触发)。
非空域拒绝路径由 `TestLauncherRefusesPopulatedCgroupBeforeStaging` 以真实 cgroup.events
fixture 覆盖 (populated 1 → 拒绝且旧 stage 零变更); populated 0 正向由生产多次重启承载。
结论: PASS (宿主空域 + 注入 fixture 非空域两向覆盖)。
