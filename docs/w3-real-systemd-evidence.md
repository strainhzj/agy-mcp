# W3 真实 systemd 宿主 oracle 证据 (pi-review 宿主, 2026-12-08)

运行方式: `sudo env AGY_W3_REAL_SYSTEMD=1 run/w0-trial/w3/w3-oracle.test -test.run TestW3RealSystemdOracle -test.v`
日志: `run/w0-trial/EVIDENCE/w3-real-systemd.log`
载体: 生产宿主真实 systemd; 全部 fixture `agy-oracle-*` 前缀, 结束自动清理, 生产单元零触碰。
结果: **16/16 子测试 PASS** (2.28s)。

## 实测裁定 (写入实现的语义)

| # | MEASURED | 实现落地 |
|---|---|---|
| 1 | 每个单元隐式 `Conflicts=shutdown.target`, 且 shutdown.target 出现在 RequiredBy | 闭包过滤 shutdown.target/init.scope |
| 2 | 每个 service 自动 `Requires=[sysinit.target system.slice]`, 走进 sysinit 会拉入 socket 触发链 (journald 等) | 过滤 sysinit/basic/local-fs/remote-fs/network* boot targets |
| 3 | `systemctl --wait start` 对 RemainAfterExit 单元永远等待其终止 (死锁 344s 实证) | 执行器完全弃用 --wait; 全动词同步 + 稳定态轮询后分类 |
| 4 | target 默认 `OnFailureJobMode=replace-irreversibly` | 白名单: replacement/replace/replace-irreversibly/fail |
| 5 | systemd 给含转义字节的单元名加引号 (`"dev-disk-by\x2d…"`) | 属性解析逐 token 剥引号 |
| 6 | Requires/Wants 链会引入 mount/swap/device 基础设施 | 闭包过滤 .slice/.mount/.swap/.device/.scope |
| 7 | realize 后 PartOf 的反向边出现在 **target 的 ConsistsOf 属性** (holder.PartOf=[target], target.PartOf=[], target.ConsistsOf=[holder]) | 非 slice 单元的 ConsistsOf 按 PartOf 跟随处理 (入 impact 集而非拒绝) |
| 8 | `ExecStop=/bin/false` 时 systemctl stop 仍退出 0, 单元落 failed 态 | 分类按 post-job ActiveState: failed→failed |
| 9 | stop 未生效 (隐藏 Upholds= 复活等) → 单元仍 active | 分类 active→UNRESOLVED (联锁) |
| 10 | stop 非活跃单元 → no-op skip | 分类 skipped |
| 11 | OnSuccess 仅在单元**干净停机**时触发 (start 不触发) | oracle 用 stop 触发并断言 N 激活 |
| 12 | 反向属性 (RequiredBy) 对 realize 单元才可靠 | oracle 先 start 再断言拒绝; 停止 未 realize 单元为无害 skip |
| 13 | `UpheldBy/TriggeredBy` 在持有者未活跃时为空 | 停止该类 target 允许; 复活由 #9 的 UNRESOLVED 兜底 |
| 14 | StartLimitAction/JobTimeoutAction=reboot 在 show 即拒绝 (未入队) | 属性白名单拒绝, 零副作用 |

## 通过矩阵 (16 项)

(a) 受禁拒绝零入队: RequiredBy stop/restart 拒绝+要求方零触碰; Upholds/Requisite/Timer(Triggers)/StartLimit/JobTimeout 全拒绝 ✓
(b) 反向不传播: BindsTo source 侧 try-restart 对 target 零触碰 ✓; PartOf 跟随入集 ✓
(c) 允许: start/reload/stop 成功; OnSuccess 闭包 (trigger union 含 N, 停机触发后 N active) ✓; Conflicts 双向 (start K → L 停止, impact 含 L) ✓; active/exited 稳态 ✓
(d) 失败终态: ExecStart=/bin/false → failed ✓; ExecStop 失败 → failed ✓ (systemctl 退出 0 仍按单元态分类)
(e) try-restart 未活跃 → skipped ✓; (e2) 条件未满足 start → done+inactive → skipped ✓
(e3) canceled 停止特例: 确定性构造需竞态, 声明受控域不可达; 分类器 stop+active→UNRESOLVED 已有 fake 单测覆盖
(f) 未映射 result 注入: fake executor 单测覆盖 (真实 systemd 无法注入未知枚举)

## 过程修复提交 (全部由实测驱动)

- `fix(opsd): real systemd W3 oracle fixtures and default job modes`
- `test(opsd): stub domain checkers / open oracle jobs before issuing tickets / wire the real systemd executor`
- `fix(opsd): ignore implicit shutdown.target and slice edges`
- `fix(opsd): measured systemd executor and closure semantics` (--wait 弃用 + jobmode + 解析剥引号)
- `fix(opsd): filter auto boot-target chains from admission`
- `fix(opsd): measured stop classification and PartOf follow`
- `fix(opsd): filter try-restart walk and add monotonic restart evidence`

## 注意

- 这些修复在 opsd gateway 执行面; 生产 `pi-review` 的 opsd 仅承担 W1 最小核心 (账本/排空),
  且无 ops worker 触发过动作执行, 生产行为不受影响。下次维护窗口随最新二进制自然带上。
- 回滚: fixture 已自动清理; 如需复跑, 命令见文件头。
