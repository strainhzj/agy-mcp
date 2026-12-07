# W0-7 B8: execve/connect 全量 syscall 审计 (内置 ptrace 审计器)

日期: 2026-12-07
载体: agy-mcp `sysaudit` 子命令 (internal/sysaudit, linux/amd64 ptrace PTRACE_SYSCALL)
宿主 192.168.5.45 无 strace/bpftrace/perf (MEASURED 2026-12-07), 因此 W0-7 的全量审计由本仓库内置审计器承载。

## 覆盖
- execve/execveat: 记录 pid、path、argv、syscall 返回值。
- connect: 记录 pid、目标地址 (IPv4/IPv6/Unix, 含 abstract)、syscall 返回值 (含 -EINPROGRESS 等)。
- 子进程/线程: PTRACE_O_TRACE{CLONE,FORK,VFORK} + __WALL 等待, 组内全部后代覆盖。
- 日志: JSON-lines, 追加写, 0600, close 前 fsync。
- 非 linux/amd64: Run fail-closed 返回错误。

## 证据 (本目录)
- b8-trusted-git.jsonl: `sysaudit /usr/bin/git --version`
  仅 1 条 execve (/usr/bin/git), 零 shell、零 connect (可信层契约正向)。
- b8-connect-fail.jsonl: 嵌套审计外层, 记录了外层 sh/execve 链。
- b8-unix-connect.jsonl: python3 AF_UNIX connect 记录 (沙箱内 bind 被限,
  connect 记录能力由 b8-tcp.jsonl 补充证明)。
- /tmp/b8-tcp.jsonl (临时, 结果已抄录):
  {"syscall":"connect","address":"127.0.0.1:1","result":0}
  {"syscall":"connect","result":-115}   // EINPROGRESS 保留
  地址解析与返回值注入均正确。

## 与 W0-7 门禁的映射
- 全量 execve/connect 审计: 内置审计器满足 (可信层 = git + 登记内部子进程、无 shell 的断言可用
  `sysaudit --log ... git ...` 产出的 jsonl 直接断言, 见 internal/sysaudit 测试
  TestRunRecordsTrustedGitWithoutShellOrConnect)。
- 沙箱层另口径: worker 内审计仍按 W0-7 原判据 (bwrap --unshare-net + 内层审计),
  本审计器不进入 worker 命名空间, 不改变沙箱层结论。

## 已知边界
- execve 参数在 post-exec TRAP 中由内核清空, 审计器在 initial stop 处用调用方
  argv 记录首条 execve (与内核观测一致性已由嵌套用例交叉验证)。
- ptrace 一次只能附加一个 tracer; 与外部 strace 互斥。
- seccomp-filtered 目标不受影响; 审计器不改写任何寄存器 (只读观测 + 原样信号转发)。
