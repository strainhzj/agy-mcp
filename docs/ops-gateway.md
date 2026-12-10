# W3 operations gateway

`agy-mcp opsd` is the W3 operations gateway. It is a separate Unix-socket service, not a general command runner.

## Capability gate

The gateway accepts only `access_ceiling: ops` from the deployment wiring. A read-only or workspace-write instance does not construct `opsd`, and the configuration resolver refuses an `AGY_MCP_OPSD_SOCKET` value for either ceiling. The gateway accepts absolute Unix filesystem paths for its control socket and per-job sockets. There is no TCP listener or shell command endpoint.

The control socket registers jobs, starts terminal drain, reconciles unresolved actions, and retires an instance. Each open job receives a separate socket. A request must carry a valid HMAC ticket containing the same instance id and job id as the socket. Tickets are one-use and expire no later than 24 hours.

## WAL and lifecycle

The ledger is an append-only, fsynced JSONL hash chain. Ticket issuance persists the monotonic `ops-issued` state before returning a ticket. A job moves through `OPEN`, `CLOSING`, and `TERMINAL`; `CLOSING` is durable before admission closes. A prepared action must be confirmed, cancelled, or marked unresolved. Recovery converts a prepared action without a terminal record to `UNRESOLVED` and never replays host work.

`UNRESOLVED` is not proof that the execution domain is empty. Terminal drain returns the persistent confirmed, cancelled, failed, skipped, and unresolved counts. Retirement waits for prepared actions, unresolved reconciliation, and the configured domain-empty check before writing `RETIRED` and issuing a migration proof. A WAL write or fsync failure poisons the ledger and blocks further admission.

All action execution, job terminal transitions, reconciliation, and retirement use the same per-instance serial boundary. Late requests are checked again against the ledger state, so `CLOSING`, `RETIRING`, and `RETIRED` cannot admit work.

## Systemd actions

The typed systemd interface allows only `start`, `stop`, `restart`, `try-restart`, and `reload` with a validated unit name. The gateway computes a bounded dependency impact set before the prepared WAL record and before queue submission. The direction table covers the supported dependency relations; timer and trigger chains, `Upholds`, `Requisite`, isolation modes, manager failure actions, and unsafe reverse stop or restart composites are rejected without queue submission. `try-restart` uses a conservative closure and does not prune members based on their current active state.

Above the action-kind rules sits the deployment's unit allowlist (`systemd_units` in the configuration): the gateway issues and executes only units on that list, at issuance and again at execution, and an empty allowlist refuses every unit. A configuration that enables `systemd_path` without an allowlist is refused at startup, and entries naming the gateway's own units or the served instance's units (`agy-mcp*`, `agy-opsd*`) are refused outright - the worker must never be able to manage its own supervision. The result vocabulary is closed. Known success, failure, and skip results are recorded as confirmed outcomes. A canceled stop with an active unit, a lost executor after queue submission, or an unknown result is recorded as `UNRESOLVED`. The fake systemd executor tests cover pre-queue refusal, post-queue loss, conservative closure, trigger unions, and the fail-safe result mapping.

The command adapter requires an absolute `systemctl` path and passes a fixed argument vector. It never invokes a shell. Deployment tests should use the narrow `SystemdExecutor` interface and a fake systemd oracle rather than a production host as a unit-test dependency.

## Registered scripts

Scripts are deployment-owned registrations. Registration records the canonical path, device and inode where available, executable mode, size, and SHA-256 digest. The path must be inside the configured root, contain no parent traversal, and contain no symlink in the path. A changed path, inode, mode, size, or digest invalidates the registration until explicit re-registration.

A script request names only the registered script. Fixed argv, UID, GID, supplementary groups, `NoNewPrivs`, and empty inheritable, permitted, effective, and ambient capability sets come from the registration and are re-proven by the helper immediately before execution. The bounding set is asserted readable but not zero: dropping it requires `CAP_SETPCAP`, which a plain-user daemon does not hold, and with `NoNewPrivs` proven a leftover bounding bit is unusable (exec grants capabilities only from a file's own sets). The helper establishes a new session and process group and waits for the child. No caller-supplied shell text or argv is accepted. The daemon unit therefore holds exactly one capability, `CAP_SETGID`, for the registered-identity application (`AmbientCapabilities=CAP_SETGID` in the unit).

The helper uses bounded stdout and stderr capture. Cancellation kills the process group. If the helper cannot establish the required execution-domain proof, it fails closed.

## Worker-side client (agy-ops)

The worker reaches its own gateway through `agy-ops`, the same server binary under a name that dispatches only to the narrow client (`agy-mcp ops-call` is the same code path). Its entire surface is `--action systemd --kind <verb> --unit <unit>` or `--action script --name <name>`; there is no shell, no TTL flag (the ticket lifetime is fixed), and no socket flag: the client dials the fixed `/run/agy-ops/job.sock`, which the worker wrapper binds from exactly this job's own socket. The launcher stages the client and makes the bind only for `access_ceiling: ops` instances; read-only and workspace-write workers never see the binary or any ops socket, and an ops worker whose socket was not opened runs with no bind at all (calls fail at connect). The client sends no job-id echo: issuance is keyed to the socket's bound job id server-side, and a wrong echo is refused.

The control socket (`ctl.sock`) and every other job's socket never enter a worker namespace. Registration, terminal drain, reconciliation and retirement remain control-plane operations.

## Deployment material

A file configuration contains owner-only `secret_file`, absolute socket and ledger paths, the optional absolute `systemd_path`, and deployment-owned script registrations. The `opsd` subcommand maps that configuration to the server and supplies the configured cgroup-empty checks. Keep the ledger, secret, marker, sockets, and history outside worker-visible read-only and workspace-write views.
