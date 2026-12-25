#!/usr/bin/python3
"""Bridge for the protected pi instance (no-systemd-socat variant).

192.168.5.45:8865 -> 127.0.0.8:8765, with two hard rules:

1. Only allow-listed sources may connect to the listen side: the host itself
   (192.168.5.45, host-local processes), the sandbox session's filter proxy
   (192.168.5.60) and the 5.42 aw-panel control plane (192.168.5.42, added
   2026-12-25 for the M6 Stage 3-B discovery/lookup channel). Every other LAN
   device is refused at accept time.
2. The upstream connection to the instance is SOURCE-BOUND to 127.0.0.8:
   the systemd unit's IPAddressAllow whitelist admits inbound connections
   only from that address, so the bridge is the sole way in.

Every allowed source still passes the MCP endpoint's own bearer
authentication; the bridge ACL only bounds reachability, never authority.

Run via the agy-pi-bridge systemd unit (see deploy/agy-pi-bridge.service):
    systemctl enable --now agy-pi-bridge
"""
import socket
import threading
import time

LISTEN = ("192.168.5.45", 8865)
TARGET = ("127.0.0.8", 8765)
BIND_SRC = "127.0.0.8"
# Measured sources (bridge.log): the sandbox session's filter proxy connects
# from 192.168.5.60, host-local processes from 192.168.5.45, and the 5.42
# aw-panel control plane from 192.168.5.42 (agent-workflow M6 Stage 3-B:
# discoveryExecutor + reconcileLookup read-only agy-mcp channel). Every
# other LAN device is refused at accept time. All entries are designated
# ingress paths; the MCP endpoint keeps its own bearer authentication
# behind them.
ALLOWED_SRC = {"192.168.5.45", "192.168.5.60", "192.168.5.42"}


def pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


LOG = open("/srv/workspaces/agy-mcp/run/pi-review/bridge.log", "a", buffering=1)


def handle(client: socket.socket, src) -> None:
    # Diagnostic: record every connection's source so the accept rule can be
    # set from evidence (which upstream the session proxy connects from)
    # rather than a guess. The log holds IPs and ports only.
    LOG.write(f"{time.time():.0f} connect from {src[0]}:{src[1]}\n")
    if src[0] not in ALLOWED_SRC:
        LOG.write(f"{time.time():.0f} rejected {src[0]}\n")
        client.close()
        return
    upstream = socket.socket()
    upstream.settimeout(5)
    try:
        upstream.bind((BIND_SRC, 0))
        upstream.connect(TARGET)
    except OSError as exc:
        print(f"bridge: upstream connect failed: {exc}", flush=True)
        client.close()
        return
    upstream.settimeout(None)
    threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
    pipe(upstream, client)


def main() -> None:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(LISTEN)
    srv.listen(64)
    print(f"bridge listening {LISTEN} -> {TARGET} (src bound to {BIND_SRC})", flush=True)
    while True:
        conn, src = srv.accept()
        threading.Thread(target=handle, args=(conn, src), daemon=True).start()


if __name__ == "__main__":
    main()
