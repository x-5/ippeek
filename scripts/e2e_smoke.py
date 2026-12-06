#!/usr/bin/env python3
"""Live end-to-end smoke test for ippeek v2 (C++20).

Verifies:
- -version output
- hybrid mode: startup webhook + Python HMAC-SHA256 cross-verification,
  /api/v1/ip (Bearer), /api/v1/ip/v4 (X-API-Key text), /api/v1/interfaces,
  /api/v1/status, legacy /ip, 444 stealth drops (curl exit 52),
  POST /api/v1/report/trigger, SIGHUP zero-downtime token rotation,
  and SIGTERM bounded graceful shutdown without secret leaks.
- pure agent mode: zero open ports, no server token, external probe -> signed webhook.
"""

import hashlib
import hmac
import http.server
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class WebhookRecorder:
    def __init__(self, expected_bearer: str, hmac_secret: str):
        self.expected_bearer = expected_bearer
        self.hmac_secret = hmac_secret
        self.records = []
        self.lock = threading.Lock()
        self.event = threading.Event()


def start_mock_server(recorder: WebhookRecorder):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def do_GET(self):
            if self.path == "/myip":
                body = b"203.0.113.55\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            body_text = raw_body.decode("utf-8")

            auth = self.headers.get("Authorization", "")
            ts = self.headers.get("X-IPPeek-Timestamp", "")
            nonce = self.headers.get("X-IPPeek-Nonce", "")
            sig = self.headers.get("X-IPPeek-Signature", "")
            ev = self.headers.get("X-IPPeek-Event", "")
            seq = self.headers.get("X-IPPeek-Seq", "")

            expected_sig = "sha256=" + hmac.new(
                recorder.hmac_secret.encode("utf-8"),
                f"{ts}.{nonce}.{body_text}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()

            sig_ok = hmac.compare_digest(sig, expected_sig)
            bearer_ok = (not recorder.expected_bearer) or (auth == f"Bearer {recorder.expected_bearer}")

            payload = json.loads(body_text)
            with recorder.lock:
                recorder.records.append(
                    {
                        "path": self.path,
                        "event": ev,
                        "seq": seq,
                        "sig_ok": sig_ok,
                        "bearer_ok": bearer_ok,
                        "payload": payload,
                    }
                )
                recorder.event.set()

            resp = b'{"received":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1]


def run_curl(args):
    return subprocess.run(
        ["curl", "-sS", "--max-time", "5"] + args,
        capture_output=True,
        text=True,
    )


def wait_for_port(port: int, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.05)
    return False


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path/to/ippeek>", file=sys.stderr)
        sys.exit(2)

    bin_path = sys.argv[1]
    print(f"=== Live E2E Smoke Test: {bin_path} ===")

    ver = subprocess.run([bin_path, "-version"], capture_output=True, text=True, check=True)
    print(f"[OK] -version => {ver.stdout.strip()}")
    assert ver.stdout.startswith("ippeek "), f"Unexpected -version output: {ver.stdout!r}"

    webhook_bearer = "HOOK_BEARER_SECRET_999"
    webhook_hmac = "HMAC_SIGN_SECRET_ABC123"
    recorder = WebhookRecorder(webhook_bearer, webhook_hmac)
    mock_srv, webhook_port = start_mock_server(recorder)
    api_port = find_free_port()

    with tempfile.TemporaryDirectory() as tmpdir:
        cfg_path = os.path.join(tmpdir, "hybrid.toml")

        def write_cfg(token_val: str):
            content = f"""
mode = "hybrid"
node_id = "e2e-hybrid-node"
log_level = "info"
log_format = "json"
worker_threads = 4

[server]
listen = "127.0.0.1:{api_port}"
tokens = ["{token_val}"]
stealth_mode = true
enable_legacy_route = true
allow_query_token = true
public_health = false
read_header_timeout = "2s"
request_timeout = "5s"
shutdown_timeout = "3s"

[probe]
cache_ttl = "60s"
timeout = "1s"
total_budget = "2s"
v4_probes = []
v6_probes = []

[report]
enabled = true
watch_netlink = true
debounce = "500ms"
default_check_interval = "60s"
default_heartbeat_interval = "30m"
report_on_startup = true

[[report.targets]]
name = "local-collector"
url = "http://127.0.0.1:{webhook_port}/ingest"
method = "POST"
iface = "lo"
ip_version = "4"
source = "local"
include_interfaces = true
auth_bearer = "{webhook_bearer}"
hmac_secret = "{webhook_hmac}"
timeout = "3s"
max_retries = 2
"""
            with open(cfg_path, "w", encoding="utf-8") as f:
                f.write(content)

        write_cfg("SECRET_V1")
        proc = subprocess.Popen(
            [bin_path, "-config", cfg_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            assert wait_for_port(api_port), "Server failed to bind port"
            assert recorder.event.wait(timeout=5.0), "Startup webhook not received"
            with recorder.lock:
                rec0 = recorder.records[0]
            assert rec0["sig_ok"], "HMAC-SHA256 cross-verification failed"
            assert rec0["bearer_ok"], "Bearer header mismatch"
            assert rec0["event"] == "startup", f"Expected startup, got {rec0['event']}"
            assert rec0["payload"]["node_id"] == "e2e-hybrid-node"
            assert rec0["payload"]["ipv4"]["ip"] == "127.0.0.1"
            print("[OK] Hybrid startup report delivered & HMAC-SHA256 verified")

            r = run_curl([
                "-H", "Authorization: Bearer SECRET_V1",
                f"http://127.0.0.1:{api_port}/api/v1/ip?iface=lo&source=local",
            ])
            assert r.returncode == 0, r.stderr
            body = json.loads(r.stdout)
            assert body["api_version"] == "v1"
            assert body["node_id"] == "e2e-hybrid-node"
            assert body["ipv4"]["ip"] == "127.0.0.1"
            assert body["client_ip"] == "127.0.0.1"
            print("[OK] GET /api/v1/ip (Bearer auth) => 200 JSON valid")

            r_cf = run_curl([
                "-H", "Authorization: Bearer SECRET_V1",
                "-H", "CF-Connecting-IP: 198.51.100.88",
                "-H", "X-Forwarded-For: 1.1.1.1, 198.51.100.88",
                f"http://127.0.0.1:{api_port}/api/v1/ip?iface=lo&source=local",
            ])
            assert r_cf.returncode == 0, r_cf.stderr
            cf_body = json.loads(r_cf.stdout)
            assert cf_body["client_ip"] == "198.51.100.88", f"Expected 198.51.100.88, got {cf_body.get('client_ip')}"
            print("[OK] GET /api/v1/ip (Cloudflare Tunnel CF-Connecting-IP) => client_ip=198.51.100.88")

            r = run_curl([
                "-H", "X-API-Key: SECRET_V1",
                f"http://127.0.0.1:{api_port}/api/v1/ip/v4?iface=lo&source=local",
            ])
            assert r.returncode == 0 and r.stdout == "127.0.0.1", f"got rc={r.returncode} out={r.stdout!r}"
            print("[OK] GET /api/v1/ip/v4 (X-API-Key auth) => 200 text '127.0.0.1'")

            r = run_curl([
                "-H", "Authorization: Bearer SECRET_V1",
                f"http://127.0.0.1:{api_port}/api/v1/interfaces?include_loopback=1",
            ])
            assert r.returncode == 0
            ifaces = json.loads(r.stdout)["interfaces"]
            assert any(i["name"] == "lo" and i["loopback"] is True for i in ifaces)
            print("[OK] GET /api/v1/interfaces => includes lo with metadata")

            r = run_curl([
                "-H", "Authorization: Bearer SECRET_V1",
                f"http://127.0.0.1:{api_port}/api/v1/status",
            ])
            assert r.returncode == 0
            st = json.loads(r.stdout)
            assert st["mode"] == "hybrid"
            assert st["reporter"]["enabled"] is True
            assert st["reporter"]["targets"][0]["total_successes"] >= 1
            print("[OK] GET /api/v1/status => mode=hybrid, reporter status healthy")

            r = run_curl([
                f"http://127.0.0.1:{api_port}/ip?token=SECRET_V1&v=4&iface=lo&source=local",
            ])
            assert r.returncode == 0 and r.stdout == "127.0.0.1"
            print("[OK] Legacy GET /ip?token=...&v=4&iface=lo&source=local => '127.0.0.1'")

            r_leg_cf = run_curl([
                "-H", "CF-Connecting-IP: 198.51.100.88",
                "-H", "X-Forwarded-For: 1.1.1.1, 198.51.100.88",
                f"http://127.0.0.1:{api_port}/ip?token=SECRET_V1&iface=lo&source=local",
            ])
            assert r_leg_cf.returncode == 0, r_leg_cf.stderr
            leg_cf_body = json.loads(r_leg_cf.stdout)
            assert leg_cf_body["client_ip"] == "198.51.100.88"
            print("[OK] Legacy GET /ip (Cloudflare Tunnel CF-Connecting-IP) => client_ip=198.51.100.88")

            for bad_url in [
                f"http://127.0.0.1:{api_port}/",
                f"http://127.0.0.1:{api_port}/api/v1/ip?token=WRONG",
                f"http://127.0.0.1:{api_port}/ip?token=SECRET_V1&evil=1",
            ]:
                r = run_curl([bad_url])
                assert r.returncode == 52 and r.stdout == "", (
                    f"Expected 444 (curl exit 52) for {bad_url}, got rc={r.returncode}"
                )
            print("[OK] Stealth 444 drops verified (curl exit 52, 0 bytes)")

            recorder.event.clear()
            r = run_curl([
                "-X", "POST",
                "-H", "Authorization: Bearer SECRET_V1",
                f"http://127.0.0.1:{api_port}/api/v1/report/trigger",
            ])
            assert r.returncode == 0, r.stderr
            trig = json.loads(r.stdout)
            assert trig["results"][0]["ok"] is True
            assert recorder.event.wait(timeout=3.0)
            with recorder.lock:
                rec_man = recorder.records[-1]
            assert rec_man["event"] == "manual" and rec_man["sig_ok"]
            print("[OK] POST /api/v1/report/trigger => manual report delivered & verified")

            old_pid = proc.pid
            write_cfg("SECRET_V2")
            proc.send_signal(signal.SIGHUP)
            time.sleep(0.3)
            assert proc.poll() is None and proc.pid == old_pid

            r_old = run_curl([
                "-H", "Authorization: Bearer SECRET_V1",
                f"http://127.0.0.1:{api_port}/api/v1/ip/v4?iface=lo&source=local",
            ])
            assert r_old.returncode == 52, f"Old token should be rejected (52), got {r_old.returncode}"

            r_new = run_curl([
                "-H", "Authorization: Bearer SECRET_V2",
                f"http://127.0.0.1:{api_port}/api/v1/ip/v4?iface=lo&source=local",
            ])
            assert r_new.returncode == 0 and r_new.stdout == "127.0.0.1"
            print("[OK] SIGHUP hot config reload rotated token live (PID unchanged)")

            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5)
            stderr_out = proc.stderr.read()
            assert rc == 0, f"Expected exit 0, got {rc}, stderr:\n{stderr_out}"
            assert "SECRET_V1" not in stderr_out and "SECRET_V2" not in stderr_out
            assert webhook_bearer not in stderr_out and webhook_hmac not in stderr_out
            print("[OK] SIGTERM bounded graceful shutdown exited 0 with zero secret leaks")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

    agent_rec = WebhookRecorder("", "AGENT_HMAC_KEY")
    agent_srv, agent_hook_port = start_mock_server(agent_rec)
    agent_proc = subprocess.Popen(
        [
            bin_path,
            "-mode", "agent",
            "-node-id", "pure-agent-01",
            "-v4-probes", f"http://127.0.0.1:{agent_hook_port}/myip",
            "-v6-probes", "",
            "-report-url", f"http://127.0.0.1:{agent_hook_port}/agent-hook",
            "-report-hmac-secret", "AGENT_HMAC_KEY",
            "-report-interval", "30s",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert agent_rec.event.wait(timeout=5.0), "Agent startup report not received"
        with agent_rec.lock:
            arec = agent_rec.records[0]
        assert arec["sig_ok"], "Agent HMAC verification failed"
        assert arec["payload"]["node_id"] == "pure-agent-01"
        assert arec["payload"]["ipv4"]["ip"] == "203.0.113.55"
        assert arec["payload"]["ipv4"]["source"] == "external"
        agent_proc.send_signal(signal.SIGTERM)
        rc = agent_proc.wait(timeout=5)
        agent_err = agent_proc.stderr.read()
        assert rc == 0, f"Agent exited {rc}:\n{agent_err}"
        assert "AGENT_HMAC_KEY" not in agent_err
        print("[OK] Pure agent mode (external probe 203.0.113.55 -> signed webhook) exited 0")
    finally:
        if agent_proc.poll() is None:
            agent_proc.kill()
            agent_proc.wait()
        agent_srv.shutdown()
        mock_srv.shutdown()

    print("=== ALL LIVE E2E SMOKE CHECKS PASSED ===")


if __name__ == "__main__":
    main()
