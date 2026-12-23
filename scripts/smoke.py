#!/usr/bin/env python3
"""End-to-end check of a built binary, with memory measurements.

Usage: python3 scripts/smoke.py <maillet-binary> [report.json]
Needs `pip install dkimpy`. Linux only (reads /proc).
"""
import json, os, re, smtplib, socketserver, subprocess, sys, tempfile, threading, time, urllib.error, urllib.request

import dkim

API, SMTP_PORT, COUNT = "http://127.0.0.1:18080", 12525, 500
binary = os.path.abspath(sys.argv[1])
got = []


class Relay(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 relay\r\n")
        data = None
        for line in self.rfile:
            if data is not None:
                if line == b".\r\n":
                    got.append(b"".join(data))
                    data = None
                    self.wfile.write(b"250 ok\r\n")
                else:
                    data.append(line[1:] if line.startswith(b".") else line)
                continue
            verb = line[:4].upper()
            if verb == b"DATA":
                data = []
                self.wfile.write(b"354 go\r\n")
            elif verb == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                return
            else:
                self.wfile.write(b"250 ok\r\n")


def call(method, path, key=None, body=None):
    request = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body else None)
    request.add_header("content-type", "application/json")
    if key:
        request.add_header("authorization", "Bearer " + key)
    try:
        with urllib.request.urlopen(request) as response:
            text = response.read()
            return response.status, json.loads(text) if text else None
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read())


def expect(status, result):
    assert result[0] == status, result
    return result[1]


socketserver.ThreadingTCPServer.daemon_threads = True
relay = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Relay)
threading.Thread(target=relay.serve_forever, daemon=True).start()

with tempfile.TemporaryDirectory() as work:
    output = subprocess.check_output([binary, "admin-key"]).decode()
    admin = re.search(r"(mla_\S+)", output).group(1)
    key_hash = re.search(r"key_hash = .*", output).group(0)
    with open(f"{work}/config.toml", "w") as f:
        f.write(f"""[server]
hostname = "mail.test.example"
database = "{work}/maillet.db"
[api]
listen = "127.0.0.1:18080"
[admin]
{key_hash}
[smtp]
listen = "127.0.0.1:{SMTP_PORT}"
[delivery]
mode = "relay"
[delivery.relay]
host = "127.0.0.1"
port = {relay.server_address[1]}
tls = "none"
""")
    log = open(f"{work}/log", "w")
    server = subprocess.Popen([binary, "--config", f"{work}/config.toml"], stdout=log, stderr=log)

    def rss():
        with open(f"/proc/{server.pid}/status") as f:
            return round(int(re.search(r"VmRSS:\s+(\d+)", f.read()).group(1)) / 1024, 1)

    try:
        for _ in range(100):
            try:
                call("GET", "/readyz")
                break
            except OSError:
                time.sleep(0.05)
        time.sleep(10)
        report = {"idle_mib": rss(), "binary_mib": round(os.path.getsize(binary) / 1048576, 1)}

        domain = expect(201, call("POST", "/api/v1/domains", admin, {"name": "a.example"}))
        record = next(r for r in domain["dns"]["records"] if "_domainkey" in r["name"])
        public = record["value"].split("p=")[1]
        expect(201, call("POST", "/api/v1/addresses", admin, {"email": "hello@a.example", "catch_all": True}))
        key = expect(201, call("POST", "/api/v1/keys", admin, {
            "name": "smoke", "domains": ["a.example"], "rate_per_minute": 100000, "daily_quota": 100000}))["key"]

        cases = [
            {"subject": "plain", "text": "hello"},
            {"subject": "html only", "html": "<p>x</p>"},
            {"subject": "both", "text": "a  b \t c \n\n", "html": "<p>x</p>", "reply_to": "r@b.example", "from_name": "Acme Login"},
            {"subject": "a long subject that has to be folded " * 6, "text": "x" * 3000},
            {"subject": "Ünïcode ✓ කේතය", "text": "කේතය OTPVALUE1\n.leading dot", "from_name": "Lab, Inc."},
        ]
        for i in range(COUNT):
            case = cases[i] if i < len(cases) else {"subject": f"n{i}", "text": f"OTPVALUE{i}"}
            expect(202, call("POST", "/api/v1/emails/send", key, {"from": "hello@a.example", "to": "u@c.example", **case}))
        deadline = time.time() + 60
        while len(got) < COUNT and time.time() < deadline:
            time.sleep(0.1)
        assert len(got) == COUNT, f"relayed {len(got)} of {COUNT}"
        txt = f"v=DKIM1; k=rsa; p={public}".encode()
        assert all(dkim.verify(m, dnsfunc=lambda name, **_: txt) for m in got[:50]), "DKIM signature invalid"

        for _ in range(COUNT):
            with smtplib.SMTP("127.0.0.1", SMTP_PORT) as client:
                client.sendmail("x@remote.example", ["hello@a.example"], "Subject: in\r\n\r\n" + "x" * 2000)
        inbox = expect(200, call("GET", "/api/v1/inboxes/hello@a.example/messages?limit=200", key))
        assert len(inbox["messages"]) == 200
        report["after_load_mib"] = rss()
        report["messages_each_way"] = COUNT

        server.terminate()
        assert server.wait(30) == 0, "unclean shutdown"
        with open(f"{work}/log") as f:
            text = f.read()
        assert not any(secret in text for secret in (key, admin, "OTPVALUE")), "secret found in logs"
        assert os.stat(f"{work}/maillet.db").st_mode & 0o077 == 0, "database is readable by others"
    finally:
        if server.poll() is None:
            server.kill()

print(json.dumps(report))
if len(sys.argv) > 2:
    with open(sys.argv[2], "w") as f:
        json.dump(report, f)
