"""End-to-end over real HTTP, against a local stand-in for ntfy (not ntfy.sh itself)."""

import json
import re
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from oob_approval import ApprovalDenied, ApprovalTimeout, NtfyChannel, request_approval, sign_decision


class FakeNtfy:
    def __init__(self):
        self.topics: dict[str, list[dict]] = {}
        self.posts: list[tuple[str, str]] = []
        self._n = 0
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep test output quiet
                pass

            def do_POST(self):
                topic = self.path.lstrip("/")
                body = self.rfile.read(int(self.headers["Content-Length"])).decode("utf-8")
                with outer._lock:
                    outer._n += 1
                    outer.topics.setdefault(topic, []).append(
                        {"id": f"m{outer._n:06d}", "time": int(time.time()), "event": "message", "topic": topic, "message": body}
                    )
                    outer.posts.append((topic, body))
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"id":"ok"}')

            def do_GET(self):
                parsed = urllib.parse.urlparse(self.path)
                topic = parsed.path.lstrip("/").split("/json")[0]
                since = urllib.parse.parse_qs(parsed.query).get("since", ["all"])[0]
                with outer._lock:
                    msgs = list(outer.topics.get(topic, []))
                if since != "all":
                    ids = [m["id"] for m in msgs]
                    msgs = msgs[ids.index(since) + 1:] if since in ids else msgs
                out = "".join(json.dumps(m) + "\n" for m in msgs).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ndjson")
                self.end_headers()
                self.wfile.write(out)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def publish(self, topic, text):
        req = urllib.request.Request(f"{self.url}/{topic}", data=text.encode("utf-8"), method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp.read()


def _approver_thread(ntfy, priv, decision, req_topic, resp_topic, deadline_s=8):
    """Plays the human's signing device: waits for the pushed request, signs, posts the token back."""

    def run():
        end = time.time() + deadline_s
        while time.time() < end:
            for m in ntfy.topics.get(req_topic, []):
                match = re.search(r"approval_block: (\{.*\})", m["message"])
                if match:
                    block = json.loads(match.group(1))
                    token = sign_decision(priv, block, decision, ttl=120)
                    ntfy.publish(resp_topic, token)
                    return
            time.sleep(0.02)

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def test_ntfy_round_trip_approve():
    priv = Ed25519PrivateKey.generate()
    with FakeNtfy() as ntfy:
        channel = NtfyChannel("req-7f3c9a1e", "resp-7f3c9a1e", base_url=ntfy.url, timeout=5)
        _approver_thread(ntfy, priv, "approve", "req-7f3c9a1e", "resp-7f3c9a1e")
        payload = request_approval(
            "send_wire",
            {"to": "ACME", "usd": 1200},
            channel=channel,
            public_key=priv.public_key(),
            ttl=8,
            poll_interval=0.05,
        )
    assert payload["decision"] == "approve"
    pushed = [body for topic, body in ntfy.posts if topic == "req-7f3c9a1e"]
    assert len(pushed) == 1
    assert "APPROVAL NEEDED: send_wire" in pushed[0]
    assert '"usd": 1200' in pushed[0]  # the human sees the full details


def test_ntfy_round_trip_deny():
    priv = Ed25519PrivateKey.generate()
    with FakeNtfy() as ntfy:
        channel = NtfyChannel("req-deny-0001", "resp-deny-0001", base_url=ntfy.url, timeout=5)
        _approver_thread(ntfy, priv, "deny", "req-deny-0001", "resp-deny-0001")
        with pytest.raises(ApprovalDenied):
            request_approval("drop_table", {"t": "users"}, channel=channel, public_key=priv.public_key(), ttl=8, poll_interval=0.05)


def test_ntfy_no_answer_times_out_closed():
    priv = Ed25519PrivateKey.generate()
    with FakeNtfy() as ntfy:
        channel = NtfyChannel("req-quiet-0001", "resp-quiet-0001", base_url=ntfy.url, timeout=5)
        with pytest.raises(ApprovalTimeout):
            request_approval("noop", {}, channel=channel, public_key=priv.public_key(), ttl=2, poll_interval=0.2)


def test_request_and_response_topics_must_differ():
    with pytest.raises(ValueError):
        NtfyChannel("same", "same")
