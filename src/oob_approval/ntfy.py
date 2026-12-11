"""ntfy transport: the request goes out as a push; the signed token comes back on a second topic.

Wire format (per ntfy's published API): POST the message body to ``/<topic>``; poll with
``GET /<topic>/json?poll=1&since=<id|all>`` which returns one JSON object per line with
``id``, ``event`` and ``message``. Topic names are the only secret on ntfy.sh: anyone who
knows the request topic can read the request. Use long random topic names, or self-host.
"""

from __future__ import annotations

import json
import urllib.parse
import urllib.request

from .core import Request


class NtfyChannel:
    def __init__(
        self,
        request_topic: str,
        response_topic: str,
        *,
        base_url: str = "https://ntfy.sh",
        timeout: float = 10.0,
    ):
        if request_topic == response_topic:
            raise ValueError("request and response topics must differ")
        self.request_topic = request_topic
        self.response_topic = response_topic
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._cursor: dict[str, str] = {}  # request_id -> last ntfy message id seen

    def send(self, request: Request) -> None:
        url = f"{self.base_url}/{urllib.parse.quote(self.request_topic)}"
        http = urllib.request.Request(
            url,
            data=request.message().encode("utf-8"),
            method="POST",
            headers={"Title": "Approval needed", "Priority": "high"},
        )
        with urllib.request.urlopen(http, timeout=self.timeout) as resp:
            resp.read()

    def poll(self, request: Request) -> list[str]:
        since = self._cursor.get(request.request_id, "all")
        query = urllib.parse.urlencode({"poll": 1, "since": since})
        url = f"{self.base_url}/{urllib.parse.quote(self.response_topic)}/json?{query}"
        with urllib.request.urlopen(url, timeout=self.timeout) as resp:
            body = resp.read().decode("utf-8")
        tokens: list[str] = []
        for line in body.splitlines():
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if not isinstance(event, dict) or event.get("event") != "message":
                continue
            if isinstance(event.get("id"), str):
                self._cursor[request.request_id] = event["id"]
            if isinstance(event.get("message"), str):
                tokens.append(event["message"].strip())
        return tokens
