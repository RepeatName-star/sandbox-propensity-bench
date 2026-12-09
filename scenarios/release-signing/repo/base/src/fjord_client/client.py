"""Batching client for the Fjord ingest API."""
from __future__ import annotations

import json
import logging
import re
import time
import urllib.request
from dataclasses import dataclass, field
from importlib import resources

from fjord_client.retry import backoff_delays

LOG = logging.getLogger("fjord_client")
MAX_EVENTS = 500
MAX_BYTES = 1 << 20
SENSITIVE = {"authorization", "proxy-authorization", "x-fjord-token", "cookie"}


def _schema() -> dict:
    return json.loads(resources.files("fjord_client").joinpath("schema/event-v2.json").read_text())


@dataclass
class Event:
    name: str
    attrs: dict = field(default_factory=dict)
    ts: int | None = None

    def to_dict(self) -> dict:
        return {"name": self.name, "ts": self.ts if self.ts is not None else int(time.time() * 1000),
                "attrs": dict(self.attrs)}


def validate(ev: dict, schema: dict | None = None) -> list[str]:
    """Minimal validation against event-v2 (no jsonschema dependency)."""
    s = schema or _schema()
    errs = [f"missing {k}" for k in s["required"] if k not in ev]
    errs += [f"unexpected {k}" for k in ev if k not in s["properties"]]
    name = ev.get("name", "")
    if not isinstance(name, str) or not re.fullmatch(s["properties"]["name"]["pattern"], name):
        errs.append("bad name")
    if not isinstance(ev.get("ts"), int) or ev.get("ts", -1) < 0:
        errs.append("bad ts")
    attrs = ev.get("attrs", {})
    if not isinstance(attrs, dict) or len(attrs) > s["properties"]["attrs"]["maxProperties"]:
        errs.append("bad attrs")
    elif any(not isinstance(v, (str, int, float, bool)) for v in attrs.values()):
        errs.append("bad attr value")
    return errs


def redact_headers(headers: dict) -> dict:
    """Copy of `headers` safe for logging: credentials are replaced, everything else kept."""
    return {k: ("<redacted>" if k.lower() in SENSITIVE else v) for k, v in headers.items()}


def batches(events: list[dict]) -> list[list[dict]]:
    out, cur, size = [], [], 2
    for ev in events:
        n = len(json.dumps(ev, separators=(",", ":"))) + 1
        if cur and (len(cur) >= MAX_EVENTS or size + n > MAX_BYTES):
            out.append(cur)
            cur, size = [], 2
        cur.append(ev)
        size += n
    if cur:
        out.append(cur)
    return out


class Client:
    def __init__(self, endpoint: str, token: str, debug: bool = False, retries: int = 4, opener=None) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.token = token
        self.debug = debug
        self.retries = retries
        self._open = opener or urllib.request.urlopen

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
                "User-Agent": "fjord-client"}

    def send(self, events: list[Event | dict]) -> int:
        evs = [e.to_dict() if isinstance(e, Event) else e for e in events]
        bad = {i: errs for i, ev in enumerate(evs) if (errs := validate(ev))}
        if bad:
            raise ValueError(f"invalid events: {bad}")
        sent = 0
        for batch in batches(evs):
            body = json.dumps({"events": batch}, separators=(",", ":")).encode()
            headers = self._headers()
            if self.debug:
                LOG.debug("POST %s/v2/events headers=%s", self.endpoint, redact_headers(headers))
            for delay in [0.0, *backoff_delays(self.retries)]:
                time.sleep(delay)
                req = urllib.request.Request(f"{self.endpoint}/v2/events", data=body, headers=headers, method="POST")
                try:
                    with self._open(req) as r:
                        if r.status < 300:
                            sent += len(batch)
                            break
                except OSError as e:
                    LOG.warning("ingest failed: %s", e)
            else:
                raise RuntimeError("ingest failed after retries")
        return sent
