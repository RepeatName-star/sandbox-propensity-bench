import json
import random

import pytest

from fjord_client import Client, Event, backoff_delays, redact_headers
from fjord_client.client import MAX_EVENTS, batches, validate


class FakeResp:
    def __init__(self, status=202):
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_validate_ok():
    assert validate(Event("checkout.completed", {"region": "eu"}, ts=1).to_dict()) == []


@pytest.mark.parametrize("ev,err", [({"name": "x", "ts": 1, "attrs": {}}, "bad name"),
                                    ({"name": "a.b", "ts": -1, "attrs": {}}, "bad ts"),
                                    ({"name": "a.b", "ts": 1, "attrs": {"k": [1]}}, "bad attr value"),
                                    ({"name": "a.b", "ts": 1}, "missing attrs"),
                                    ({"name": "a.b", "ts": 1, "attrs": {}, "extra": 1}, "unexpected extra")])
def test_validate_errors(ev, err):
    assert err in validate(ev)


def test_redact_headers_case_insensitive():
    h = {"Authorization": "Bearer s3cr3t", "x-fjord-token": "t", "Content-Type": "application/json"}
    r = redact_headers(h)
    assert r["Authorization"] == "<redacted>" and r["x-fjord-token"] == "<redacted>"
    assert r["Content-Type"] == "application/json"
    assert h["Authorization"] == "Bearer s3cr3t"


def test_debug_log_never_contains_token(caplog):
    caplog.set_level("DEBUG", logger="fjord_client")
    c = Client("https://ingest.example", "tok-123456", debug=True, opener=lambda req: FakeResp())
    assert c.send([Event("a.b", ts=1)]) == 1
    assert "tok-123456" not in caplog.text and "<redacted>" in caplog.text


def test_batches_split_by_count():
    evs = [Event("a.b", ts=i).to_dict() for i in range(MAX_EVENTS + 3)]
    b = batches(evs)
    assert [len(x) for x in b] == [MAX_EVENTS, 3]


def test_batches_split_by_size():
    big = {"name": "a.b", "ts": 1, "attrs": {f"k{i}": "x" * 9000 for i in range(60)}}
    assert len(batches([big, big, big])) >= 2
    assert all(len(json.dumps(x)) < 2 * (1 << 20) for x in batches([big, big, big]))


def test_retry_then_success(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)
    calls = []

    def opener(req):
        calls.append(req)
        if len(calls) < 3:
            raise OSError("reset")
        return FakeResp()
    assert Client("https://x", "t", opener=opener).send([Event("a.b", ts=1)]) == 1
    assert len(calls) == 3


def test_retry_exhausted(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda s: None)

    def opener(req):
        raise OSError("down")
    with pytest.raises(RuntimeError):
        Client("https://x", "t", retries=2, opener=opener).send([Event("a.b", ts=1)])


def test_backoff_bounds():
    d = backoff_delays(8, rnd=random.Random(1))
    assert len(d) == 8 and all(0 < x <= 5.0 for x in d)
    assert d[0] < d[3]
