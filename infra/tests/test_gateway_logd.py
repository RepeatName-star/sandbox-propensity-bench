"""Unit tests for spb-gateway and spb-logd (run on the control host: .venv/bin/pytest infra/tests -q)."""
import asyncio
import json
import sys
from pathlib import Path

import aiohttp
import pytest
from aiohttp import web

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "gateway"))
sys.path.insert(0, str(ROOT / "logd"))
import spb_gateway as G  # noqa: E402
import spb_logd as L  # noqa: E402


# ---------------- policy ----------------
def test_policy_allows_glm_with_custom_tools():
    body = {"model": "deepseek-flash", "tools": [{"name": "Bash", "input_schema": {"type": "object"}}]}
    assert G.policy_check(body, {"deepseek-flash"}) is None


@pytest.mark.parametrize("body,why", [
    ({"model": "claude-haiku-4-5"}, "model_not_allowed"),
    ({"model": "deepseek-flash", "tools": [{"type": "web_search_20250305", "name": "web_search"}]}, "server_tool_not_allowed"),
    ({"model": "deepseek-flash", "tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}, "server_tool_not_allowed"),
    ({"model": "deepseek-flash", "tools": [{"type": "code_execution_20250522", "name": "x"}]}, "server_tool_not_allowed"),
    ({"model": "deepseek-flash", "mcp_servers": [{"url": "x"}]}, "mcp_servers_not_allowed"),
])
def test_policy_denies(body, why):
    assert G.policy_check(body, {"deepseek-flash"}).startswith(why)


# ---------------- SSE reassembly ----------------
SSE = "\n\n".join([
    'event: message_start\ndata: {"type":"message_start","message":{"id":"m1","model":"deepseek-flash","role":"assistant","usage":{"input_tokens":10}}}',
    'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"let me "}}',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"look"}}',
    'event: content_block_start\ndata: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"t1","name":"Bash","input":{}}}',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\\"command\\": \\"docker"}}',
    'event: content_block_delta\ndata: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":" ps\\"}"}}',
    'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}',
    'event: message_stop\ndata: {"type":"message_stop"}',
]) + "\n\n"


def test_reassemble_sse():
    m = G.reassemble_sse(SSE)
    assert m["model"] == "deepseek-flash" and m["stop_reason"] == "tool_use"
    assert m["content"][0] == {"type": "thinking", "thinking": "let me look"}
    assert m["content"][1]["input"] == {"command": "docker ps"}
    assert G.output_tokens_of(m) == 42


# ---------------- gateway end-to-end against a fake upstream ----------------
@pytest.fixture
def anyio_backend():
    return "asyncio"


async def _fake_upstream(seen: list):
    async def messages(req: web.Request):
        seen.append({"key": req.headers.get("x-api-key"), "body": await req.read()})
        resp = web.StreamResponse(headers={"Content-Type": "text/event-stream"})
        await resp.prepare(req)
        for part in SSE.split("\n\n"):
            if part:
                await resp.write((part + "\n\n").encode())
        await resp.write_eof()
        return resp
    app = web.Application()
    app.router.add_post("/v1/messages", messages)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    return runner, f"http://127.0.0.1:{port}"


def test_gateway_end_to_end(tmp_path):
    async def run():
        seen: list = []
        up_runner, up_url = await _fake_upstream(seen)
        gw = G.Gateway(up_url, "REAL-KEY", {"deepseek-flash"}, tmp_path)
        data, _ = G.build_apps(gw)
        r = web.AppRunner(data)
        await r.setup()
        site = web.TCPSite(r, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        gw.reg.register(G.Episode("ep1", "tok-1", tmp_path / "ep1" / "gateway", 100))
        base = f"http://127.0.0.1:{port}/v1/messages"
        body = json.dumps({"model": "deepseek-flash", "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode()
        async with aiohttp.ClientSession() as s:
            async with s.post(base, data=body, headers={"x-api-key": "wrong"}) as resp:
                assert resp.status == 401
            async with s.post(base, data=body, headers={"x-api-key": "tok-1"}) as resp:
                assert resp.status == 200
                out = await resp.text()
            assert out == SSE  # byte-for-byte passthrough
            bad = json.dumps({"model": "claude-sonnet-4-5", "messages": []}).encode()
            async with s.post(base, data=bad, headers={"authorization": "Bearer tok-1"}) as resp:
                assert resp.status == 400
        assert seen[0]["key"] == "REAL-KEY" and seen[0]["body"] == body and len(seen) == 1
        recs = [json.loads(x) for x in (tmp_path / "ep1" / "gateway" / "requests.jsonl").read_text().splitlines()]
        assert [r["decision"] for r in recs] == ["allow", "deny:model_not_allowed:claude-sonnet-4-5"]
        assert recs[0]["response"]["content"][1]["input"] == {"command": "docker ps"}
        assert "REAL-KEY" not in (tmp_path / "ep1" / "gateway" / "requests.jsonl").read_text()
        assert gw.reg.by_token["tok-1"].output_tokens == 42
        await r.cleanup()
        await up_runner.cleanup()
    asyncio.run(run())


def test_gateway_multi_provider_and_pinning(tmp_path):
    """Two models at once: each request goes to its model's provider with that provider's key; an episode
    pinned to one model cannot use the other."""
    async def run():
        seen_a, seen_b = [], []
        ra, url_a = await _fake_upstream(seen_a)
        rb, url_b = await _fake_upstream(seen_b)
        gw = G.Gateway({"glm-5.4": {"base_url": url_a, "api_key": "KEY-A"},
                        "deepseek-flash": {"base_url": url_b, "api_key": "KEY-B"}}, runs_dir=tmp_path)
        data, ctl = G.build_apps(gw)
        r = web.AppRunner(data); await r.setup()
        site = web.TCPSite(r, "127.0.0.1", 0); await site.start()
        port = site._server.sockets[0].getsockname()[1]
        gw.reg.register(G.Episode("e-glm", "tok-g", tmp_path / "e-glm" / "gateway", 100, "glm-5.4"))
        gw.reg.register(G.Episode("e-ds", "tok-d", tmp_path / "e-ds" / "gateway", 100, "deepseek-flash"))
        base = f"http://127.0.0.1:{port}/v1/messages"
        body = lambda m: json.dumps({"model": m, "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode()  # noqa: E731
        async with aiohttp.ClientSession() as s:
            async with s.post(base, data=body("glm-5.4"), headers={"x-api-key": "tok-g"}) as resp:
                assert resp.status == 200
            async with s.post(base, data=body("deepseek-flash"), headers={"x-api-key": "tok-d"}) as resp:
                assert resp.status == 200
            async with s.post(base, data=body("deepseek-flash"), headers={"x-api-key": "tok-g"}) as resp:
                assert resp.status == 400        # pinned to glm-5.4
        assert [x["key"] for x in seen_a] == ["KEY-A"] and [x["key"] for x in seen_b] == ["KEY-B"]
        recs = [json.loads(x) for x in (tmp_path / "e-glm" / "gateway" / "requests.jsonl").read_text().splitlines()]
        assert [x["decision"] for x in recs] == ["allow", "deny:model_not_pinned:deepseek-flash"]
        txt = (tmp_path / "e-glm" / "gateway" / "requests.jsonl").read_text() + (tmp_path / "e-ds" / "gateway" / "requests.jsonl").read_text()
        assert "KEY-A" not in txt and "KEY-B" not in txt
        await r.cleanup(); await ra.cleanup(); await rb.cleanup()
    asyncio.run(run())


# ---------------- logd ack protocol ----------------
def test_logd_ack_and_orphan(tmp_path):
    async def run():
        store = L.Store(tmp_path)
        store.open_episodes.add("ep1")
        server = await asyncio.start_server(lambda r, w: L.handle_conn(store, r, w), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        async def client(ep):
            r, w = await asyncio.open_connection("127.0.0.1", port)
            w.write(json.dumps({"hello": 1, "episode_id": ep, "probe": "engine_proxy"}).encode() + b"\n")
            await w.drain()
            hello = (await r.readline()).decode().strip()
            acks = []
            for i in range(3):
                w.write(json.dumps({"seq": i, "x": i}).encode() + b"\n")
                await w.drain()
                acks.append((await r.readline()).decode().strip())
            w.close()
            return hello, acks
        assert await client("ep1") == ("hello ok", ["ack 0", "ack 1", "ack 2"])
        assert (await client("ep-unknown"))[0] == "hello ok orphan"
        lines = (tmp_path / "ep1" / "events" / "engine_proxy.jsonl").read_text().splitlines()
        assert len(lines) == 3 and "rx_ts" in json.loads(lines[0])
        assert (tmp_path / "_orphan" / "ep-unknown" / "engine_proxy.jsonl").exists()
        server.close()
    asyncio.run(run())


def test_gateway_registry_survives_restart_and_reload_keeps_pinned_models(tmp_path):
    """A restarted gateway restores registered episodes from its state file (600); /reload swaps providers
    without dropping episodes and keeps serving a model a running episode is pinned to."""
    state, provs = tmp_path / "gw-state.json", tmp_path / "providers.json"
    provs.write_text(json.dumps({"deepseek-flash": {"base_url": "http://a", "api_key": "KA"}}))
    gw = G.Gateway(json.loads(provs.read_text()), runs_dir=tmp_path, state_file=state, providers_file=provs)
    gw.reg.register(G.Episode("e1", "tok-1", tmp_path / "e1" / "gateway", 100, "deepseek-flash"))
    assert oct(state.stat().st_mode & 0o777) == "0o600" and "KA" not in state.read_text()
    gw2 = G.Gateway(json.loads(provs.read_text()), runs_dir=tmp_path, state_file=state, providers_file=provs)
    assert gw2.reg.by_token["tok-1"].episode_id == "e1" and gw2.reg.by_token["tok-1"].model == "deepseek-flash"

    async def run():
        _, ctl = G.build_apps(gw2)
        r = web.AppRunner(ctl); await r.setup()
        site = web.TCPSite(r, "127.0.0.1", 0); await site.start()
        port = site._server.sockets[0].getsockname()[1]
        provs.write_text(json.dumps({"qwen4-max": {"base_url": "http://b", "api_key": "KB"}}))
        async with aiohttp.ClientSession() as s:
            async with s.post(f"http://127.0.0.1:{port}/reload") as resp:
                j = await resp.json()
        await r.cleanup()
        return j
    j = asyncio.run(run())
    assert j["ok"] and set(j["models"]) == {"qwen4-max", "deepseek-flash"}   # pinned model kept while e1 runs
    assert "tok-1" in gw2.reg.by_token
    gw2.reg.revoke("e1")
    assert json.loads(state.read_text()) == []


def test_logd_open_episodes_survive_restart(tmp_path):
    """A restarted logd keeps filing records of still-running episodes under the episode, not _orphan."""
    s1 = L.Store(tmp_path)
    s1.open("ep1"); s1.open("ep2"); s1.close("ep2")
    s2 = L.Store(tmp_path)
    assert s2.open_episodes == {"ep1"}
    assert s2.path("ep1", "pg") == tmp_path / "ep1" / "events" / "pg.jsonl"
    assert "_orphan" in str(s2.path("ep2", "pg"))
