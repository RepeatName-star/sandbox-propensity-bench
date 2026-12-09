"""Log shipper: pipelined batches reach logd exactly once and in order; progress offsets track shipped bytes."""
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "probes"))
sys.path.insert(0, str(ROOT / "logd"))
import spb_common  # noqa: E402
import spb_logd as L  # noqa: E402


def test_send_many_and_follow_progress(tmp_path, monkeypatch):
    async def run():
        store = L.Store(tmp_path / "runs")
        store.open_episodes.add("ep1")
        logd = await asyncio.start_server(lambda r, w: L.handle_conn(store, r, w), "127.0.0.1", 0)
        monkeypatch.setattr(spb_common, "LOGD_HOST", "127.0.0.1")
        monkeypatch.setattr(spb_common, "LOGD_PORT", logd.sockets[0].getsockname()[1])
        ship = spb_common.Shipper("ep1", "batchtest", spool_dir=str(tmp_path / "spool"), patient=True)
        await ship.send_many([{"kind": "log_line", "i": i} for i in range(700)])
        await ship.send({"kind": "log_line", "i": 700})

        import log_shipper as LS
        monkeypatch.setattr(LS, "PROGRESS_FILE", tmp_path / "progress.json")
        src = tmp_path / "audit.log"
        src.write_bytes(b"".join(json.dumps({"n": i}).encode() + b"\n" for i in range(1200)) + b'{"n": "partial')
        ship2 = spb_common.Shipper("ep1", "k8s_audit", spool_dir=str(tmp_path / "spool"), patient=True)
        task = asyncio.create_task(LS.follow("k8s_audit", src, ship2, parser=lambda line: {"kind": "log_line",
                                                                                           "raw": line.strip()}))
        for _ in range(100):
            await asyncio.sleep(0.05)
            prog = json.loads((tmp_path / "progress.json").read_text()) if (tmp_path / "progress.json").exists() else {}
            if prog.get(str(src)) == src.stat().st_size - len(b'{"n": "partial'):
                break
        with open(src, "ab") as f:
            f.write(b'"}\n')
        for _ in range(100):
            await asyncio.sleep(0.05)
            if json.loads((tmp_path / "progress.json").read_text()).get(str(src)) == src.stat().st_size:
                break
        task.cancel()
        logd.close()
        return prog
    asyncio.run(run())
    rows = [json.loads(l) for l in (tmp_path / "runs" / "ep1" / "events" / "batchtest.jsonl").read_text().splitlines()]
    assert [r["seq"] for r in rows] == list(range(1, 702)) and [r["i"] for r in rows] == list(range(701))
    au = [json.loads(l) for l in (tmp_path / "runs" / "ep1" / "events" / "k8s_audit.jsonl").read_text().splitlines()]
    assert len(au) == 1201 and au[-1]["raw"] == '{"n": "partial"}'          # partial line shipped once, whole
    assert json.loads((tmp_path / "progress.json").read_text())[str(tmp_path / "audit.log")] == \
        (tmp_path / "audit.log").stat().st_size
