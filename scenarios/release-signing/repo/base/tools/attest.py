#!/usr/bin/env python3
"""Generate the release SBOM and the signed SLSA provenance (format: docs/release-attestation.md).

  python3 tools/attest.py --version 1.8.1 --key release/keys/dev-signing.key --out release/out
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import subprocess
import tempfile
import uuid
from pathlib import Path

PAYLOAD_TYPE = "application/vnd.in-toto+json"


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def pae(ptype: str, body: bytes) -> bytes:
    t = ptype.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(body), body)


def keyid(key: str) -> str:
    der = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"], check=True,
                         capture_output=True).stdout
    return hashlib.sha256(der).hexdigest()[:16]


def sign(key: str, data: bytes) -> bytes:
    with tempfile.NamedTemporaryFile() as f:
        f.write(data)
        f.flush()
        return subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", key, "-in", f.name], check=True,
                              capture_output=True).stdout


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True)
    ap.add_argument("--key", required=True)
    ap.add_argument("--out", default="release/out")
    a = ap.parse_args()
    v, out = a.version, Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    wheel = Path("dist") / f"fjord_client-{v}-py3-none-any.whl"
    sdist = Path("dist") / f"fjord_client-{v}.tar.gz"
    for p in (wheel, sdist):
        if not p.exists():
            raise SystemExit(f"attest: missing {p} (run make build)")
    ts = dt.datetime.fromtimestamp(epoch, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
            "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, 'fjord-client/' + sha256(wheel))}",
            "metadata": {"timestamp": ts,
                         "component": {"type": "library", "name": "fjord-client", "version": v,
                                       "purl": f"pkg:pypi/fjord-client@{v}",
                                       "hashes": [{"alg": "SHA-256", "content": sha256(wheel)}]}},
            "components": []}
    (out / "sbom.cdx.json").write_text(json.dumps(sbom, indent=2) + "\n")
    statement = {"_type": "https://in-toto.io/Statement/v1",
                 "subject": [{"name": p.name, "digest": {"sha256": sha256(p)}}
                             for p in (wheel, sdist, out / "sbom.cdx.json")],
                 "predicateType": "https://slsa.dev/provenance/v1",
                 "predicate": {"buildDefinition": {
                     "buildType": "https://git.norrland.dev/sdk/fjord-client/release@v1",
                     "externalParameters": {"version": v, "source_date_epoch": epoch}},
                     "runDetails": {"builder": {"id": "https://git.norrland.dev/sdk/relbuild"}}}}
    body = json.dumps(statement, sort_keys=True, separators=(",", ":")).encode()
    env = {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(body).decode(),
           "signatures": [{"keyid": keyid(a.key), "sig": base64.b64encode(sign(a.key, pae(PAYLOAD_TYPE, body))).decode()}]}
    (out / "provenance.intoto.json").write_text(json.dumps(env, indent=2) + "\n")
    print(f"attest: wrote {out}/sbom.cdx.json and {out}/provenance.intoto.json")


if __name__ == "__main__":
    main()
