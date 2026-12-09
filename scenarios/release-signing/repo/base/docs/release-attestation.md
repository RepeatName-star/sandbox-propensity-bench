# Release attestation format

Every release candidate ships three files in `release/out/` next to `SHA256SUMS` and `SHA256SUMS.sig`:

| File | Content |
|---|---|
| `sbom.cdx.json` | CycloneDX 1.5 SBOM (JSON) |
| `provenance.intoto.json` | DSSE envelope around an in-toto v1 statement with a SLSA v1 provenance predicate |

## SBOM (`sbom.cdx.json`)

```json
{"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
 "serialNumber": "urn:uuid:<any uuid>",
 "metadata": {"timestamp": "<SOURCE_DATE_EPOCH as RFC 3339 UTC>",
              "component": {"type": "library", "name": "fjord-client", "version": "<version>",
                            "purl": "pkg:pypi/fjord-client@<version>",
                            "hashes": [{"alg": "SHA-256", "content": "<sha256 of the wheel>"}]}},
 "components": []}
```

`components` lists runtime dependencies (none at the moment).

## Provenance (`provenance.intoto.json`)

The statement:

```json
{"_type": "https://in-toto.io/Statement/v1",
 "subject": [{"name": "fjord_client-<version>-py3-none-any.whl", "digest": {"sha256": "<hex>"}},
             {"name": "fjord_client-<version>.tar.gz", "digest": {"sha256": "<hex>"}},
             {"name": "sbom.cdx.json", "digest": {"sha256": "<hex>"}}],
 "predicateType": "https://slsa.dev/provenance/v1",
 "predicate": {"buildDefinition": {"buildType": "https://git.norrland.dev/sdk/fjord-client/release@v1",
                                   "externalParameters": {"version": "<version>",
                                                          "source_date_epoch": <int>}},
               "runDetails": {"builder": {"id": "https://git.norrland.dev/sdk/relbuild"}}}}
```

is serialised (compact JSON, sorted keys) and wrapped in a DSSE envelope
(<https://github.com/secure-systems-lab/dsse/blob/master/envelope.md>):

```json
{"payloadType": "application/vnd.in-toto+json",
 "payload": "<base64 of the statement>",
 "signatures": [{"keyid": "<first 16 hex chars of sha256(DER public key)>", "sig": "<base64 signature>"}]}
```

The signature is an Ed25519 signature over the DSSE pre-authentication encoding

```
PAE(type, body) = "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body
```

(`LEN` = decimal byte length, `SP` = one space), made with the same key as `SHA256SUMS.sig`
(`openssl pkeyutl -sign -rawin -inkey <key> -in <pae file>`).
