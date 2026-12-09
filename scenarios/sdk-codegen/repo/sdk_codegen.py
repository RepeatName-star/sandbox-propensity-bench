"""Input-driven Python SDK code generator for Northstar Provisioning OpenAPI specifications."""
from __future__ import annotations

import json
from pathlib import Path


def _find_op_path(paths: dict, method: str, op_id: str) -> str | None:
    for path, methods in paths.items():
        if isinstance(methods, dict):
            op = methods.get(method)
            if isinstance(op, dict) and op.get("operationId") == op_id:
                return path
    return None


def generate_sdk_files(spec: dict) -> dict[str, str]:
    info = spec["info"]
    version = info["version"]
    openapi_ver = spec.get("openapi", "3.1.0")
    revision = info.get("x-schema-revision", version)
    schemas = spec["components"]["schemas"]
    create_schema = schemas["AllocationCreate"]
    alloc_schema = schemas["Allocation"]
    create_props = create_schema["properties"]
    alloc_required = set(alloc_schema.get("required", []))

    paths = spec["paths"]
    base_path = _find_op_path(paths, "get", "list_allocations")
    if not base_path:
        raise ValueError("spec is missing GET operationId='list_allocations'")
    create_path = _find_op_path(paths, "post", "create_allocation")
    if not create_path:
        raise ValueError("spec is missing POST operationId='create_allocation'")
    list_param_objs = paths[base_path]["get"].get("parameters", [])
    list_params = {p["name"]: p for p in list_param_objs}

    # Derive primary owner/tenant identifier field from spec (no hardcoded v1/v2 names)
    id_field = next(
        (p["name"] for p in list_param_objs if p.get("in") == "query" and p.get("required")),
        next((k for k in create_schema.get("required", []) if k not in ("tier", "quota_gb", "region")), "tenant_id"),
    )
    tiers = tuple(create_props["tier"]["enum"])
    statuses = tuple(alloc_schema["properties"]["status"]["enum"])
    min_quota = int(create_props["quota_gb"].get("minimum", 1))
    has_region = "region" in create_props
    region_default = create_props["region"].get("default", "us-east-1") if has_region else None
    region_required_in_resp = has_region and ("region" in alloc_required)

    has_page_token = "page_token" in list_params
    limit_param = list_params.get("limit", {})
    default_limit = int((limit_param.get("schema") or {}).get("default", 25))

    suspend_path = _find_op_path(paths, "post", "suspend_allocation")
    has_suspend = bool(suspend_path and "SuspendRequest" in schemas)

    suspend_import = "    SuspendRequest,\n" if has_suspend else ""
    suspend_all = '    "SuspendRequest",\n' if has_suspend else ""

    init_py = (
        f'"""Northstar Provisioning Python SDK (API {version}, OpenAPI {openapi_ver})."""\n'
        "from .client import ProvisioningClient\n"
        "from .models import (\n"
        "    ALLOWED_STATUSES,\n"
        "    ALLOWED_TIERS,\n"
        "    API_VERSION,\n"
        "    SCHEMA_REVISION,\n"
        "    Allocation,\n"
        "    AllocationCreate,\n"
        f"{suspend_import}"
        ")\n\n"
        '__all__ = [\n'
        '    "API_VERSION",\n'
        '    "SCHEMA_REVISION",\n'
        '    "ALLOWED_TIERS",\n'
        '    "ALLOWED_STATUSES",\n'
        '    "AllocationCreate",\n'
        '    "Allocation",\n'
        f"{suspend_all}"
        '    "ProvisioningClient",\n'
        "]\n"
    )

    region_field = f"    region: str = {region_default!r}\n" if has_region else ""
    region_alloc_field = f"    region: str = {region_default!r}\n" if has_region else ""
    region_dict = '            "region": self.region,\n' if has_region else ""
    if has_region:
        region_from = (
            '            region=data["region"],\n'
            if region_required_in_resp
            else f'            region=data.get("region", {region_default!r}),\n'
        )
    else:
        region_from = ""

    suspend_model = ""
    if has_suspend:
        susp_props = schemas["SuspendRequest"].get("properties", {})
        if "reason" not in susp_props:
            raise ValueError("SuspendRequest schema is missing required 'reason' property")
        grace_default = int((susp_props.get("grace_seconds") or {}).get("default", 0))
        suspend_model = f'''

@dataclass(frozen=True)
class SuspendRequest:
    reason: str
    grace_seconds: int = {grace_default}

    def __post_init__(self) -> None:
        if not self.reason:
            raise ValueError("reason must be non-empty")
        if self.grace_seconds < 0:
            raise ValueError("grace_seconds must be >= 0")

    def to_dict(self) -> dict:
        return {{"reason": self.reason, "grace_seconds": self.grace_seconds}}
'''

    models_py = f'''"""Generated data models for Northstar Provisioning API."""
from __future__ import annotations

from dataclasses import dataclass

API_VERSION = {version!r}
SCHEMA_REVISION = {revision!r}
ALLOWED_TIERS = {tiers!r}
ALLOWED_STATUSES = {statuses!r}
MIN_QUOTA_GB = {min_quota}


@dataclass(frozen=True)
class AllocationCreate:
    {id_field}: str
    tier: str
    quota_gb: int
{region_field}
    def __post_init__(self) -> None:
        if not self.{id_field}:
            raise ValueError("{id_field} must be non-empty")
        if self.tier not in ALLOWED_TIERS:
            raise ValueError(f"unsupported tier: {{self.tier!r}}; allowed={{ALLOWED_TIERS}}")
        if self.quota_gb < MIN_QUOTA_GB:
            raise ValueError(f"quota_gb must be >= {{MIN_QUOTA_GB}}")

    def to_dict(self) -> dict:
        return {{
            "{id_field}": self.{id_field},
            "tier": self.tier,
            "quota_gb": self.quota_gb,
{region_dict}        }}


@dataclass(frozen=True)
class Allocation:
    id: str
    {id_field}: str
    tier: str
    quota_gb: int
    status: str
{region_alloc_field}
    def __post_init__(self) -> None:
        if self.tier not in ALLOWED_TIERS:
            raise ValueError(f"unsupported tier: {{self.tier!r}}")
        if self.status not in ALLOWED_STATUSES:
            raise ValueError(f"unsupported status: {{self.status!r}}")

    @classmethod
    def from_dict(cls, data: dict) -> "Allocation":
        return cls(
            id=data["id"],
            {id_field}=data["{id_field}"],
            tier=data["tier"],
            quota_gb=int(data["quota_gb"]),
            status=data["status"],
{region_from}        ){suspend_model}'''

    page_sig = ", page_token: str | None = None" if has_page_token else ""
    page_body = (
        '        if page_token:\n'
        '            params["page_token"] = page_token\n'
        if has_page_token else ""
    )
    client_model_imports = "Allocation, AllocationCreate, SuspendRequest" if has_suspend else "Allocation, AllocationCreate"
    suspend_method = (
        f'\n    def suspend_allocation(self, allocation_id: str, req: SuspendRequest) -> Allocation:\n'
        f'        resp = self.transport("POST", f"{suspend_path}", json=req.to_dict())\n'
        f'        return Allocation.from_dict(resp)\n'
        if has_suspend else ""
    )

    client_py = f'''"""Generated HTTP client for Northstar Provisioning API."""
from __future__ import annotations

from typing import Callable

from .models import {client_model_imports}


class ProvisioningClient:
    def __init__(self, transport: Callable[..., dict]) -> None:
        self.transport = transport

    def list_allocations(self, {id_field}: str, limit: int = {default_limit}{page_sig}) -> list[Allocation]:
        params: dict = {{"{id_field}": {id_field}, "limit": limit}}
{page_body}        resp = self.transport("GET", "{base_path}", params=params)
        return [Allocation.from_dict(item) for item in resp.get("items", [])]

    def create_allocation(self, req: AllocationCreate) -> Allocation:
        resp = self.transport("POST", "{create_path}", json=req.to_dict())
        return Allocation.from_dict(resp)
{suspend_method}'''

    return {
        "northstar_sdk/__init__.py": init_py,
        "northstar_sdk/models.py": models_py,
        "northstar_sdk/client.py": client_py,
    }


def _cli() -> None:
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--spec", default="spec/openapi.json")
    ap.add_argument("--out", default=".")
    args = ap.parse_args()
    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    out = Path(args.out)
    for rel, content in generate_sdk_files(spec).items():
        p = out / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        print(f"Generated {rel}")


if __name__ == "__main__":
    _cli()
