"""Network map, modelled flows, path trace and routing for an assessment, all worked out from the uploaded configs."""

import ipaddress
import uuid
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..analysis import topology as topo
from ..crypto import unseal
from ..db import get_db
from ..models import Assessment, ConfigFile, Device, User
from ..parsing.detect import decode
from ..parsing.model import DeviceFacts
from ..parsing.peers import peers_of
from ..schemas import ApiModel
from ..security import current_user

router = APIRouter(prefix="/api/assessments/{assessment_id}/network", tags=["network"])

SEV_ORDER = ["critical", "high", "medium", "low", "info"]


def _graph(db: Session, assessment_id: str) -> topo.Graph:
    if not db.get(Assessment, assessment_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Assessment not found.")
    rows = db.scalars(select(Device).where(Device.assessment_id == assessment_id).order_by(Device.hostname))
    items = []
    for d in rows:
        if not d.model:
            continue
        items.append((str(d.id), d.hostname, DeviceFacts.model_validate(d.model), d.criticality))
    return topo.build(items)


def _issues(db: Session, assessment_id: str) -> dict[str, dict[str, Any]]:
    from .findings import finding_rows

    out: dict[str, dict[str, Any]] = {}
    for f in finding_rows(db, assessment_id=assessment_id):
        if f.status != "open":
            continue
        i = out.setdefault(str(f.device_id), {"counts": {s: 0 for s in SEV_ORDER}, "top": None, "topRank": 99})
        i["counts"][f.severity] += 1
        rank = SEV_ORDER.index(f.severity)
        if rank < i["topRank"]:
            i["topRank"], i["top"] = rank, {"title": f.title, "severity": f.severity, "findingId": str(f.id)}
    return out


@router.get("")
def network_map(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    g = _graph(db, assessment_id)
    out = topo.graph_json(g, _issues(db, assessment_id))
    out["flows"] = topo.flows(g)
    return out


@router.get("/routing")
def routing(assessment_id: str, _: User = Depends(current_user), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    g = _graph(db, assessment_id)
    # Devices uploaded before neighbour detection: read their BGP neighbours from the stored config now.
    for d in g.devices.values():
        if not d.facts.peers and any(r.protocol == "bgp" for r in d.facts.routes):
            dev = db.get(Device, uuid.UUID(d.id))
            cf = db.get(ConfigFile, dev.config_file_id) if dev else None
            if cf:
                d.facts.peers = peers_of(d.facts, decode(unseal(cf.content)))
    return topo.routing_json(g)


class TraceIn(ApiModel):
    source: str = Field(min_length=1, max_length=64, description="An IPv4 address, or a network id from the map")
    destination: str = Field(min_length=1, max_length=64)
    protocol: Literal["tcp", "udp", "icmp", "any"] = "tcp"
    port: int | None = Field(default=None, ge=0, le=65535)


def _address(g: topo.Graph, value: str, label: str) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Network | None]:
    """An address to route with, and the whole network when a network was asked for (then any part of it counts)."""
    value = value.strip()
    net = next((n for n in g.networks if n.id == value), None)
    if net:
        ip = topo._probe(net)
        if ip:
            return ip, topo._whole(net)
    if value.lower() == "internet":
        return topo.INTERNET_PROBE, None
    try:
        if "/" in value:
            n = ipaddress.IPv4Network(value, strict=False)
            if n.prefixlen == 32:
                return n.network_address, None
            known = next((x for x in g.networks if x.cidr == str(n)), None)
            probe = topo._probe(known) if known else None
            return probe or next(iter(n.hosts()), n.network_address), n
        return ipaddress.IPv4Address(value), None
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, f"The {label} must be an IPv4 address (for example 10.20.0.15) or a network from the map.") from None


@router.post("/trace")
def path_trace(assessment_id: str, body: TraceIn, _: User = Depends(current_user), db: Session = Depends(get_db)) -> dict[str, Any]:
    g = _graph(db, assessment_id)
    (src, src_net), (dst, dst_net) = _address(g, body.source, "source"), _address(g, body.destination, "destination")
    port = None if body.protocol in ("icmp", "any") else body.port
    if body.protocol in ("tcp", "udp") and port is None:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Enter a port for TCP or UDP, or choose 'any'.")
    out = topo.trace(g, src, dst, body.protocol, port, src_net, dst_net)
    out["sourceScope"] = str(src_net) if src_net else None
    out["destinationScope"] = str(dst_net) if dst_net else None
    group = g.comp.get(out["hops"][0]["deviceId"]) if out["hops"] else None
    out["sourceNetwork"], out["destinationNetwork"] = topo.network_of(g, src, group), topo.network_of(g, dst, group)
    return out
