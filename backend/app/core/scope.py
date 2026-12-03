"""Scan scope: the address ranges of the configured networks, and nothing else.

Every capture / probe / screenshot / domain port scan asks :func:`load_scope` whether an IP may
be touched. A host name never takes part: whatever a name resolves to, only the device IP is
checked, and an IP outside the ranges is skipped and recorded as "out of scope", never contacted.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..models import Network
from ..netutils import AddressSet, TargetError, is_hostname, split_specs

OUT_OF_SCOPE = "out of scope"
HOSTNAME_TARGET_ERROR = ("Host names are not accepted as targets (a name can point to another server); "
                         "give IP addresses, ranges, CIDRs or devices")


@dataclass(frozen=True)
class Scope:
    """Ranges of every configured (non-archived) network, by network id."""

    networks: dict[int, tuple[str, AddressSet]] = field(default_factory=dict)

    def reason(self, ip: str, network_id: int | None = None) -> str | None:
        """None when ``ip`` may be touched; otherwise why not ("out of scope (...)").

        With ``network_id`` (the device's network) the IP must lie in that network's ranges, so a
        device is never reached through another site's overlapping range.
        """
        if network_id is not None and network_id in self.networks:
            name, ranges = self.networks[network_id]
            return None if ip in ranges else f"{OUT_OF_SCOPE} (not inside the ranges of network {name})"
        if any(ip in ranges for _, ranges in self.networks.values()):
            return None
        return f"{OUT_OF_SCOPE} (not inside any configured network range)"

    def allows(self, ip: str, network_id: int | None = None) -> bool:
        return self.reason(ip, network_id) is None


def load_scope(db: Session) -> Scope:
    nets: dict[int, tuple[str, AddressSet]] = {}
    for net in db.scalars(select(Network).where(Network.archived_at.is_(None))).all():
        try:
            nets[net.id] = (net.name, AddressSet.from_specs(net.cidr))
        except TargetError:
            continue  # invalid stored CIDR: contributes nothing, so nothing in it is reachable
    return Scope(nets)


def in_scope(db: Session, ip: str, network_id: int | None = None) -> bool:
    """Is ``ip`` inside the configured ranges (of ``network_id`` when given)?"""
    return load_scope(db).allows(ip, network_id)


def parse_ip_targets(spec: str) -> AddressSet:
    """IPs / ranges / CIDRs only. A host name is refused (never resolved), with a clear message."""
    # IP ranges ("10.0.0.1-20") also match the host-name pattern; a name has a letter in it.
    if any(is_hostname(s) and any(c.isalpha() for c in s) for s in split_specs(spec)):
        raise TargetError(HOSTNAME_TARGET_ERROR)
    return AddressSet.from_specs(spec)
