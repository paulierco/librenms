"""Pre-compiled static numeric OIDs for IF-MIB & ifXTable."""

from __future__ import annotations

from enum import Enum

Oid = tuple[int, ...]

# IF-MIB::ifTable (1.3.6.1.2.1.2.2.1.*)
IF_TABLE_PREFIX: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1)
IF_SPEED: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 5)
IF_ADMIN_STATUS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 7)
IF_OPER_STATUS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 8)
IF_IN_OCTETS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 10)
IF_IN_UCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 11)
IF_IN_NUCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 12)
IF_IN_DISCARDS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 13)
IF_IN_ERRORS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 14)
IF_IN_UNKNOWN_PROTOS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 15)
IF_OUT_OCTETS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 16)
IF_OUT_UCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 17)
IF_OUT_NUCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 18)
IF_OUT_DISCARDS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 19)
IF_OUT_ERRORS: Oid = (1, 3, 6, 1, 2, 1, 2, 2, 1, 20)

# IF-MIB::ifXTable (1.3.6.1.2.1.31.1.1.1.*)
IF_X_TABLE_PREFIX: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1)
IF_IN_MULTICAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 2)
IF_IN_BROADCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 3)
IF_OUT_MULTICAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 4)
IF_OUT_BROADCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 5)
IF_HC_IN_OCTETS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6)
IF_HC_IN_UCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 7)
IF_HC_IN_MULTICAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 8)
IF_HC_IN_BROADCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 9)
IF_HC_OUT_OCTETS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10)
IF_HC_OUT_UCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 11)
IF_HC_OUT_MULTICAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 12)
IF_HC_OUT_BROADCAST_PKTS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 13)
IF_HIGH_SPEED: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15)
IF_ALIAS: Oid = (1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18)

WALK_GROUPS_V2C: tuple[tuple[Oid, ...], ...] = (
    (
        IF_HC_IN_OCTETS,
        IF_HC_OUT_OCTETS,
        IF_HC_IN_UCAST_PKTS,
        IF_HC_OUT_UCAST_PKTS,
        IF_HIGH_SPEED,
    ),
    (
        IF_HC_IN_MULTICAST_PKTS,
        IF_HC_IN_BROADCAST_PKTS,
        IF_HC_OUT_MULTICAST_PKTS,
        IF_HC_OUT_BROADCAST_PKTS,
        IF_ALIAS,
    ),
    (
        IF_ADMIN_STATUS,
        IF_OPER_STATUS,
        IF_IN_ERRORS,
        IF_OUT_ERRORS,
        IF_IN_DISCARDS,
        IF_OUT_DISCARDS,
        IF_IN_UNKNOWN_PROTOS,
    ),
    (
        IF_IN_OCTETS,
        IF_OUT_OCTETS,
        IF_IN_UCAST_PKTS,
        IF_OUT_UCAST_PKTS,
        IF_IN_NUCAST_PKTS,
        IF_OUT_NUCAST_PKTS,
        IF_SPEED,
    ),
)

WALK_GROUPS_V1: tuple[tuple[Oid, ...], ...] = (
    (
        IF_ADMIN_STATUS,
        IF_OPER_STATUS,
        IF_IN_OCTETS,
        IF_OUT_OCTETS,
        IF_SPEED,
    ),
    (
        IF_IN_ERRORS,
        IF_OUT_ERRORS,
        IF_IN_DISCARDS,
        IF_OUT_DISCARDS,
        IF_IN_UCAST_PKTS,
        IF_OUT_UCAST_PKTS,
        IF_IN_NUCAST_PKTS,
        IF_OUT_NUCAST_PKTS,
        IF_IN_UNKNOWN_PROTOS,
    ),
)


class PortOidKind(Enum):
    IF_SPEED = 1
    IF_ADMIN_STATUS = 2
    IF_OPER_STATUS = 3
    IF_IN_OCTETS = 4
    IF_IN_UCAST_PKTS = 5
    IF_IN_NUCAST_PKTS = 6
    IF_IN_DISCARDS = 7
    IF_IN_ERRORS = 8
    IF_IN_UNKNOWN_PROTOS = 9
    IF_OUT_OCTETS = 10
    IF_OUT_UCAST_PKTS = 11
    IF_OUT_NUCAST_PKTS = 12
    IF_OUT_DISCARDS = 13
    IF_OUT_ERRORS = 14
    IF_IN_MULTICAST_PKTS = 15
    IF_IN_BROADCAST_PKTS = 16
    IF_OUT_MULTICAST_PKTS = 17
    IF_OUT_BROADCAST_PKTS = 18
    IF_HC_IN_OCTETS = 19
    IF_HC_IN_UCAST_PKTS = 20
    IF_HC_IN_MULTICAST_PKTS = 21
    IF_HC_IN_BROADCAST_PKTS = 22
    IF_HC_OUT_OCTETS = 23
    IF_HC_OUT_UCAST_PKTS = 24
    IF_HC_OUT_MULTICAST_PKTS = 25
    IF_HC_OUT_BROADCAST_PKTS = 26
    IF_HIGH_SPEED = 27
    IF_ALIAS = 28


_IF_TABLE_COLS: dict[int, PortOidKind] = {
    5: PortOidKind.IF_SPEED,
    7: PortOidKind.IF_ADMIN_STATUS,
    8: PortOidKind.IF_OPER_STATUS,
    10: PortOidKind.IF_IN_OCTETS,
    11: PortOidKind.IF_IN_UCAST_PKTS,
    12: PortOidKind.IF_IN_NUCAST_PKTS,
    13: PortOidKind.IF_IN_DISCARDS,
    14: PortOidKind.IF_IN_ERRORS,
    15: PortOidKind.IF_IN_UNKNOWN_PROTOS,
    16: PortOidKind.IF_OUT_OCTETS,
    17: PortOidKind.IF_OUT_UCAST_PKTS,
    18: PortOidKind.IF_OUT_NUCAST_PKTS,
    19: PortOidKind.IF_OUT_DISCARDS,
    20: PortOidKind.IF_OUT_ERRORS,
}

_IF_X_TABLE_COLS: dict[int, PortOidKind] = {
    2: PortOidKind.IF_IN_MULTICAST_PKTS,
    3: PortOidKind.IF_IN_BROADCAST_PKTS,
    4: PortOidKind.IF_OUT_MULTICAST_PKTS,
    5: PortOidKind.IF_OUT_BROADCAST_PKTS,
    6: PortOidKind.IF_HC_IN_OCTETS,
    7: PortOidKind.IF_HC_IN_UCAST_PKTS,
    8: PortOidKind.IF_HC_IN_MULTICAST_PKTS,
    9: PortOidKind.IF_HC_IN_BROADCAST_PKTS,
    10: PortOidKind.IF_HC_OUT_OCTETS,
    11: PortOidKind.IF_HC_OUT_UCAST_PKTS,
    12: PortOidKind.IF_HC_OUT_MULTICAST_PKTS,
    13: PortOidKind.IF_HC_OUT_BROADCAST_PKTS,
    15: PortOidKind.IF_HIGH_SPEED,
    18: PortOidKind.IF_ALIAS,
}


def classify_port_oid(oid: Oid) -> tuple[PortOidKind, int] | None:
    """Fast O(1) classifier mapping a polled OID to (PortOidKind, ifIndex)."""
    n = len(oid)
    if n == 11 and oid[:9] == IF_TABLE_PREFIX:
        kind = _IF_TABLE_COLS.get(oid[9])
        return (kind, oid[10]) if kind is not None else None
    if n == 12 and oid[:10] == IF_X_TABLE_PREFIX:
        kind = _IF_X_TABLE_COLS.get(oid[10])
        return (kind, oid[11]) if kind is not None else None
    return None


def oid_starts_with(oid: Oid, prefix: Oid) -> bool:
    return len(oid) >= len(prefix) and oid[: len(prefix)] == prefix
