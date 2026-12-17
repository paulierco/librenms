//! Pre-compiled static numeric OIDs for IF-MIB & ifXTable.
//! Static numeric OIDs avoid Net-SNMP text MIB parsing at runtime.

// IF-MIB::ifTable (1.3.6.1.2.1.2.2.1.*)
pub const IF_SPEED: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 5];
pub const IF_ADMIN_STATUS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 7];
pub const IF_OPER_STATUS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 8];
pub const IF_IN_OCTETS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 10];
pub const IF_IN_UCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 11];
pub const IF_IN_NUCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 12];
pub const IF_IN_DISCARDS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 13];
pub const IF_IN_ERRORS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 14];
pub const IF_IN_UNKNOWN_PROTOS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 15];
pub const IF_OUT_OCTETS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 16];
pub const IF_OUT_UCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 17];
pub const IF_OUT_NUCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 18];
pub const IF_OUT_DISCARDS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 19];
pub const IF_OUT_ERRORS: &[u64] = &[1, 3, 6, 1, 2, 1, 2, 2, 1, 20];

// IF-MIB::ifXTable (1.3.6.1.2.1.31.1.1.1.*)
pub const IF_IN_MULTICAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 2];
pub const IF_IN_BROADCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 3];
pub const IF_OUT_MULTICAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 4];
pub const IF_OUT_BROADCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 5];
pub const IF_HC_IN_OCTETS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6];
pub const IF_HC_IN_UCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 7];
pub const IF_HC_IN_MULTICAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 8];
pub const IF_HC_IN_BROADCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 9];
pub const IF_HC_OUT_OCTETS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10];
pub const IF_HC_OUT_UCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 11];
pub const IF_HC_OUT_MULTICAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 12];
pub const IF_HC_OUT_BROADCAST_PKTS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 13];
pub const IF_HIGH_SPEED: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15];
pub const IF_ALIAS: &[u64] = &[1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18];

/// Column groups sized to pack multiple MIB columns per GETBULK PDU while staying
/// comfortably below standard 1500-byte Ethernet MTU.
pub const WALK_GROUPS_V2C: &[&[&[u64]]] = &[
    // Group 1: High-capacity 64-bit traffic counters
    &[
        IF_HC_IN_OCTETS,
        IF_HC_OUT_OCTETS,
        IF_HC_IN_UCAST_PKTS,
        IF_HC_OUT_UCAST_PKTS,
        IF_HIGH_SPEED,
    ],
    // Group 2: High-capacity multicast/broadcast & alias
    &[
        IF_HC_IN_MULTICAST_PKTS,
        IF_HC_IN_BROADCAST_PKTS,
        IF_HC_OUT_MULTICAST_PKTS,
        IF_HC_OUT_BROADCAST_PKTS,
        IF_ALIAS,
    ],
    // Group 3: Status, errors, discards, unknown protos
    &[
        IF_ADMIN_STATUS,
        IF_OPER_STATUS,
        IF_IN_ERRORS,
        IF_OUT_ERRORS,
        IF_IN_DISCARDS,
        IF_OUT_DISCARDS,
        IF_IN_UNKNOWN_PROTOS,
    ],
    // Group 4: 32-bit fallback octets/pkts & non-unicast + ifSpeed
    &[
        IF_IN_OCTETS,
        IF_OUT_OCTETS,
        IF_IN_UCAST_PKTS,
        IF_OUT_UCAST_PKTS,
        IF_IN_NUCAST_PKTS,
        IF_OUT_NUCAST_PKTS,
        IF_SPEED,
    ],
];

/// SNMPv1 devices only support 32-bit ifTable columns.
pub const WALK_GROUPS_V1: &[&[&[u64]]] = &[
    &[
        IF_ADMIN_STATUS,
        IF_OPER_STATUS,
        IF_IN_OCTETS,
        IF_OUT_OCTETS,
        IF_SPEED,
    ],
    &[
        IF_IN_ERRORS,
        IF_OUT_ERRORS,
        IF_IN_DISCARDS,
        IF_OUT_DISCARDS,
        IF_IN_UCAST_PKTS,
        IF_OUT_UCAST_PKTS,
        IF_IN_NUCAST_PKTS,
        IF_OUT_NUCAST_PKTS,
        IF_IN_UNKNOWN_PROTOS,
    ],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortOidKind {
    IfSpeed,
    IfAdminStatus,
    IfOperStatus,
    IfInOctets,
    IfInUcastPkts,
    IfInNUcastPkts,
    IfInDiscards,
    IfInErrors,
    IfInUnknownProtos,
    IfOutOctets,
    IfOutUcastPkts,
    IfOutNUcastPkts,
    IfOutDiscards,
    IfOutErrors,
    IfInMulticastPkts,
    IfInBroadcastPkts,
    IfOutMulticastPkts,
    IfOutBroadcastPkts,
    IfHcInOctets,
    IfHcInUcastPkts,
    IfHcInMulticastPkts,
    IfHcInBroadcastPkts,
    IfHcOutOctets,
    IfHcOutUcastPkts,
    IfHcOutMulticastPkts,
    IfHcOutBroadcastPkts,
    IfHighSpeed,
    IfAlias,
}

/// Fast O(1) prefix matcher that classifies a polled OID and extracts its trailing `ifIndex`.
pub fn classify_port_oid(oid: &[u64]) -> Option<(PortOidKind, u64)> {
    // ifTable: 1.3.6.1.2.1.2.2.1.<col>.<ifIndex> (len == 11)
    if oid.len() == 11 && oid[..9] == [1, 3, 6, 1, 2, 1, 2, 2, 1] {
        let kind = match oid[9] {
            5 => PortOidKind::IfSpeed,
            7 => PortOidKind::IfAdminStatus,
            8 => PortOidKind::IfOperStatus,
            10 => PortOidKind::IfInOctets,
            11 => PortOidKind::IfInUcastPkts,
            12 => PortOidKind::IfInNUcastPkts,
            13 => PortOidKind::IfInDiscards,
            14 => PortOidKind::IfInErrors,
            15 => PortOidKind::IfInUnknownProtos,
            16 => PortOidKind::IfOutOctets,
            17 => PortOidKind::IfOutUcastPkts,
            18 => PortOidKind::IfOutNUcastPkts,
            19 => PortOidKind::IfOutDiscards,
            20 => PortOidKind::IfOutErrors,
            _ => return None,
        };
        return Some((kind, oid[10]));
    }

    // ifXTable: 1.3.6.1.2.1.31.1.1.1.<col>.<ifIndex> (len == 12)
    if oid.len() == 12 && oid[..10] == [1, 3, 6, 1, 2, 1, 31, 1, 1, 1] {
        let kind = match oid[10] {
            2 => PortOidKind::IfInMulticastPkts,
            3 => PortOidKind::IfInBroadcastPkts,
            4 => PortOidKind::IfOutMulticastPkts,
            5 => PortOidKind::IfOutBroadcastPkts,
            6 => PortOidKind::IfHcInOctets,
            7 => PortOidKind::IfHcInUcastPkts,
            8 => PortOidKind::IfHcInMulticastPkts,
            9 => PortOidKind::IfHcInBroadcastPkts,
            10 => PortOidKind::IfHcOutOctets,
            11 => PortOidKind::IfHcOutUcastPkts,
            12 => PortOidKind::IfHcOutMulticastPkts,
            13 => PortOidKind::IfHcOutBroadcastPkts,
            15 => PortOidKind::IfHighSpeed,
            18 => PortOidKind::IfAlias,
            _ => return None,
        };
        return Some((kind, oid[11]));
    }

    None
}
