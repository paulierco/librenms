"""Zero-dependency ASN.1 BER encoder/decoder for SNMPv1, SNMPv2c, and SNMPv3 PDUs."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import struct
from typing import Any

# Universal tags
TAG_INTEGER = 0x02
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQUENCE = 0x30

# SNMP application tags
TAG_IP_ADDRESS = 0x40
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
TAG_OPAQUE = 0x44
TAG_COUNTER64 = 0x46

# SNMPv2 exception tags
TAG_NO_SUCH_OBJECT = 0x80
TAG_NO_SUCH_INSTANCE = 0x81
TAG_END_OF_MIB_VIEW = 0x82

# SNMP PDU tags
PDU_GET_REQUEST = 0xA0
PDU_GET_NEXT_REQUEST = 0xA1
PDU_GET_RESPONSE = 0xA2
PDU_GET_BULK_REQUEST = 0xA5
PDU_REPORT = 0xA8

Oid = tuple[int, ...]


class BerError(ValueError):
    """Raised on malformed ASN.1 BER or SNMP packets."""


@dataclass(slots=True)
class SnmpValue:
    tag: int
    value: Any = None

    def is_end_of_mib(self) -> bool:
        return self.tag == TAG_END_OF_MIB_VIEW

    def is_exception(self) -> bool:
        return self.tag in (
            TAG_NO_SUCH_OBJECT,
            TAG_NO_SUCH_INSTANCE,
            TAG_END_OF_MIB_VIEW,
            TAG_NULL,
        )

    def as_u64(self) -> int | None:
        if self.tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
            return int(self.value)
        if self.tag == TAG_INTEGER and isinstance(self.value, int) and self.value >= 0:
            return self.value
        return None

    def as_i64(self) -> int | None:
        if self.tag in (
            TAG_INTEGER,
            TAG_COUNTER32,
            TAG_GAUGE32,
            TAG_TIMETICKS,
            TAG_COUNTER64,
        ):
            return int(self.value)
        return None

    def as_f64(self) -> float | None:
        if self.tag in (
            TAG_INTEGER,
            TAG_COUNTER32,
            TAG_GAUGE32,
            TAG_TIMETICKS,
            TAG_COUNTER64,
        ):
            return float(self.value)
        if self.tag == TAG_OCTET_STRING and isinstance(self.value, (bytes, bytearray)):
            try:
                text = self.value.decode("utf-8", errors="ignore").strip().rstrip("%")
                return float(text)
            except ValueError:
                return None
        return None

    def as_string(self) -> str | None:
        if self.tag == TAG_OCTET_STRING and isinstance(self.value, (bytes, bytearray)):
            return self.value.decode("utf-8", errors="replace").strip("\x00")
        return None


@dataclass(slots=True)
class VarBind:
    oid: Oid
    value: SnmpValue


@dataclass(slots=True)
class SnmpPdu:
    pdu_type: int
    request_id: int
    error_status: int
    error_index: int
    varbinds: list[VarBind]


@dataclass(slots=True)
class SnmpMessage:
    version: int
    community: bytes
    pdu: SnmpPdu


def encode_length(length: int) -> bytes:
    if length < 0x80:
        return bytes((length,))
    if length <= 0xFF:
        return bytes((0x81, length))
    if length <= 0xFFFF:
        return struct.pack("!BH", 0x82, length)
    if length <= 0xFFFFFF:
        return bytes((0x83, (length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF))
    return struct.pack("!BI", 0x84, length)


def encode_tlv(tag: int, body: bytes) -> bytes:
    return bytes((tag,)) + encode_length(len(body)) + body


def encode_integer(val: int, tag: int = TAG_INTEGER) -> bytes:
    if val == 0:
        body = b"\x00"
    elif val > 0:
        nbytes = (val.bit_length() + 8) // 8
        body = val.to_bytes(nbytes, "big", signed=False)
    else:
        nbytes = ((val.bit_length() + 8) // 8) or 1
        while True:
            try:
                body = val.to_bytes(nbytes, "big", signed=True)
                break
            except OverflowError:
                nbytes += 1
        while len(body) > 1 and body[0] == 0xFF and (body[1] & 0x80):
            body = body[1:]
    return encode_tlv(tag, body)


def encode_unsigned(val: int, tag: int) -> bytes:
    if val < 0:
        raise BerError(f"negative value {val} for unsigned ASN.1 tag 0x{tag:02x}")
    if val == 0:
        return encode_tlv(tag, b"\x00")
    nbytes = (val.bit_length() + 8) // 8
    return encode_tlv(tag, val.to_bytes(nbytes, "big", signed=False))


def encode_octet_string(data: bytes) -> bytes:
    return encode_tlv(TAG_OCTET_STRING, data)


@lru_cache(maxsize=4096)
def encode_oid(oid: Oid) -> bytes:
    if len(oid) < 2:
        raise BerError(f"OID must have >= 2 arcs: {oid}")
    out = bytearray()
    out.append(oid[0] * 40 + oid[1])
    for arc in oid[2:]:
        if arc < 0x80:
            out.append(arc)
        else:
            chunks = [arc & 0x7F]
            arc >>= 7
            while arc:
                chunks.append((arc & 0x7F) | 0x80)
                arc >>= 7
            chunks.reverse()
            out.extend(chunks)
    return encode_tlv(TAG_OID, bytes(out))


def encode_value(val: SnmpValue) -> bytes:
    t = val.tag
    if t == TAG_NULL:
        return b"\x05\x00"
    if t == TAG_INTEGER:
        return encode_integer(int(val.value), TAG_INTEGER)
    if t == TAG_OCTET_STRING:
        raw = (
            val.value.encode("utf-8")
            if isinstance(val.value, str)
            else bytes(val.value)
        )
        return encode_octet_string(raw)
    if t == TAG_OID:
        return encode_oid(tuple(val.value))
    if t in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return encode_unsigned(int(val.value), t)
    if t in (TAG_IP_ADDRESS, TAG_OPAQUE):
        return encode_tlv(t, bytes(val.value))
    if t in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
        return bytes((t, 0))
    raise BerError(f"unsupported SnmpValue tag 0x{t:02x}")


def encode_varbind(vb: VarBind) -> bytes:
    return encode_tlv(TAG_SEQUENCE, encode_oid(vb.oid) + encode_value(vb.value))


def encode_pdu(pdu: SnmpPdu) -> bytes:
    vbs = b"".join(encode_varbind(vb) for vb in pdu.varbinds)
    body = (
        encode_integer(pdu.request_id)
        + encode_integer(pdu.error_status)
        + encode_integer(pdu.error_index)
        + encode_tlv(TAG_SEQUENCE, vbs)
    )
    return encode_tlv(pdu.pdu_type, body)


def encode_v1_v2c_message(version: int, community: bytes, pdu: SnmpPdu) -> bytes:
    body = encode_integer(version) + encode_octet_string(community) + encode_pdu(pdu)
    return encode_tlv(TAG_SEQUENCE, body)


def encode_get_request(
    version: int, community: bytes, request_id: int, oids: list[Oid]
) -> bytes:
    pdu = SnmpPdu(
        pdu_type=PDU_GET_REQUEST,
        request_id=request_id,
        error_status=0,
        error_index=0,
        varbinds=[VarBind(oid, SnmpValue(TAG_NULL)) for oid in oids],
    )
    return encode_v1_v2c_message(version, community, pdu)


def encode_get_next_request(
    version: int, community: bytes, request_id: int, oids: list[Oid]
) -> bytes:
    pdu = SnmpPdu(
        pdu_type=PDU_GET_NEXT_REQUEST,
        request_id=request_id,
        error_status=0,
        error_index=0,
        varbinds=[VarBind(oid, SnmpValue(TAG_NULL)) for oid in oids],
    )
    return encode_v1_v2c_message(version, community, pdu)


def encode_get_bulk_request(
    community: bytes,
    request_id: int,
    non_repeaters: int,
    max_repetitions: int,
    oids: list[Oid],
) -> bytes:
    pdu = SnmpPdu(
        pdu_type=PDU_GET_BULK_REQUEST,
        request_id=request_id,
        error_status=non_repeaters,
        error_index=max_repetitions,
        varbinds=[VarBind(oid, SnmpValue(TAG_NULL)) for oid in oids],
    )
    return encode_v1_v2c_message(1, community, pdu)


def encode_get_response(
    version: int,
    community: bytes,
    request_id: int,
    error_status: int,
    error_index: int,
    varbinds: list[VarBind],
) -> bytes:
    pdu = SnmpPdu(
        pdu_type=PDU_GET_RESPONSE,
        request_id=request_id,
        error_status=error_status,
        error_index=error_index,
        varbinds=varbinds,
    )
    return encode_v1_v2c_message(version, community, pdu)


def read_tlv(data: bytes | memoryview, pos: int) -> tuple[int, int, int, int]:
    """Decode TLV header at pos. Returns (tag, val_start, val_end, next_pos)."""
    n = len(data)
    if pos + 2 > n:
        raise BerError("truncated BER TLV")
    tag = data[pos]
    first_len = data[pos + 1]
    if first_len < 0x80:
        val_start = pos + 2
        length = first_len
    else:
        num_octets = first_len & 0x7F
        if num_octets == 0 or num_octets > 4 or pos + 2 + num_octets > n:
            raise BerError("invalid BER length encoding")
        length = int.from_bytes(data[pos + 2 : pos + 2 + num_octets], "big")
        val_start = pos + 2 + num_octets
    val_end = val_start + length
    if val_end > n:
        raise BerError("BER TLV exceeds packet boundary")
    return tag, val_start, val_end, val_end


def decode_integer_body(data: bytes | memoryview, start: int, end: int) -> int:
    if start >= end:
        return 0
    return int.from_bytes(data[start:end], "big", signed=True)


def decode_unsigned_body(data: bytes | memoryview, start: int, end: int) -> int:
    if start >= end:
        return 0
    return int.from_bytes(data[start:end], "big", signed=False)


def decode_oid_body(data: bytes | memoryview, start: int, end: int) -> Oid:
    if start >= end:
        raise BerError("empty OID")
    first = data[start]
    if first < 40:
        arcs = [0, first]
    elif first < 80:
        arcs = [1, first - 40]
    else:
        arcs = [2, first - 80]
    pos = start + 1
    while pos < end:
        b = data[pos]
        if b < 0x80:
            arcs.append(b)
            pos += 1
        else:
            val = b & 0x7F
            pos += 1
            while pos < end:
                b = data[pos]
                pos += 1
                val = (val << 7) | (b & 0x7F)
                if b < 0x80:
                    break
            arcs.append(val)
    return tuple(arcs)


def decode_value_at(data: bytes | memoryview, pos: int) -> tuple[SnmpValue, int]:
    tag, s, e, nxt = read_tlv(data, pos)
    if tag == TAG_INTEGER:
        return SnmpValue(tag, decode_integer_body(data, s, e)), nxt
    if tag == TAG_OCTET_STRING:
        return SnmpValue(tag, bytes(data[s:e])), nxt
    if tag == TAG_NULL:
        return SnmpValue(tag, None), nxt
    if tag == TAG_OID:
        return SnmpValue(tag, decode_oid_body(data, s, e)), nxt
    if tag in (TAG_COUNTER32, TAG_GAUGE32, TAG_TIMETICKS, TAG_COUNTER64):
        return SnmpValue(tag, decode_unsigned_body(data, s, e)), nxt
    if tag in (TAG_IP_ADDRESS, TAG_OPAQUE):
        return SnmpValue(tag, bytes(data[s:e])), nxt
    if tag in (TAG_NO_SUCH_OBJECT, TAG_NO_SUCH_INSTANCE, TAG_END_OF_MIB_VIEW):
        return SnmpValue(tag, None), nxt
    return SnmpValue(tag, bytes(data[s:e])), nxt


def decode_pdu_at(data: bytes | memoryview, pos: int) -> tuple[SnmpPdu, int]:
    pdu_type, s, e, nxt = read_tlv(data, pos)
    cur = s
    t_req, rs, re_, cur = read_tlv(data, cur)
    if t_req != TAG_INTEGER:
        raise BerError("expected INTEGER request-id")
    request_id = decode_integer_body(data, rs, re_)

    t_es, ess, ese, cur = read_tlv(data, cur)
    if t_es != TAG_INTEGER:
        raise BerError("expected INTEGER error-status")
    error_status = decode_integer_body(data, ess, ese)

    t_ei, eis, eie, cur = read_tlv(data, cur)
    if t_ei != TAG_INTEGER:
        raise BerError("expected INTEGER error-index")
    error_index = decode_integer_body(data, eis, eie)

    t_vbs, vbs_s, vbs_e, _ = read_tlv(data, cur)
    if t_vbs != TAG_SEQUENCE:
        raise BerError("expected SEQUENCE varbind list")

    varbinds: list[VarBind] = []
    vb_pos = vbs_s
    while vb_pos < vbs_e:
        t_vb, vb_s, vb_e, vb_pos = read_tlv(data, vb_pos)
        if t_vb != TAG_SEQUENCE:
            raise BerError("expected SEQUENCE varbind")
        t_oid, oid_s, oid_e, val_pos = read_tlv(data, vb_s)
        if t_oid != TAG_OID:
            raise BerError("expected OID in varbind")
        oid = decode_oid_body(data, oid_s, oid_e)
        val, _ = decode_value_at(data, val_pos)
        varbinds.append(VarBind(oid, val))

    return (
        SnmpPdu(
            pdu_type=pdu_type,
            request_id=request_id,
            error_status=error_status,
            error_index=error_index,
            varbinds=varbinds,
        ),
        nxt,
    )


def decode_v1_v2c_message(packet: bytes) -> SnmpMessage:
    mv = memoryview(packet)
    tag, s, e, _ = read_tlv(mv, 0)
    if tag != TAG_SEQUENCE:
        raise BerError("SNMP message must start with SEQUENCE")
    cur = s

    t_ver, vs, ve, cur = read_tlv(mv, cur)
    if t_ver != TAG_INTEGER:
        raise BerError("expected INTEGER SNMP version")
    version = decode_integer_body(mv, vs, ve)

    t_comm, cs, ce, cur = read_tlv(mv, cur)
    if t_comm != TAG_OCTET_STRING:
        raise BerError("expected OCTET STRING community")
    community = bytes(mv[cs:ce])

    pdu, _ = decode_pdu_at(mv, cur)
    return SnmpMessage(version=version, community=community, pdu=pdu)
