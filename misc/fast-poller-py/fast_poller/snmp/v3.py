"""RFC 3414 / RFC 3826 / RFC 7860 SNMPv3 USM encoder, decoder, and key localization.

Supports MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 authentication and
DES, AES-128, AES-192, AES-256 (standard & Net-SNMP/Cisco -C key extension) privacy,
with RFC 3414 security downgrade rejection on non-Report responses.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import hmac as hmac_mod
import os
import struct
import time

from ..models import (
    SnmpV3AuthAlgo,
    SnmpV3AuthLevel,
    SnmpV3Credentials,
    SnmpV3PrivAlgo,
)
from .ber import (
    PDU_REPORT,
    TAG_INTEGER,
    TAG_OCTET_STRING,
    TAG_SEQUENCE,
    BerError,
    SnmpPdu,
    decode_integer_body,
    decode_pdu_at,
    encode_integer,
    encode_octet_string,
    encode_pdu,
    encode_tlv,
    read_tlv,
)

MSG_FLAG_AUTH = 0x01
MSG_FLAG_PRIV = 0x02
MSG_FLAG_REPORTABLE = 0x04

USM_SECURITY_MODEL = 3

# RFC 3414 USM report OIDs
OID_USM_UNKNOWN_ENGINE_IDS = (1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0)
OID_USM_NOT_IN_TIME_WINDOWS = (1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0)

_AUTH_HASH_SPECS: dict[SnmpV3AuthAlgo, tuple[str, int]] = {
    SnmpV3AuthAlgo.MD5: ("md5", 12),
    SnmpV3AuthAlgo.SHA: ("sha1", 12),
    SnmpV3AuthAlgo.SHA224: ("sha224", 16),
    SnmpV3AuthAlgo.SHA256: ("sha256", 24),
    SnmpV3AuthAlgo.SHA384: ("sha384", 32),
    SnmpV3AuthAlgo.SHA512: ("sha512", 48),
}

_PRIV_KEY_LEN: dict[SnmpV3PrivAlgo, tuple[int, bool]] = {
    SnmpV3PrivAlgo.DES: (16, False),
    SnmpV3PrivAlgo.AES: (16, False),
    SnmpV3PrivAlgo.AES192: (24, False),
    SnmpV3PrivAlgo.AES256: (32, False),
    SnmpV3PrivAlgo.AES192C: (24, True),
    SnmpV3PrivAlgo.AES256C: (32, True),
}


@dataclass(slots=True)
class EngineState:
    engine_id: bytes
    engine_boots: int
    engine_time: int
    synced_at: float

    def estimated_engine_time(self) -> int:
        elapsed = max(0, int(time.monotonic() - self.synced_at))
        return self.engine_time + elapsed


@dataclass(slots=True)
class DecodedV3Message:
    msg_id: int
    msg_flags: int
    engine_id: bytes
    engine_boots: int
    engine_time: int
    username: str
    context_engine_id: bytes
    context_name: bytes
    pdu: SnmpPdu


def _load_ciphers():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:
        raise RuntimeError(
            "SNMPv3 privacy (authPriv) requires the 'cryptography' Python package"
        ) from exc

    try:
        from cryptography.hazmat.decrepit.ciphers import (
            algorithms as decrepit_algorithms,
        )

        triple_des = decrepit_algorithms.TripleDES
    except ImportError:
        triple_des = algorithms.TripleDES
    return Cipher, algorithms, modes, triple_des


@lru_cache(maxsize=1024)
def _password_bytes_to_key(algo: SnmpV3AuthAlgo, pw: bytes) -> bytes:
    if not pw:
        raise BerError("SNMPv3 passphrase cannot be empty")
    hash_name, _ = _AUTH_HASH_SPECS[algo]
    reps = (1_048_576 // len(pw)) + 1
    expanded = (pw * reps)[:1_048_576]
    return hashlib.new(hash_name, expanded).digest()


def _localize_ku(algo: SnmpV3AuthAlgo, ku: bytes, engine_id: bytes) -> bytes:
    hash_name, _ = _AUTH_HASH_SPECS[algo]
    return hashlib.new(hash_name, ku + engine_id + ku).digest()


def password_to_key(algo: SnmpV3AuthAlgo, password: str) -> bytes:
    """RFC 3414 / RFC 7860 Ku: expand password cyclically to 1 MiB and digest."""
    return _password_bytes_to_key(algo, password.encode("utf-8"))


@lru_cache(maxsize=2048)
def localize_key(algo: SnmpV3AuthAlgo, password: str, engine_id: bytes) -> bytes:
    """RFC 3414 / RFC 7860 Kul: H(Ku || engineID || Ku)."""
    ku = password_to_key(algo, password)
    return _localize_ku(algo, ku, engine_id)


@lru_cache(maxsize=2048)
def derive_priv_key(
    auth_algo: SnmpV3AuthAlgo,
    priv_algo: SnmpV3PrivAlgo,
    priv_pass: str,
    engine_id: bytes,
) -> bytes:
    """Derive localized privacy key (including Blumenthal & Cisco/Net-SNMP Reeder -C)."""
    needed_len, is_reeder_ext = _PRIV_KEY_LEN[priv_algo]
    hash_name, _ = _AUTH_HASH_SPECS[auth_algo]
    kul = localize_key(auth_algo, priv_pass, engine_id)
    if len(kul) >= needed_len:
        return kul[:needed_len]

    buf = bytearray(kul)
    if is_reeder_ext:
        # Reeder / Cisco -C key extension: localize(password_to_key(prev_key))
        prev = kul
        while len(buf) < needed_len:
            next_ku = _password_bytes_to_key(auth_algo, prev)
            next_kul = _localize_ku(auth_algo, next_ku, engine_id)
            buf.extend(next_kul)
            prev = next_kul
        return bytes(buf[:needed_len])

    # Standard Blumenthal extension: K = K || H(K)
    while len(buf) < needed_len:
        buf.extend(hashlib.new(hash_name, bytes(buf)).digest())
    return bytes(buf[:needed_len])


def compute_auth_mac(algo: SnmpV3AuthAlgo, kul: bytes, message: bytes) -> bytes:
    """Compute truncated RFC 3414 / RFC 7860 USM authentication MAC."""
    hash_name, trunc_len = _AUTH_HASH_SPECS[algo]
    return hmac_mod.new(kul, message, hash_name).digest()[:trunc_len]


def _encrypt_scoped_pdu(
    priv_algo: SnmpV3PrivAlgo,
    priv_key: bytes,
    engine_boots: int,
    engine_time: int,
    plaintext: bytes,
) -> tuple[bytes, bytes]:
    Cipher, algorithms, modes, triple_des = _load_ciphers()
    salt = os.urandom(8)

    if priv_algo == SnmpV3PrivAlgo.DES:
        des_key = priv_key[:8]
        pre_iv = priv_key[8:16]
        iv = bytes(a ^ b for a, b in zip(pre_iv, salt))
        pad_len = (8 - (len(plaintext) % 8)) % 8
        padded = plaintext + (b"\x00" * pad_len)
        # Single-DES with 8-byte key K is mathematically identical to 3DES(K||K||K)
        cipher = Cipher(triple_des(des_key * 3), modes.CBC(iv))
        enc = cipher.encryptor()
        return enc.update(padded) + enc.finalize(), salt

    iv = struct.pack("!II", engine_boots & 0xFFFFFFFF, engine_time & 0xFFFFFFFF) + salt
    cipher = Cipher(algorithms.AES(priv_key), modes.CFB(iv))
    enc = cipher.encryptor()
    return enc.update(plaintext) + enc.finalize(), salt


def _decrypt_scoped_pdu(
    priv_algo: SnmpV3PrivAlgo,
    priv_key: bytes,
    engine_boots: int,
    engine_time: int,
    priv_params: bytes,
    ciphertext: bytes,
) -> bytes:
    if len(priv_params) != 8:
        raise BerError(f"invalid SNMPv3 privParams length: {len(priv_params)}")
    Cipher, algorithms, modes, triple_des = _load_ciphers()

    if priv_algo == SnmpV3PrivAlgo.DES:
        if len(ciphertext) == 0 or len(ciphertext) % 8 != 0:
            raise BerError("invalid DES ciphertext length")
        des_key = priv_key[:8]
        pre_iv = priv_key[8:16]
        iv = bytes(a ^ b for a, b in zip(pre_iv, priv_params))
        cipher = Cipher(triple_des(des_key * 3), modes.CBC(iv))
        dec = cipher.decryptor()
        return dec.update(ciphertext) + dec.finalize()

    iv = (
        struct.pack("!II", engine_boots & 0xFFFFFFFF, engine_time & 0xFFFFFFFF)
        + priv_params
    )
    cipher = Cipher(algorithms.AES(priv_key), modes.CFB(iv))
    dec = cipher.decryptor()
    return dec.update(ciphertext) + dec.finalize()


def encode_v3_discovery(msg_id: int, request_id: int) -> bytes:
    """Build an RFC 3414 unauthenticated SNMPv3 engine discovery GetRequest."""
    pdu = SnmpPdu(
        pdu_type=0xA0,
        request_id=request_id,
        error_status=0,
        error_index=0,
        varbinds=[],
    )
    return encode_v3_message(
        msg_id=msg_id,
        creds=SnmpV3Credentials(
            username="", auth_level=SnmpV3AuthLevel.NO_AUTH_NO_PRIV
        ),
        engine=EngineState(engine_id=b"", engine_boots=0, engine_time=0, synced_at=0.0),
        pdu=pdu,
        reportable=True,
    )


def encode_v3_message(
    msg_id: int,
    creds: SnmpV3Credentials,
    engine: EngineState,
    pdu: SnmpPdu,
    reportable: bool = True,
) -> bytes:
    """Encode an SNMPv3 USM message (noAuthNoPriv, authNoPriv, or authPriv)."""
    flags = MSG_FLAG_REPORTABLE if reportable else 0
    if creds.auth_level.requires_auth():
        flags |= MSG_FLAG_AUTH
    if creds.auth_level.requires_priv():
        flags |= MSG_FLAG_PRIV

    global_data = encode_tlv(
        TAG_SEQUENCE,
        encode_integer(msg_id)
        + encode_integer(65507)
        + encode_octet_string(bytes((flags,)))
        + encode_integer(USM_SECURITY_MODEL),
    )

    scoped_pdu = encode_tlv(
        TAG_SEQUENCE,
        encode_octet_string(engine.engine_id)
        + encode_octet_string(creds.context_name.encode("utf-8"))
        + encode_pdu(pdu),
    )

    est_time = engine.estimated_engine_time() if engine.engine_id else 0

    if creds.auth_level.requires_priv():
        priv_key = derive_priv_key(
            creds.auth_algo, creds.priv_algo, creds.priv_pass, engine.engine_id
        )
        encrypted, priv_params = _encrypt_scoped_pdu(
            creds.priv_algo,
            priv_key,
            engine.engine_boots,
            est_time,
            scoped_pdu,
        )
        msg_data = encode_octet_string(encrypted)
    else:
        priv_params = b""
        msg_data = scoped_pdu

    if creds.auth_level.requires_auth():
        _, mac_len = _AUTH_HASH_SPECS[creds.auth_algo]
        auth_placeholder = b"\x00" * mac_len
    else:
        mac_len = 0
        auth_placeholder = b""

    def _build_usm(auth_params: bytes) -> bytes:
        usm_seq = encode_tlv(
            TAG_SEQUENCE,
            encode_octet_string(engine.engine_id)
            + encode_integer(engine.engine_boots)
            + encode_integer(est_time)
            + encode_octet_string(creds.username.encode("utf-8"))
            + encode_octet_string(auth_params)
            + encode_octet_string(priv_params),
        )
        return encode_octet_string(usm_seq)

    msg_body = encode_integer(3) + global_data + _build_usm(auth_placeholder) + msg_data
    whole_msg = encode_tlv(TAG_SEQUENCE, msg_body)

    if creds.auth_level.requires_auth():
        kul = localize_key(creds.auth_algo, creds.auth_pass, engine.engine_id)
        mac = compute_auth_mac(creds.auth_algo, kul, whole_msg)
        final_body = encode_integer(3) + global_data + _build_usm(mac) + msg_data
        return encode_tlv(TAG_SEQUENCE, final_body)

    return whole_msg


def decode_v3_message(
    packet: bytes, creds: SnmpV3Credentials | None
) -> DecodedV3Message:
    """Decode and verify an SNMPv3 USM message, enforcing RFC 3414 downgrade protection."""
    mv = memoryview(packet)
    tag, s, e, _ = read_tlv(mv, 0)
    if tag != TAG_SEQUENCE:
        raise BerError("SNMPv3 packet must start with SEQUENCE")
    cur = s

    t_ver, vs, ve, cur = read_tlv(mv, cur)
    if t_ver != TAG_INTEGER or decode_integer_body(mv, vs, ve) != 3:
        raise BerError("not an SNMPv3 message")

    # msgGlobalData
    t_gd, gds, gde, cur = read_tlv(mv, cur)
    if t_gd != TAG_SEQUENCE:
        raise BerError("expected msgGlobalData SEQUENCE")
    gcur = gds
    _, ms, me, gcur = read_tlv(mv, gcur)
    msg_id = decode_integer_body(mv, ms, me)
    _, _maxs, _maxe, gcur = read_tlv(mv, gcur)
    t_fl, fls, fle, gcur = read_tlv(mv, gcur)
    if t_fl != TAG_OCTET_STRING or fle - fls < 1:
        raise BerError("invalid msgFlags")
    msg_flags = mv[fls]
    _, sms, sme, _ = read_tlv(mv, gcur)
    sec_model = decode_integer_body(mv, sms, sme)
    if sec_model != USM_SECURITY_MODEL:
        raise BerError(f"unsupported SNMPv3 security model {sec_model}")

    # msgSecurityParameters (OCTET STRING containing USM SEQUENCE)
    t_sp, sps, spe, cur = read_tlv(mv, cur)
    if t_sp != TAG_OCTET_STRING:
        raise BerError("expected OCTET STRING msgSecurityParameters")
    t_usm, usms, _usme, _ = read_tlv(mv, sps)
    if t_usm != TAG_SEQUENCE:
        raise BerError("expected USM SEQUENCE")
    ucur = usms
    _, eids, eide, ucur = read_tlv(mv, ucur)
    engine_id = bytes(mv[eids:eide])
    _, bts, bte, ucur = read_tlv(mv, ucur)
    engine_boots = decode_integer_body(mv, bts, bte)
    _, tms, tme, ucur = read_tlv(mv, ucur)
    engine_time = decode_integer_body(mv, tms, tme)
    _, uns, une, ucur = read_tlv(mv, ucur)
    username = bytes(mv[uns:une]).decode("utf-8", errors="replace")
    t_ap, aps, ape, ucur = read_tlv(mv, ucur)
    if t_ap != TAG_OCTET_STRING:
        raise BerError("expected OCTET STRING authParams")
    auth_params = bytes(mv[aps:ape])
    t_pp, pps, ppe, _ = read_tlv(mv, ucur)
    if t_pp != TAG_OCTET_STRING:
        raise BerError("expected OCTET STRING privParams")
    priv_params = bytes(mv[pps:ppe])

    has_auth = bool(msg_flags & MSG_FLAG_AUTH)
    has_priv = bool(msg_flags & MSG_FLAG_PRIV)

    # Verify HMAC if message has auth flag and credentials require auth
    if has_auth and creds is not None and creds.auth_level.requires_auth():
        _, expected_len = _AUTH_HASH_SPECS[creds.auth_algo]
        if len(auth_params) != expected_len:
            raise BerError(
                f"SNMPv3 authParams length mismatch: got {len(auth_params)}, expected {expected_len}"
            )
        zeroed = bytearray(packet[:e])
        zeroed[aps:ape] = b"\x00" * expected_len
        kul = localize_key(creds.auth_algo, creds.auth_pass, engine_id)
        expected_mac = compute_auth_mac(creds.auth_algo, kul, bytes(zeroed))
        if not hmac_mod.compare_digest(expected_mac, auth_params):
            raise BerError("SNMPv3 USM HMAC verification failed")

    # msgData: either encrypted OCTET STRING or plaintext scopedPDU SEQUENCE
    t_md, mds, mde, _ = read_tlv(mv, cur)
    if has_priv:
        if t_md != TAG_OCTET_STRING:
            raise BerError("encrypted SNMPv3 msgData must be OCTET STRING")
        if creds is None or not creds.auth_level.requires_priv():
            raise BerError("received encrypted SNMPv3 packet without priv credentials")
        priv_key = derive_priv_key(
            creds.auth_algo, creds.priv_algo, creds.priv_pass, engine_id
        )
        scoped_bytes = _decrypt_scoped_pdu(
            creds.priv_algo,
            priv_key,
            engine_boots,
            engine_time,
            priv_params,
            bytes(mv[mds:mde]),
        )
        scoped_mv = memoryview(scoped_bytes)
        t_sc, scs, _sce, _ = read_tlv(scoped_mv, 0)
        if t_sc != TAG_SEQUENCE:
            raise BerError("decrypted scopedPDU is not SEQUENCE")
        sc_cur = scs
        _, ceids, ceide, sc_cur = read_tlv(scoped_mv, sc_cur)
        ctx_engine_id = bytes(scoped_mv[ceids:ceide])
        _, cns, cne, sc_cur = read_tlv(scoped_mv, sc_cur)
        ctx_name = bytes(scoped_mv[cns:cne])
        pdu, _ = decode_pdu_at(scoped_mv, sc_cur)
    else:
        if t_md != TAG_SEQUENCE:
            raise BerError("plaintext SNMPv3 msgData must be SEQUENCE")
        sc_cur = mds
        _, ceids, ceide, sc_cur = read_tlv(mv, sc_cur)
        ctx_engine_id = bytes(mv[ceids:ceide])
        _, cns, cne, sc_cur = read_tlv(mv, sc_cur)
        ctx_name = bytes(mv[cns:cne])
        pdu, _ = decode_pdu_at(mv, sc_cur)

    # RFC 3414 security downgrade protection: reject unauthenticated / unencrypted
    # non-Report responses when credentials require auth or priv.
    if creds is not None and pdu.pdu_type != PDU_REPORT:
        if creds.auth_level.requires_auth() and not has_auth:
            raise BerError(
                "SNMPv3 security downgrade rejected: unauthenticated non-Report response"
            )
        if creds.auth_level.requires_priv() and not has_priv:
            raise BerError(
                "SNMPv3 security downgrade rejected: unencrypted non-Report response"
            )

    return DecodedV3Message(
        msg_id=msg_id,
        msg_flags=msg_flags,
        engine_id=engine_id,
        engine_boots=engine_boots,
        engine_time=engine_time,
        username=username,
        context_engine_id=ctx_engine_id,
        context_name=ctx_name,
        pdu=pdu,
    )
