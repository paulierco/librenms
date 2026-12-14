//! Pure-Rust ASN.1 BER SNMPv1 / SNMPv2c / SNMPv3 packet primitives.
//! Zero external subprocesses, zero C Net-SNMP dependency, zero runtime MIB loading.

use thiserror::Error;

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_IP_ADDRESS: u8 = 0x40;
pub const TAG_COUNTER32: u8 = 0x41;
pub const TAG_GAUGE32: u8 = 0x42;
pub const TAG_TIMETICKS: u8 = 0x43;
pub const TAG_OPAQUE: u8 = 0x44;
pub const TAG_COUNTER64: u8 = 0x46;

pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
pub const TAG_END_OF_MIB_VIEW: u8 = 0x82;

pub const PDU_GET_REQUEST: u8 = 0xA0;
pub const PDU_GET_NEXT_REQUEST: u8 = 0xA1;
pub const PDU_GET_RESPONSE: u8 = 0xA2;
pub const PDU_GET_BULK_REQUEST: u8 = 0xA5;
pub const PDU_REPORT: u8 = 0xA8;

#[derive(Debug, Error)]
pub enum BerError {
    #[error("unexpected end of BER input")]
    UnexpectedEof,
    #[error("unexpected BER tag: expected 0x{expected:02x}, got 0x{got:02x}")]
    UnexpectedTag { expected: u8, got: u8 },
    #[error("unsupported BER indefinite length or length overflow")]
    InvalidLength,
    #[error("invalid OID encoding")]
    InvalidOid,
    #[error("unsupported SNMP PDU tag 0x{0:02x}")]
    UnsupportedPdu(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpValue {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Vec<u64>),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl SnmpValue {
    pub fn as_u64(&self) -> Option<u64> {
        match *self {
            SnmpValue::Counter64(v) => Some(v),
            SnmpValue::Counter32(v) => Some(v as u64),
            SnmpValue::Gauge32(v) => Some(v as u64),
            SnmpValue::TimeTicks(v) => Some(v as u64),
            SnmpValue::Integer(v) if v >= 0 => Some(v as u64),
            _ => None,
        }
    }

    pub fn as_lossy_string(&self) -> Option<String> {
        match self {
            SnmpValue::OctetString(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
            _ => None,
        }
    }

    /// Extract a numeric value (matching LibreNMS `Number::extract` for integer/gauge/counter/numeric string).
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            SnmpValue::Integer(v) => Some(*v as f64),
            SnmpValue::Counter32(v) | SnmpValue::Gauge32(v) | SnmpValue::TimeTicks(v) => {
                Some(*v as f64)
            }
            SnmpValue::Counter64(v) => Some(*v as f64),
            SnmpValue::OctetString(bytes) => {
                let s = String::from_utf8_lossy(bytes);
                extract_first_f64(&s)
            }
            _ => None,
        }
    }

    pub fn is_end_or_missing(&self) -> bool {
        matches!(
            self,
            SnmpValue::EndOfMibView | SnmpValue::NoSuchObject | SnmpValue::NoSuchInstance
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarBind {
    pub oid: Vec<u64>,
    pub value: SnmpValue,
}

/// Extract the first signed decimal number from a string (e.g. `"42.5%"` -> `Some(42.5)`).
pub fn extract_first_f64(input: &str) -> Option<f64> {
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let is_start = bytes[i].is_ascii_digit()
            || (bytes[i] == b'-'
                && i + 1 < bytes.len()
                && (bytes[i + 1].is_ascii_digit() || bytes[i + 1] == b'.'))
            || (bytes[i] == b'.' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit());
        if is_start {
            let start = i;
            if bytes[i] == b'-' {
                i += 1;
            }
            let mut seen_dot = false;
            let mut seen_digit = false;
            while i < bytes.len() {
                if bytes[i].is_ascii_digit() {
                    seen_digit = true;
                    i += 1;
                } else if bytes[i] == b'.' && !seen_dot {
                    seen_dot = true;
                    i += 1;
                } else {
                    break;
                }
            }
            if seen_digit {
                if let Ok(v) = input[start..i].parse::<f64>() {
                    return Some(v);
                }
            }
        } else {
            i += 1;
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpPdu {
    pub pdu_type: u8,
    pub request_id: i32,
    /// For GetResponse: error_status; for GetBulk: non_repeaters
    pub error_status_or_non_repeaters: i32,
    /// For GetResponse: error_index; for GetBulk: max_repetitions
    pub error_index_or_max_repetitions: i32,
    pub varbinds: Vec<VarBind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpMessage {
    /// 0 = SNMPv1, 1 = SNMPv2c
    pub version: i64,
    pub community: Vec<u8>,
    pub pdu_type: u8,
    pub request_id: i32,
    /// For GetResponse: error_status; for GetBulk: non_repeaters
    pub error_status_or_non_repeaters: i32,
    /// For GetResponse: error_index; for GetBulk: max_repetitions
    pub error_index_or_max_repetitions: i32,
    pub varbinds: Vec<VarBind>,
}

/// Encode a BER length into `buf`.
pub fn encode_length(len: usize, buf: &mut Vec<u8>) {
    if len < 0x80 {
        buf.push(len as u8);
    } else if len <= 0xFF {
        buf.push(0x81);
        buf.push(len as u8);
    } else if len <= 0xFFFF {
        buf.push(0x82);
        buf.push((len >> 8) as u8);
        buf.push(len as u8);
    } else if len <= 0xFF_FFFF {
        buf.push(0x83);
        buf.push((len >> 16) as u8);
        buf.push((len >> 8) as u8);
        buf.push(len as u8);
    } else {
        buf.push(0x84);
        buf.push((len >> 24) as u8);
        buf.push((len >> 16) as u8);
        buf.push((len >> 8) as u8);
        buf.push(len as u8);
    }
}

pub fn wrap_tlv(tag: u8, payload: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    encode_length(payload.len(), out);
    out.extend_from_slice(payload);
}

pub fn encode_integer(val: i64, out: &mut Vec<u8>) {
    let bytes = val.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let curr = bytes[start];
        let next_msb = bytes[start + 1] & 0x80;
        if (curr == 0x00 && next_msb == 0) || (curr == 0xFF && next_msb != 0) {
            start += 1;
        } else {
            break;
        }
    }
    wrap_tlv(TAG_INTEGER, &bytes[start..], out);
}

pub fn encode_unsigned(tag: u8, val: u64, out: &mut Vec<u8>) {
    let bytes = val.to_be_bytes();
    let mut start = 0;
    while start < 7 && bytes[start] == 0 {
        start += 1;
    }
    let slice = &bytes[start..];
    out.push(tag);
    if slice[0] & 0x80 != 0 {
        encode_length(slice.len() + 1, out);
        out.push(0x00);
        out.extend_from_slice(slice);
    } else {
        encode_length(slice.len(), out);
        out.extend_from_slice(slice);
    }
}

pub fn encode_oid(oid: &[u64], out: &mut Vec<u8>) -> Result<(), BerError> {
    if oid.len() < 2 || oid[0] > 2 || (oid[0] < 2 && oid[1] >= 40) {
        return Err(BerError::InvalidOid);
    }
    let mut body = Vec::with_capacity(oid.len() + 4);
    let first = oid[0] * 40 + oid[1];
    encode_base128(first, &mut body);
    for &arc in &oid[2..] {
        encode_base128(arc, &mut body);
    }
    wrap_tlv(TAG_OID, &body, out);
    Ok(())
}

fn encode_base128(mut v: u64, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 10];
    let mut idx = 0;
    tmp[idx] = (v & 0x7F) as u8;
    v >>= 7;
    idx += 1;
    while v > 0 {
        tmp[idx] = ((v & 0x7F) as u8) | 0x80;
        v >>= 7;
        idx += 1;
    }
    for i in (0..idx).rev() {
        out.push(tmp[i]);
    }
}

pub fn encode_value(val: &SnmpValue, out: &mut Vec<u8>) -> Result<(), BerError> {
    match val {
        SnmpValue::Integer(v) => encode_integer(*v, out),
        SnmpValue::OctetString(b) => wrap_tlv(TAG_OCTET_STRING, b, out),
        SnmpValue::Null => {
            out.push(TAG_NULL);
            out.push(0x00);
        }
        SnmpValue::Oid(o) => encode_oid(o, out)?,
        SnmpValue::IpAddress(ip) => wrap_tlv(TAG_IP_ADDRESS, ip, out),
        SnmpValue::Counter32(v) => encode_unsigned(TAG_COUNTER32, *v as u64, out),
        SnmpValue::Gauge32(v) => encode_unsigned(TAG_GAUGE32, *v as u64, out),
        SnmpValue::TimeTicks(v) => encode_unsigned(TAG_TIMETICKS, *v as u64, out),
        SnmpValue::Opaque(b) => wrap_tlv(TAG_OPAQUE, b, out),
        SnmpValue::Counter64(v) => encode_unsigned(TAG_COUNTER64, *v, out),
        SnmpValue::NoSuchObject => {
            out.push(TAG_NO_SUCH_OBJECT);
            out.push(0x00);
        }
        SnmpValue::NoSuchInstance => {
            out.push(TAG_NO_SUCH_INSTANCE);
            out.push(0x00);
        }
        SnmpValue::EndOfMibView => {
            out.push(TAG_END_OF_MIB_VIEW);
            out.push(0x00);
        }
    }
    Ok(())
}

pub fn encode_pdu(pdu: &SnmpPdu, out: &mut Vec<u8>) -> Result<(), BerError> {
    let mut vb_list = Vec::with_capacity(pdu.varbinds.len() * 24);
    for vb in &pdu.varbinds {
        let mut vb_body = Vec::with_capacity(24);
        encode_oid(&vb.oid, &mut vb_body)?;
        encode_value(&vb.value, &mut vb_body)?;
        wrap_tlv(TAG_SEQUENCE, &vb_body, &mut vb_list);
    }

    let mut pdu_body = Vec::with_capacity(vb_list.len() + 32);
    encode_integer(pdu.request_id as i64, &mut pdu_body);
    encode_integer(pdu.error_status_or_non_repeaters as i64, &mut pdu_body);
    encode_integer(pdu.error_index_or_max_repetitions as i64, &mut pdu_body);
    wrap_tlv(TAG_SEQUENCE, &vb_list, &mut pdu_body);
    wrap_tlv(pdu.pdu_type, &pdu_body, out);
    Ok(())
}

pub fn encode_message(msg: &SnmpMessage) -> Result<Vec<u8>, BerError> {
    let pdu = SnmpPdu {
        pdu_type: msg.pdu_type,
        request_id: msg.request_id,
        error_status_or_non_repeaters: msg.error_status_or_non_repeaters,
        error_index_or_max_repetitions: msg.error_index_or_max_repetitions,
        varbinds: msg.varbinds.clone(),
    };
    let mut pdu_tlv = Vec::with_capacity(msg.varbinds.len() * 28 + 32);
    encode_pdu(&pdu, &mut pdu_tlv)?;

    let mut msg_body = Vec::with_capacity(pdu_tlv.len() + msg.community.len() + 16);
    encode_integer(msg.version, &mut msg_body);
    wrap_tlv(TAG_OCTET_STRING, &msg.community, &mut msg_body);
    msg_body.extend_from_slice(&pdu_tlv);

    let mut packet = Vec::with_capacity(msg_body.len() + 8);
    wrap_tlv(TAG_SEQUENCE, &msg_body, &mut packet);
    Ok(packet)
}

pub fn build_get(
    version: i64,
    community: &[u8],
    request_id: i32,
    oids: &[Vec<u64>],
) -> Result<Vec<u8>, BerError> {
    let varbinds = oids
        .iter()
        .map(|o| VarBind {
            oid: o.clone(),
            value: SnmpValue::Null,
        })
        .collect();
    encode_message(&SnmpMessage {
        version,
        community: community.to_vec(),
        pdu_type: PDU_GET_REQUEST,
        request_id,
        error_status_or_non_repeaters: 0,
        error_index_or_max_repetitions: 0,
        varbinds,
    })
}

pub fn build_get_bulk(
    community: &[u8],
    request_id: i32,
    non_repeaters: u16,
    max_repetitions: u16,
    oids: &[Vec<u64>],
) -> Result<Vec<u8>, BerError> {
    let varbinds = oids
        .iter()
        .map(|o| VarBind {
            oid: o.clone(),
            value: SnmpValue::Null,
        })
        .collect();
    encode_message(&SnmpMessage {
        version: 1, // SNMPv2c
        community: community.to_vec(),
        pdu_type: PDU_GET_BULK_REQUEST,
        request_id,
        error_status_or_non_repeaters: non_repeaters as i32,
        error_index_or_max_repetitions: max_repetitions as i32,
        varbinds,
    })
}

pub fn build_get_next(
    version: i64,
    community: &[u8],
    request_id: i32,
    oids: &[Vec<u64>],
) -> Result<Vec<u8>, BerError> {
    let varbinds = oids
        .iter()
        .map(|o| VarBind {
            oid: o.clone(),
            value: SnmpValue::Null,
        })
        .collect();
    encode_message(&SnmpMessage {
        version,
        community: community.to_vec(),
        pdu_type: PDU_GET_NEXT_REQUEST,
        request_id,
        error_status_or_non_repeaters: 0,
        error_index_or_max_repetitions: 0,
        varbinds,
    })
}

pub(crate) struct Cursor<'a> {
    pub(crate) data: &'a [u8],
    pub(crate) pos: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, BerError> {
        if self.pos >= self.data.len() {
            return Err(BerError::UnexpectedEof);
        }
        let b = self.data[self.pos];
        self.pos += 1;
        Ok(b)
    }

    fn read_slice(&mut self, len: usize) -> Result<&'a [u8], BerError> {
        if self.pos + len > self.data.len() {
            return Err(BerError::UnexpectedEof);
        }
        let s = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(s)
    }

    pub(crate) fn read_tlv(&mut self) -> Result<(u8, &'a [u8]), BerError> {
        let tag = self.read_u8()?;
        let first_len = self.read_u8()?;
        let len = if first_len < 0x80 {
            first_len as usize
        } else {
            let num_bytes = (first_len & 0x7F) as usize;
            if num_bytes == 0 || num_bytes > 4 {
                return Err(BerError::InvalidLength);
            }
            let len_bytes = self.read_slice(num_bytes)?;
            let mut l: usize = 0;
            for &b in len_bytes {
                l = (l << 8) | (b as usize);
            }
            l
        };
        let payload = self.read_slice(len)?;
        Ok((tag, payload))
    }

    pub(crate) fn expect_tlv(&mut self, expected: u8) -> Result<&'a [u8], BerError> {
        let (tag, payload) = self.read_tlv()?;
        if tag != expected {
            return Err(BerError::UnexpectedTag { expected, got: tag });
        }
        Ok(payload)
    }

    /// Read an expected TLV and return `(payload_offset_in_data, payload_slice)`.
    pub(crate) fn expect_tlv_with_offset(
        &mut self,
        expected: u8,
    ) -> Result<(usize, &'a [u8]), BerError> {
        let (tag, payload) = self.read_tlv()?;
        if tag != expected {
            return Err(BerError::UnexpectedTag { expected, got: tag });
        }
        let payload_offset = self.pos - payload.len();
        Ok((payload_offset, payload))
    }
}

pub(crate) fn decode_signed_int(bytes: &[u8]) -> Result<i64, BerError> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(BerError::InvalidLength);
    }
    let mut val: i64 = if bytes[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in bytes {
        val = (val << 8) | (b as i64);
    }
    Ok(val)
}

fn decode_unsigned_int(bytes: &[u8]) -> Result<u64, BerError> {
    if bytes.is_empty() || bytes.len() > 9 {
        return Err(BerError::InvalidLength);
    }
    let slice = if bytes.len() == 9 {
        if bytes[0] != 0x00 {
            return Err(BerError::InvalidLength);
        }
        &bytes[1..]
    } else {
        bytes
    };
    let mut val: u64 = 0;
    for &b in slice {
        val = (val << 8) | (b as u64);
    }
    Ok(val)
}

fn decode_oid(bytes: &[u8]) -> Result<Vec<u64>, BerError> {
    if bytes.is_empty() {
        return Err(BerError::InvalidOid);
    }
    let mut arcs = Vec::with_capacity(bytes.len() + 1);
    let mut idx = 0;

    // First subidentifier (may also be multi-byte if oid[0]==2 && oid[1] large)
    let mut first: u64 = 0;
    loop {
        if idx >= bytes.len() {
            return Err(BerError::InvalidOid);
        }
        let b = bytes[idx];
        idx += 1;
        if first > (u64::MAX >> 7) {
            return Err(BerError::InvalidOid);
        }
        first = (first << 7) | ((b & 0x7F) as u64);
        if b & 0x80 == 0 {
            break;
        }
    }
    if first < 40 {
        arcs.push(0);
        arcs.push(first);
    } else if first < 80 {
        arcs.push(1);
        arcs.push(first - 40);
    } else {
        arcs.push(2);
        arcs.push(first - 80);
    }

    while idx < bytes.len() {
        let mut arc: u64 = 0;
        loop {
            if idx >= bytes.len() {
                return Err(BerError::InvalidOid);
            }
            let b = bytes[idx];
            idx += 1;
            if arc > (u64::MAX >> 7) {
                return Err(BerError::InvalidOid);
            }
            arc = (arc << 7) | ((b & 0x7F) as u64);
            if b & 0x80 == 0 {
                break;
            }
        }
        arcs.push(arc);
    }
    Ok(arcs)
}

fn decode_value(tag: u8, bytes: &[u8]) -> Result<SnmpValue, BerError> {
    Ok(match tag {
        TAG_INTEGER => SnmpValue::Integer(decode_signed_int(bytes)?),
        TAG_OCTET_STRING => SnmpValue::OctetString(bytes.to_vec()),
        TAG_NULL => SnmpValue::Null,
        TAG_OID => SnmpValue::Oid(decode_oid(bytes)?),
        TAG_IP_ADDRESS => {
            if bytes.len() != 4 {
                return Err(BerError::InvalidLength);
            }
            SnmpValue::IpAddress([bytes[0], bytes[1], bytes[2], bytes[3]])
        }
        TAG_COUNTER32 => SnmpValue::Counter32(decode_unsigned_int(bytes)? as u32),
        TAG_GAUGE32 => SnmpValue::Gauge32(decode_unsigned_int(bytes)? as u32),
        TAG_TIMETICKS => SnmpValue::TimeTicks(decode_unsigned_int(bytes)? as u32),
        TAG_OPAQUE => SnmpValue::Opaque(bytes.to_vec()),
        TAG_COUNTER64 => SnmpValue::Counter64(decode_unsigned_int(bytes)?),
        TAG_NO_SUCH_OBJECT => SnmpValue::NoSuchObject,
        TAG_NO_SUCH_INSTANCE => SnmpValue::NoSuchInstance,
        TAG_END_OF_MIB_VIEW => SnmpValue::EndOfMibView,
        other => {
            // Preserve unknown primitive tags as Opaque rather than aborting entire packet
            let _ = other;
            SnmpValue::Opaque(bytes.to_vec())
        }
    })
}

pub fn decode_pdu(pdu_type: u8, pdu_bytes: &[u8]) -> Result<SnmpPdu, BerError> {
    if !matches!(
        pdu_type,
        PDU_GET_REQUEST
            | PDU_GET_NEXT_REQUEST
            | PDU_GET_RESPONSE
            | PDU_GET_BULK_REQUEST
            | PDU_REPORT
    ) {
        return Err(BerError::UnsupportedPdu(pdu_type));
    }

    let mut pc = Cursor::new(pdu_bytes);
    let request_id = decode_signed_int(pc.expect_tlv(TAG_INTEGER)?)? as i32;
    let err_or_non_rep = decode_signed_int(pc.expect_tlv(TAG_INTEGER)?)? as i32;
    let idx_or_max_rep = decode_signed_int(pc.expect_tlv(TAG_INTEGER)?)? as i32;

    let vb_list_bytes = pc.expect_tlv(TAG_SEQUENCE)?;
    let mut vbc = Cursor::new(vb_list_bytes);
    let mut varbinds = Vec::new();
    while vbc.pos < vbc.data.len() {
        let vb_bytes = vbc.expect_tlv(TAG_SEQUENCE)?;
        let mut item = Cursor::new(vb_bytes);
        let oid = decode_oid(item.expect_tlv(TAG_OID)?)?;
        let (vtag, vbytes) = item.read_tlv()?;
        let value = decode_value(vtag, vbytes)?;
        varbinds.push(VarBind { oid, value });
    }

    Ok(SnmpPdu {
        pdu_type,
        request_id,
        error_status_or_non_repeaters: err_or_non_rep,
        error_index_or_max_repetitions: idx_or_max_rep,
        varbinds,
    })
}

pub fn decode_message(packet: &[u8]) -> Result<SnmpMessage, BerError> {
    let mut top = Cursor::new(packet);
    let msg_bytes = top.expect_tlv(TAG_SEQUENCE)?;
    let mut c = Cursor::new(msg_bytes);

    let version = decode_signed_int(c.expect_tlv(TAG_INTEGER)?)?;
    let community = c.expect_tlv(TAG_OCTET_STRING)?.to_vec();
    let (pdu_type, pdu_bytes) = c.read_tlv()?;
    let pdu = decode_pdu(pdu_type, pdu_bytes)?;

    Ok(SnmpMessage {
        version,
        community,
        pdu_type: pdu.pdu_type,
        request_id: pdu.request_id,
        error_status_or_non_repeaters: pdu.error_status_or_non_repeaters,
        error_index_or_max_repetitions: pdu.error_index_or_max_repetitions,
        varbinds: pdu.varbinds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_get_bulk_and_counter64_response() {
        let req = build_get_bulk(
            b"public",
            42,
            0,
            25,
            &[
                vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6],
                vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10],
            ],
        )
        .unwrap();
        let decoded_req = decode_message(&req).unwrap();
        assert_eq!(decoded_req.version, 1);
        assert_eq!(decoded_req.community, b"public");
        assert_eq!(decoded_req.pdu_type, PDU_GET_BULK_REQUEST);
        assert_eq!(decoded_req.request_id, 42);
        assert_eq!(decoded_req.error_index_or_max_repetitions, 25);
        assert_eq!(decoded_req.varbinds.len(), 2);

        let resp = SnmpMessage {
            version: 1,
            community: b"public".to_vec(),
            pdu_type: PDU_GET_RESPONSE,
            request_id: 42,
            error_status_or_non_repeaters: 0,
            error_index_or_max_repetitions: 0,
            varbinds: vec![
                VarBind {
                    oid: vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 10101],
                    value: SnmpValue::Counter64(0x9000_0000_1234_5678), // MSB set -> tests leading 0x00
                },
                VarBind {
                    oid: vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18, 10101],
                    value: SnmpValue::OctetString(b"Uplink-Core-01".to_vec()),
                },
                VarBind {
                    oid: vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 14, 10101],
                    value: SnmpValue::Counter32(0x8000_0001),
                },
                VarBind {
                    oid: vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10, 99999],
                    value: SnmpValue::EndOfMibView,
                },
            ],
        };
        let raw = encode_message(&resp).unwrap();
        let decoded = decode_message(&raw).unwrap();
        assert_eq!(decoded, resp);
    }
}
