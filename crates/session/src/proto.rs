//! Minimal protobuf wire helpers, ported from the SDK's
//! `linux/src/musegadget/noise/_proto.py`. Only what the envelope needs.

use std::fmt;

pub const WIRE_VARINT: u32 = 0;
pub const WIRE_FIXED64: u32 = 1;
pub const WIRE_DELIMITED: u32 = 2;
pub const WIRE_FIXED32: u32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoError(pub String);

impl fmt::Display for ProtoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "proto: {}", self.0)
    }
}
impl std::error::Error for ProtoError {}

pub type Result<T> = std::result::Result<T, ProtoError>;

fn err(msg: &str) -> ProtoError {
    ProtoError(msg.to_string())
}

pub fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

pub fn read_varint(data: &[u8], offset: usize) -> Result<(u64, usize)> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    let mut pos = offset;
    loop {
        if pos >= data.len() {
            return Err(err("truncated varint"));
        }
        let byte = data[pos];
        pos += 1;
        if shift == 63 {
            // Last permissible byte of a 10-byte varint: only bit 0 may be set.
            if byte > 1 {
                return Err(err("varint exceeds uint64 range"));
            }
            result |= (byte as u64) << shift;
            return Ok((result, pos));
        }
        result |= ((byte & 0x7f) as u64) << shift;
        if byte & 0x80 == 0 {
            return Ok((result, pos));
        }
        shift += 7;
    }
}

pub fn encode_key(field_number: u32, wire_type: u32) -> Vec<u8> {
    encode_varint(((field_number << 3) | wire_type) as u64)
}

pub fn read_key(data: &[u8], offset: usize) -> Result<(u32, u32, usize)> {
    let (key, pos) = read_varint(data, offset)?;
    let field_number = (key >> 3) as u32;
    if field_number == 0 {
        return Err(err("invalid field number 0"));
    }
    Ok((field_number, (key & 0x7) as u32, pos))
}

pub fn varint_field(field_number: u32, value: u64) -> Vec<u8> {
    let mut out = encode_key(field_number, WIRE_VARINT);
    out.extend_from_slice(&encode_varint(value));
    out
}

pub fn int64_field(field_number: u32, value: i64) -> Vec<u8> {
    varint_field(field_number, value as u64)
}

pub fn int32_field(field_number: u32, value: i32) -> Vec<u8> {
    // Protobuf sign-extends negative int32 to 64 bits on the wire.
    varint_field(field_number, (value as i64) as u64)
}

pub fn uint32_field(field_number: u32, value: u32) -> Vec<u8> {
    varint_field(field_number, value as u64)
}

pub fn bool_field(field_number: u32, value: bool) -> Vec<u8> {
    varint_field(field_number, value as u64)
}

pub fn delimited_field(field_number: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = encode_key(field_number, WIRE_DELIMITED);
    out.extend_from_slice(&encode_varint(payload.len() as u64));
    out.extend_from_slice(payload);
    out
}

pub fn bytes_field(field_number: u32, payload: &[u8]) -> Vec<u8> {
    delimited_field(field_number, payload)
}

pub fn string_field(field_number: u32, value: &str) -> Vec<u8> {
    delimited_field(field_number, value.as_bytes())
}

pub fn read_delimited(data: &[u8], offset: usize) -> Result<(&[u8], usize)> {
    let (len, pos) = read_varint(data, offset)?;
    let len = len as usize;
    if pos.checked_add(len).map_or(true, |end| end > data.len()) {
        return Err(err("truncated delimited field"));
    }
    Ok((&data[pos..pos + len], pos + len))
}

pub fn skip_field(data: &[u8], offset: usize, wire_type: u32) -> Result<usize> {
    match wire_type {
        WIRE_VARINT => Ok(read_varint(data, offset)?.1),
        WIRE_FIXED64 => {
            if offset + 8 > data.len() {
                Err(err("truncated fixed64"))
            } else {
                Ok(offset + 8)
            }
        }
        WIRE_DELIMITED => Ok(read_delimited(data, offset)?.1),
        WIRE_FIXED32 => {
            if offset + 4 > data.len() {
                Err(err("truncated fixed32"))
            } else {
                Ok(offset + 4)
            }
        }
        _ => Err(err("unsupported wire type")),
    }
}

pub fn decode_int64(raw: u64) -> i64 {
    raw as i64
}

pub fn decode_int32(raw: u64) -> Result<i32> {
    let signed = raw as i64;
    if signed < i32::MIN as i64 || signed > i32::MAX as i64 {
        return Err(err("int32 value out of range"));
    }
    Ok(signed as i32)
}

pub fn decode_uint32(raw: u64) -> Result<u32> {
    if raw > u32::MAX as u64 {
        return Err(err("uint32 value out of range"));
    }
    Ok(raw as u32)
}
