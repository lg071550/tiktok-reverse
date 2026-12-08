//! Minimal wire-format protobuf encoder, decoder, and field inspector.

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, CoreResult};

#[derive(Default, Clone, Debug)]
pub struct WireEncoder {
    buf: Vec<u8>,
}

impl WireEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_varint(&mut self, mut n: u64) {
        while n >= 0x80 {
            self.buf.push((n as u8) | 0x80);
            n >>= 7;
        }
        self.buf.push(n as u8);
    }

    pub fn put_varint(&mut self, tag: u32, val: u64) {
        self.write_varint(u64::from(tag) << 3);
        self.write_varint(val);
    }

    pub fn put_bytes(&mut self, tag: u32, data: &[u8]) {
        self.write_varint((u64::from(tag) << 3) | 2);
        self.write_varint(data.len() as u64);
        self.buf.extend_from_slice(data);
    }

    pub fn put_message(&mut self, tag: u32, nested: WireEncoder) {
        self.put_bytes(tag, &nested.buf);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireValue<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

pub struct WireDecoder<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> WireDecoder<'a> {
    pub fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    pub fn read_varint(&mut self) -> CoreResult<u64> {
        let mut acc = 0u64;
        for step in 0..10 {
            let b = *self
                .src
                .get(self.pos)
                .ok_or_else(|| CoreError::Wire("truncated varint".into()))?;
            self.pos += 1;
            if step == 9 && b > 1 {
                return Err(CoreError::Wire("varint overflow".into()));
            }
            acc |= u64::from(b & 0x7f) << (step * 7);
            if b & 0x80 == 0 {
                return Ok(acc);
            }
        }
        Err(CoreError::Wire("varint exceeds 10 bytes".into()))
    }

    fn take(&mut self, n: usize) -> CoreResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| CoreError::Wire("slice length overflow".into()))?;
        let slice = self
            .src
            .get(self.pos..end)
            .ok_or_else(|| CoreError::Wire("unexpected EOF".into()))?;
        self.pos = end;
        Ok(slice)
    }

    pub fn next_tag(&mut self) -> CoreResult<Option<(u32, WireValue<'a>)>> {
        if self.pos == self.src.len() {
            return Ok(None);
        }
        let header = self.read_varint()?;
        let tag = u32::try_from(header >> 3)
            .map_err(|_| CoreError::Wire("tag number out of range".into()))?;
        let val = match header & 7 {
            0 => WireValue::Varint(self.read_varint()?),
            1 => {
                let raw = self.take(8)?;
                WireValue::Fixed64(u64::from_le_bytes(raw.try_into().expect("8")))
            }
            2 => {
                let len = usize::try_from(self.read_varint()?)
                    .map_err(|_| CoreError::Wire("length exceeds usize".into()))?;
                WireValue::Bytes(self.take(len)?)
            }
            5 => {
                let raw = self.take(4)?;
                WireValue::Fixed32(u32::from_le_bytes(raw.try_into().expect("4")))
            }
            wt => return Err(CoreError::Wire(format!("unsupported wire type {wt}"))),
        };
        Ok(Some((tag, val)))
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecodedTag {
    pub tag: u32,
    pub wire_type: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub varint: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoded_int: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utf8: Option<String>,
}

pub fn decode_wire_tags(buf: &[u8]) -> CoreResult<Vec<DecodedTag>> {
    let mut dec = WireDecoder::new(buf);
    let mut tags = Vec::new();
    while let Some((tag, val)) = dec.next_tag()? {
        tags.push(match val {
            WireValue::Varint(v) => DecodedTag {
                tag,
                wire_type: 0,
                varint: Some(v),
                decoded_int: Some(v >> 1),
                bytes_hex: None,
                utf8: None,
            },
            WireValue::Fixed64(v) => DecodedTag {
                tag,
                wire_type: 1,
                varint: Some(v),
                decoded_int: None,
                bytes_hex: None,
                utf8: None,
            },
            WireValue::Bytes(b) => {
                let text = std::str::from_utf8(b)
                    .ok()
                    .filter(|s| s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t'))
                    .map(ToString::to_string);
                DecodedTag {
                    tag,
                    wire_type: 2,
                    varint: None,
                    decoded_int: None,
                    bytes_hex: Some(hex::encode(b)),
                    utf8: text,
                }
            }
            WireValue::Fixed32(v) => DecodedTag {
                tag,
                wire_type: 5,
                varint: Some(u64::from(v)),
                decoded_int: None,
                bytes_hex: None,
                utf8: None,
            },
        });
    }
    Ok(tags)
}
