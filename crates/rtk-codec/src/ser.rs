//! RCE encoder: a serde `Serializer` that writes the canonical form directly.

use serde::ser::{self, Serialize};

use crate::Error;

/// Append the RCE encoding of an unsigned integer (minimal LEB128 varint).
pub fn write_uvarint(out: &mut Vec<u8>, value: u64) {
    put_uvarint(out, u128::from(value));
}

/// Append the RCE encoding of a byte string: its length as a varint, then the bytes.
///
/// A `&str`, a `Vec<u8>`, a `&[u8]`, and a `serde_bytes` byte buffer all encode this way.
pub fn write_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    put_uvarint(out, bytes.len() as u128);
    out.extend_from_slice(bytes);
}

pub(crate) fn put_uvarint(out: &mut Vec<u8>, mut value: u128) {
    loop {
        // Truncation is the point: keep the low seven bits.
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn zigzag(value: i128) -> u128 {
    // Two's-complement reinterpretation is the zigzag definition.
    ((value << 1) ^ (value >> 127)) as u128
}

pub(crate) struct Encoder {
    pub(crate) out: Vec<u8>,
}

impl Encoder {
    pub(crate) fn new() -> Self {
        Encoder { out: Vec::new() }
    }

    fn encode_nested<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, Error> {
        let mut nested = Encoder::new();
        value.serialize(&mut nested)?;
        Ok(nested.out)
    }
}

impl<'a> ser::Serializer for &'a mut Encoder {
    type Ok = ();
    type Error = Error;
    type SerializeSeq = SeqEncoder<'a>;
    type SerializeTuple = Self;
    type SerializeTupleStruct = Self;
    type SerializeTupleVariant = Self;
    type SerializeMap = MapEncoder<'a>;
    type SerializeStruct = MapEncoder<'a>;
    type SerializeStructVariant = MapEncoder<'a>;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, v: bool) -> Result<(), Error> {
        self.out.push(u8::from(v));
        Ok(())
    }

    fn serialize_i8(self, v: i8) -> Result<(), Error> {
        self.out.extend_from_slice(&v.to_be_bytes());
        Ok(())
    }

    fn serialize_i16(self, v: i16) -> Result<(), Error> {
        put_uvarint(&mut self.out, zigzag(i128::from(v)));
        Ok(())
    }

    fn serialize_i32(self, v: i32) -> Result<(), Error> {
        put_uvarint(&mut self.out, zigzag(i128::from(v)));
        Ok(())
    }

    fn serialize_i64(self, v: i64) -> Result<(), Error> {
        put_uvarint(&mut self.out, zigzag(i128::from(v)));
        Ok(())
    }

    fn serialize_i128(self, v: i128) -> Result<(), Error> {
        put_uvarint(&mut self.out, zigzag(v));
        Ok(())
    }

    fn serialize_u8(self, v: u8) -> Result<(), Error> {
        self.out.push(v);
        Ok(())
    }

    fn serialize_u16(self, v: u16) -> Result<(), Error> {
        put_uvarint(&mut self.out, u128::from(v));
        Ok(())
    }

    fn serialize_u32(self, v: u32) -> Result<(), Error> {
        put_uvarint(&mut self.out, u128::from(v));
        Ok(())
    }

    fn serialize_u64(self, v: u64) -> Result<(), Error> {
        put_uvarint(&mut self.out, u128::from(v));
        Ok(())
    }

    fn serialize_u128(self, v: u128) -> Result<(), Error> {
        put_uvarint(&mut self.out, v);
        Ok(())
    }

    fn serialize_f32(self, v: f32) -> Result<(), Error> {
        if v.is_nan() {
            return Err(Error::NaN);
        }
        self.out.extend_from_slice(&v.to_bits().to_be_bytes());
        Ok(())
    }

    fn serialize_f64(self, v: f64) -> Result<(), Error> {
        if v.is_nan() {
            return Err(Error::NaN);
        }
        self.out.extend_from_slice(&v.to_bits().to_be_bytes());
        Ok(())
    }

    fn serialize_char(self, v: char) -> Result<(), Error> {
        put_uvarint(&mut self.out, u128::from(u32::from(v)));
        Ok(())
    }

    fn serialize_str(self, v: &str) -> Result<(), Error> {
        write_bytes(&mut self.out, v.as_bytes());
        Ok(())
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<(), Error> {
        write_bytes(&mut self.out, v);
        Ok(())
    }

    fn serialize_none(self) -> Result<(), Error> {
        self.out.push(0);
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Error> {
        self.out.push(1);
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), Error> {
        Ok(())
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), Error> {
        Ok(())
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<(), Error> {
        write_bytes(&mut self.out, variant.as_bytes());
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        write_bytes(&mut self.out, variant.as_bytes());
        value.serialize(self)
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<SeqEncoder<'a>, Error> {
        Ok(match len {
            Some(len) => {
                put_uvarint(&mut self.out, len as u128);
                SeqEncoder {
                    parent: self,
                    declared: Some(len),
                    count: 0,
                    buffer: Vec::new(),
                }
            }
            None => SeqEncoder {
                parent: self,
                declared: None,
                count: 0,
                buffer: Vec::new(),
            },
        })
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self, Error> {
        Ok(self)
    }

    fn serialize_tuple_struct(self, _name: &'static str, _len: usize) -> Result<Self, Error> {
        Ok(self)
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self, Error> {
        write_bytes(&mut self.out, variant.as_bytes());
        Ok(self)
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<MapEncoder<'a>, Error> {
        Ok(MapEncoder::new(self))
    }

    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<MapEncoder<'a>, Error> {
        Ok(MapEncoder::new(self))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<MapEncoder<'a>, Error> {
        write_bytes(&mut self.out, variant.as_bytes());
        Ok(MapEncoder::new(self))
    }
}

/// Sequences: count first, then the elements. With an unknown length the elements are buffered.
pub(crate) struct SeqEncoder<'a> {
    parent: &'a mut Encoder,
    declared: Option<usize>,
    count: usize,
    buffer: Vec<u8>,
}

impl ser::SerializeSeq for SeqEncoder<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        self.count += 1;
        if self.declared.is_some() {
            value.serialize(&mut *self.parent)
        } else {
            let mut nested = Encoder {
                out: std::mem::take(&mut self.buffer),
            };
            let result = value.serialize(&mut nested);
            self.buffer = nested.out;
            result
        }
    }

    fn end(self) -> Result<(), Error> {
        match self.declared {
            Some(declared) if declared != self.count => Err(Error::LengthMismatch),
            Some(_) => Ok(()),
            None => {
                put_uvarint(&mut self.parent.out, self.count as u128);
                self.parent.out.extend_from_slice(&self.buffer);
                Ok(())
            }
        }
    }
}

/// Tuples have a fixed arity known from the type, so elements are simply concatenated.
impl ser::SerializeTuple for &mut Encoder {
    type Ok = ();
    type Error = Error;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

impl ser::SerializeTupleStruct for &mut Encoder {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

impl ser::SerializeTupleVariant for &mut Encoder {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        value.serialize(&mut **self)
    }

    fn end(self) -> Result<(), Error> {
        Ok(())
    }
}

/// Maps and structs: entries are buffered, sorted by the bytes of their encoded keys, checked for
/// duplicates, and written as a count followed by `key value` pairs.
pub(crate) struct MapEncoder<'a> {
    parent: &'a mut Encoder,
    entries: Vec<(Vec<u8>, Vec<u8>)>,
    pending_key: Option<Vec<u8>>,
}

impl<'a> MapEncoder<'a> {
    fn new(parent: &'a mut Encoder) -> Self {
        MapEncoder {
            parent,
            entries: Vec::new(),
            pending_key: None,
        }
    }

    fn push_field<T: Serialize + ?Sized>(&mut self, key: &str, value: &T) -> Result<(), Error> {
        let mut encoded_key = Vec::with_capacity(key.len() + 1);
        write_bytes(&mut encoded_key, key.as_bytes());
        let encoded_value = Encoder::encode_nested(value)?;
        self.entries.push((encoded_key, encoded_value));
        Ok(())
    }

    fn finish(mut self) -> Result<(), Error> {
        if self.pending_key.is_some() {
            return Err(Error::Custom("map key without a value".to_owned()));
        }
        self.entries.sort_by(|a, b| a.0.cmp(&b.0));
        if self.entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            return Err(Error::DuplicateKey);
        }
        put_uvarint(&mut self.parent.out, self.entries.len() as u128);
        for (key, value) in &self.entries {
            self.parent.out.extend_from_slice(key);
            self.parent.out.extend_from_slice(value);
        }
        Ok(())
    }
}

impl ser::SerializeMap for MapEncoder<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), Error> {
        if self.pending_key.is_some() {
            return Err(Error::Custom("map key without a value".to_owned()));
        }
        self.pending_key = Some(Encoder::encode_nested(key)?);
        Ok(())
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), Error> {
        let key = self
            .pending_key
            .take()
            .ok_or_else(|| Error::Custom("map value without a key".to_owned()))?;
        let value = Encoder::encode_nested(value)?;
        self.entries.push((key, value));
        Ok(())
    }

    fn end(self) -> Result<(), Error> {
        self.finish()
    }
}

impl ser::SerializeStruct for MapEncoder<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.push_field(key, value)
    }

    fn end(self) -> Result<(), Error> {
        self.finish()
    }
}

impl ser::SerializeStructVariant for MapEncoder<'_> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        self.push_field(key, value)
    }

    fn end(self) -> Result<(), Error> {
        self.finish()
    }
}
