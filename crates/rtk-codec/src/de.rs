//! RCE decoder: a serde `Deserializer` that accepts only the canonical form, within limits.

use serde::de::value::BorrowedStrDeserializer;
use serde::de::{self, DeserializeSeed, Visitor};

use crate::{Error, Limits};

/// Read one unsigned varint, as [`write_uvarint`](crate::write_uvarint) writes it, from the front
/// of `input`, and advance `input` past it. Non-minimal and overflowing varints are refused.
pub fn read_uvarint(input: &mut &[u8]) -> Result<u64, Error> {
    let mut decoder = Decoder::new(input, Limits::DEFAULT);
    let value = decoder.unsigned(64)?;
    *input = &input[decoder.pos..];
    Ok(value)
}

/// Read one byte string, as [`write_bytes`](crate::write_bytes) writes it, from the front of
/// `input`, and advance `input` past it.
pub fn read_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let mut decoder = Decoder::new(input, Limits::DEFAULT);
    let bytes = decoder.byte_string()?;
    *input = &input[decoder.pos..];
    Ok(bytes)
}

pub(crate) struct Decoder<'de> {
    input: &'de [u8],
    pos: usize,
    depth: u32,
    limits: Limits,
}

impl<'de> Decoder<'de> {
    pub(crate) fn new(input: &'de [u8], limits: Limits) -> Self {
        Decoder {
            input,
            pos: 0,
            depth: 0,
            limits,
        }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.input.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Result<&'de [u8], Error> {
        if n > self.remaining() {
            return Err(Error::UnexpectedEnd);
        }
        let start = self.pos;
        self.pos += n;
        Ok(&self.input[start..self.pos])
    }

    fn take_byte(&mut self) -> Result<u8, Error> {
        let byte = *self.input.get(self.pos).ok_or(Error::UnexpectedEnd)?;
        self.pos += 1;
        Ok(byte)
    }

    fn take_array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut array = [0u8; N];
        array.copy_from_slice(self.take(N)?);
        Ok(array)
    }

    /// Minimal LEB128 varint whose value fits in `bits` bits.
    fn uvarint(&mut self, bits: u32) -> Result<u128, Error> {
        let mut value: u128 = 0;
        let mut shift: u32 = 0;
        loop {
            let byte = self.take_byte()?;
            let low = u128::from(byte & 0x7f);
            if shift >= bits {
                return Err(Error::VarintOverflow);
            }
            let room = bits - shift;
            if room < 7 && low >> room != 0 {
                return Err(Error::VarintOverflow);
            }
            value |= low << shift;
            if byte & 0x80 == 0 {
                if byte == 0 && shift > 0 {
                    return Err(Error::NonMinimalVarint);
                }
                return Ok(value);
            }
            shift += 7;
        }
    }

    fn unsigned<T: TryFrom<u128>>(&mut self, bits: u32) -> Result<T, Error> {
        T::try_from(self.uvarint(bits)?).map_err(|_| Error::VarintOverflow)
    }

    fn signed<T: TryFrom<i128>>(&mut self, bits: u32) -> Result<T, Error> {
        let raw = self.uvarint(bits)?;
        // Zigzag decoding; the `as` casts reinterpret bits and cannot lose information here.
        let value = ((raw >> 1) as i128) ^ -((raw & 1) as i128);
        T::try_from(value).map_err(|_| Error::VarintOverflow)
    }

    /// A length or count prefix, as `usize`.
    fn length(&mut self) -> Result<usize, Error> {
        let len = self.uvarint(64)?;
        usize::try_from(len).map_err(|_| Error::VarintOverflow)
    }

    /// A sequence or map element count, checked against `max_seq_len`.
    fn count(&mut self) -> Result<usize, Error> {
        let len = self.uvarint(64)?;
        match usize::try_from(len) {
            Ok(len) if len <= self.limits.max_seq_len => Ok(len),
            _ => Err(Error::SequenceTooLong {
                len: u64::try_from(len).unwrap_or(u64::MAX),
                limit: self.limits.max_seq_len,
            }),
        }
    }

    fn byte_string(&mut self) -> Result<&'de [u8], Error> {
        let len = self.length()?;
        self.take(len)
    }

    fn string(&mut self) -> Result<&'de str, Error> {
        std::str::from_utf8(self.byte_string()?).map_err(|_| Error::InvalidUtf8)
    }

    fn enter(&mut self) -> Result<(), Error> {
        if self.depth >= self.limits.max_depth {
            return Err(Error::TooDeep(self.limits.max_depth));
        }
        self.depth += 1;
        Ok(())
    }

    fn leave(&mut self) {
        self.depth -= 1;
    }

    fn nested<V, F>(&mut self, visit: F) -> Result<V, Error>
    where
        F: FnOnce(&mut Self) -> Result<V, Error>,
    {
        self.enter()?;
        let value = visit(self)?;
        self.leave();
        Ok(value)
    }
}

impl<'de> de::Deserializer<'de> for &mut Decoder<'de> {
    type Error = Error;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Error> {
        Err(Error::Unsupported(
            "self-describing decoding (untagged, internally tagged, or flattened types)",
        ))
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Error> {
        Err(Error::Unsupported("ignored values"))
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.take_byte()? {
            0 => visitor.visit_bool(false),
            1 => visitor.visit_bool(true),
            other => Err(Error::InvalidBool(other)),
        }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_i8(i8::from_be_bytes(self.take_array()?))
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_i16(self.signed(16)?)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_i32(self.signed(32)?)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_i64(self.signed(64)?)
    }

    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_i128(self.signed(128)?)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u8(self.take_byte()?)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u16(self.unsigned(16)?)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u32(self.unsigned(32)?)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u64(self.unsigned(64)?)
    }

    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_u128(self.unsigned(128)?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let value = f32::from_bits(u32::from_be_bytes(self.take_array()?));
        if value.is_nan() {
            return Err(Error::NaN);
        }
        visitor.visit_f32(value)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let value = f64::from_bits(u64::from_be_bytes(self.take_array()?));
        if value.is_nan() {
            return Err(Error::NaN);
        }
        visitor.visit_f64(value)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let code: u32 = self.unsigned(32)?;
        visitor.visit_char(char::from_u32(code).ok_or(Error::InvalidChar(code))?)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_borrowed_str(self.string()?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_borrowed_bytes(self.byte_string()?)
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        match self.take_byte()? {
            0 => visitor.visit_none(),
            1 => self.nested(|de| visitor.visit_some(de)),
            other => Err(Error::InvalidOptionTag(other)),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        visitor.visit_unit()
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.nested(|de| visitor.visit_newtype_struct(de))
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let count = self.count()?;
        self.nested(|de| visit_elements(de, count, visitor))
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Error> {
        self.nested(|de| visit_elements(de, len, visitor))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Error> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        let count = self.count()?;
        self.nested(|de| {
            let mut access = MapAccess {
                de,
                remaining: count,
                previous_key: None,
                fields: None,
            };
            let value = visitor.visit_map(&mut access)?;
            if access.remaining != 0 {
                return Err(Error::LengthMismatch);
            }
            Ok(value)
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        // A field the type can do without may be absent: a build from before the field existed
        // wrote the value, or it holds its default. `from_slice` settles whether it had to be there.
        let found = self.uvarint(64)?;
        let remaining = match usize::try_from(found) {
            Ok(found) if found <= fields.len() => found,
            _ => {
                return Err(Error::FieldCount {
                    expected: fields.len(),
                    found: u64::try_from(found).unwrap_or(u64::MAX),
                });
            }
        };
        self.nested(|de| {
            let mut access = MapAccess {
                de,
                remaining,
                previous_key: None,
                fields: Some(fields),
            };
            let value = visitor.visit_map(&mut access)?;
            if access.remaining != 0 {
                return Err(Error::LengthMismatch);
            }
            Ok(value)
        })
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        let variant = self.string()?;
        if !variants.contains(&variant) {
            return Err(Error::UnknownVariant(variant.to_owned()));
        }
        self.nested(|de| visitor.visit_enum(EnumAccess { de, variant }))
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Error> {
        self.deserialize_str(visitor)
    }
}

fn visit_elements<'de, V: Visitor<'de>>(
    de: &mut Decoder<'de>,
    count: usize,
    visitor: V,
) -> Result<V::Value, Error> {
    let mut access = SeqAccess {
        de,
        remaining: count,
    };
    let value = visitor.visit_seq(&mut access)?;
    if access.remaining != 0 {
        return Err(Error::LengthMismatch);
    }
    Ok(value)
}

struct SeqAccess<'a, 'de> {
    de: &'a mut Decoder<'de>,
    remaining: usize,
}

impl<'de> de::SeqAccess<'de> for SeqAccess<'_, 'de> {
    type Error = Error;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Error> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.remaining)
    }
}

/// Map and struct entries. Keys must be strictly increasing in the bytewise order of their
/// encodings; struct keys must also name declared fields.
struct MapAccess<'a, 'de> {
    de: &'a mut Decoder<'de>,
    remaining: usize,
    previous_key: Option<&'de [u8]>,
    fields: Option<&'static [&'static str]>,
}

impl<'de> MapAccess<'_, 'de> {
    fn check_order(&mut self, key: &'de [u8]) -> Result<(), Error> {
        if let Some(previous) = self.previous_key {
            match previous.cmp(key) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => return Err(Error::DuplicateKey),
                std::cmp::Ordering::Greater => return Err(Error::UnsortedKeys),
            }
        }
        self.previous_key = Some(key);
        Ok(())
    }
}

impl<'de> de::MapAccess<'de> for MapAccess<'_, 'de> {
    type Error = Error;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Error> {
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        let input = self.de.input;
        let start = self.de.pos;
        match self.fields {
            Some(fields) => {
                let name = self.de.string()?;
                self.check_order(&input[start..self.de.pos])?;
                if !fields.contains(&name) {
                    return Err(Error::UnknownField(name.to_owned()));
                }
                seed.deserialize(BorrowedStrDeserializer::<Error>::new(name))
                    .map(Some)
            }
            None => {
                let key = seed.deserialize(&mut *self.de)?;
                self.check_order(&input[start..self.de.pos])?;
                Ok(Some(key))
            }
        }
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Error> {
        seed.deserialize(&mut *self.de)
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.remaining)
    }
}

struct EnumAccess<'a, 'de> {
    de: &'a mut Decoder<'de>,
    variant: &'de str,
}

impl<'a, 'de> de::EnumAccess<'de> for EnumAccess<'a, 'de> {
    type Error = Error;
    type Variant = VariantAccess<'a, 'de>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, VariantAccess<'a, 'de>), Error> {
        let value = seed.deserialize(BorrowedStrDeserializer::<Error>::new(self.variant))?;
        Ok((value, VariantAccess { de: self.de }))
    }
}

struct VariantAccess<'a, 'de> {
    de: &'a mut Decoder<'de>,
}

impl<'de> de::VariantAccess<'de> for VariantAccess<'_, 'de> {
    type Error = Error;

    fn unit_variant(self) -> Result<(), Error> {
        Ok(())
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Error> {
        seed.deserialize(&mut *self.de)
    }

    fn tuple_variant<V: Visitor<'de>>(self, len: usize, visitor: V) -> Result<V::Value, Error> {
        de::Deserializer::deserialize_tuple(&mut *self.de, len, visitor)
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Error> {
        de::Deserializer::deserialize_struct(&mut *self.de, "", fields, visitor)
    }
}
