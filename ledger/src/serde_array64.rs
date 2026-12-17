// Custom serde (de)serializer for Vec<[u8; 64]>.
//
// serde 1.x hard-codes impls only for arrays up to [T; 32]; larger arrays need
// explicit support.  This module bridges the gap for the note commitment type.

use serde::{
    Deserializer, Serializer,
    de::{Error, SeqAccess, Visitor},
    ser::SerializeSeq,
};

pub fn serialize<S: Serializer>(val: &[[u8; 64]], s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(val.len()))?;
    for item in val {
        seq.serialize_element(item.as_ref())?;
    }
    seq.end()
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<[u8; 64]>, D::Error> {
    struct Vis;
    impl<'de> Visitor<'de> for Vis {
        type Value = Vec<[u8; 64]>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "sequence of 64-byte arrays")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(bytes) = seq.next_element::<Vec<u8>>()? {
                let arr: [u8; 64] = bytes
                    .try_into()
                    .map_err(|_| A::Error::custom("expected exactly 64 bytes"))?;
                out.push(arr);
            }
            Ok(out)
        }
    }
    d.deserialize_seq(Vis)
}
