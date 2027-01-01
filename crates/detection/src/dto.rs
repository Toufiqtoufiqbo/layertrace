//! Bounded deserialization helpers for external detection DTOs (R-12).
//!
//! These helpers enforce structural limits while parsing, before constructing
//! trusted validation/evaluation objects. They are intentionally internal; all
//! public DTO `Deserialize` implementations route through them.

use std::fmt;
use std::marker::PhantomData;

use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};

pub(crate) use crate::limits::{
    MAX_DTO_COLLECTION_ITEMS, MAX_DTO_CONDITION_DEPTH, MAX_DTO_CONDITION_NODES,
    MAX_DTO_PAYLOAD_BYTES, MAX_DTO_STRING_BYTES,
};
/// Maximum rule ID bytes accepted during DTO parsing.
pub(crate) const MAX_DTO_RULE_ID_BYTES: usize = 64;
/// Maximum condition path bytes accepted in condition result DTOs.
pub(crate) const MAX_DTO_CONDITION_PATH_BYTES: usize = 256;
/// Maximum condition result leaves accepted in one result/finding DTO.
pub(crate) const MAX_DTO_CONDITION_RESULTS: usize = 256;
/// Maximum feature observations accepted in a context DTO.
pub(crate) const MAX_DTO_FEATURE_OBSERVATIONS: usize =
    crate::limits::MAX_FEATURE_CONTEXT_OBSERVATIONS;
/// Maximum availability reasons accepted in a finding DTO (closed enum has 9).
pub(crate) const MAX_DTO_AVAILABILITY_REASONS: usize = 32;
/// Maximum findings/results accepted in one outcome DTO.
pub(crate) const MAX_DTO_OUTCOME_EVALUATIONS: usize = 256;
/// Maximum not-evaluated sample records accepted in one outcome DTO.
pub(crate) const MAX_DTO_NOT_EVALUATED_RECORDS: usize = 4_096;
/// Maximum validation issue records accepted in a report DTO.
pub(crate) const MAX_DTO_VALIDATION_ISSUES: usize = 256;
/// Maximum tiny enum/tag/key token bytes accepted during map parsing.
pub(crate) const MAX_DTO_TOKEN_BYTES: usize = 32;

/// A string whose deserialization rejects values over `MAX` bytes before
/// storing them. Avoids unbounded owned strings for bounded text fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundedString<const MAX: usize>(pub(crate) String);

impl<'de, const MAX: usize> Deserialize<'de> for BoundedString<MAX> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedStringVisitor<const MAX: usize>;
        impl<const MAX: usize> Visitor<'_> for BoundedStringVisitor<MAX> {
            type Value = BoundedString<MAX>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                write!(formatter, "a string of at most {MAX} bytes")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.len() > MAX {
                    return Err(E::custom(format!(
                        "string length {} exceeds maximum {} bytes",
                        value.len(),
                        MAX
                    )));
                }
                Ok(BoundedString(value.to_owned()))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value.len() > MAX {
                    return Err(E::custom(format!(
                        "string length {} exceeds maximum {} bytes",
                        value.len(),
                        MAX
                    )));
                }
                Ok(BoundedString(value))
            }
        }
        deserializer.deserialize_string(BoundedStringVisitor::<MAX>)
    }
}

pub(crate) fn deserialize_bounded_string<'de, D, const MAX: usize>(
    deserializer: D,
) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    BoundedString::<MAX>::deserialize(deserializer).map(|value| value.0)
}

/// A `Vec<T>` whose deserialization rejects more than `MAX` elements while
/// parsing rather than allocating the full input sequence first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BoundedVec<T, const MAX: usize>(pub(crate) Vec<T>);

impl<'de, T, const MAX: usize> Deserialize<'de> for BoundedVec<T, MAX>
where
    T: Deserialize<'de>,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BoundedVecVisitor<T, const MAX: usize>(PhantomData<T>);
        impl<'de, T, const MAX: usize> Visitor<'de> for BoundedVecVisitor<T, MAX>
        where
            T: Deserialize<'de>,
        {
            type Value = BoundedVec<T, MAX>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                write!(formatter, "an array of at most {MAX} items")
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                if let Some(lower) = seq.size_hint() {
                    if lower > MAX {
                        return Err(de::Error::custom(format!(
                            "collection lower bound {lower} exceeds maximum {MAX} items"
                        )));
                    }
                }
                let mut values = Vec::new();
                while let Some(value) = seq.next_element()? {
                    if values.len() >= MAX {
                        return Err(de::Error::custom(format!(
                            "collection length exceeds maximum {MAX} items"
                        )));
                    }
                    values.push(value);
                }
                Ok(BoundedVec(values))
            }
        }
        deserializer.deserialize_seq(BoundedVecVisitor::<T, MAX>(PhantomData))
    }
}
