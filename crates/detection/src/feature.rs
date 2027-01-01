//! Typed feature values, availability states, provenance, context and the
//! frozen MVP feature catalog used by rule validation.
//!
//! Phase 1.2 does not parse files or extract features from binaries. Feature
//! observations are supplied by deterministic test contexts; no filesystem,
//! wall-clock, hostname or randomness is read here.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use layertrace_binary_analysis::BinaryFormat;
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::dto::{
    BoundedString, BoundedVec, MAX_DTO_COLLECTION_ITEMS, MAX_DTO_FEATURE_OBSERVATIONS,
    MAX_DTO_PAYLOAD_BYTES, MAX_DTO_STRING_BYTES, MAX_DTO_TOKEN_BYTES, deserialize_bounded_string,
};
use crate::error::DetectionError;
use crate::limits::MAX_FEATURE_CONTEXT_OBSERVATIONS;

/// Maximum bytes allowed for a single feature string/enum/descriptor/key.
pub const MAX_FEATURE_STRING_BYTES: usize = 4_096;
/// Maximum items allowed in a feature set collection.
pub const MAX_FEATURE_COLLECTION_ITEMS: usize = 256;
/// Maximum conservative total payload bytes per FeatureContext/observation.
pub const MAX_FEATURE_PAYLOAD_BYTES: usize = 65_536;
/// Source component identity allowed for MVP provenance.
pub const MVP_SOURCE_COMPONENT: &str = "layertrace-binary-analysis";

/// Supported feature-model version catalog (single frozen MVP version).
pub const SUPPORTED_FEATURE_MODEL_VERSIONS: &[&str] = &[crate::DETECTION_FEATURE_MODEL_VERSION];

/// True when `value` is a canonical lowercase 64-character hexadecimal SHA-256.
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// True when `version` is in the supported feature-model catalog.
pub fn is_supported_feature_model_version(version: &str) -> bool {
    SUPPORTED_FEATURE_MODEL_VERSIONS.contains(&version)
}

/// Stable feature identifier (e.g. `artifact.format`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct FeatureKey(String);

impl<'de> Deserialize<'de> for FeatureKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Self(deserialize_bounded_string::<D, MAX_DTO_STRING_BYTES>(
            deserializer,
        )?))
    }
}

impl FeatureKey {
    pub fn new(key: impl Into<String>) -> Self {
        Self(key.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for FeatureKey {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for FeatureKey {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl From<&str> for FeatureKey {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl From<String> for FeatureKey {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Display for FeatureKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Declared value type of a feature (no floating point in MVP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FeatureValueType {
    Bool,
    UInt,
    Int,
    Enum,
    String,
    StringSet,
}

/// Explicit feature usage role. Only `PredicateEligible` features may appear
/// as condition predicate leaves; identity/metadata-only features may still be
/// listed as required extraction inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FeatureRole {
    PredicateEligible,
    IdentityOnly,
    MetadataOnly,
}

impl FeatureRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PredicateEligible => "PREDICATE_ELIGIBLE",
            Self::IdentityOnly => "IDENTITY_ONLY",
            Self::MetadataOnly => "METADATA_ONLY",
        }
    }

    pub fn is_predicate_eligible(self) -> bool {
        self == Self::PredicateEligible
    }
}

/// Typed deterministic feature value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FeatureValue {
    Bool(bool),
    UInt(u64),
    Int(i64),
    Enum(String),
    String(String),
    StringSet(BTreeSet<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeatureValueTag {
    Bool,
    UInt,
    Int,
    Enum,
    String,
    StringSet,
}

impl<'de> Deserialize<'de> for FeatureValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FeatureValueVisitor;
        impl<'de> Visitor<'de> for FeatureValueVisitor {
            type Value = FeatureValue;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("a feature value map with 'kind' and 'value'")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut tag: Option<FeatureValueTag> = None;
                let mut value: Option<FeatureValue> = None;
                while let Some(key) = map.next_key::<BoundedString<MAX_DTO_TOKEN_BYTES>>()? {
                    match key.0.as_str() {
                        "kind" => {
                            if tag.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            let raw = map.next_value::<BoundedString<MAX_DTO_TOKEN_BYTES>>()?;
                            tag = Some(match raw.0.as_str() {
                                "BOOL" => FeatureValueTag::Bool,
                                "U_INT" => FeatureValueTag::UInt,
                                "INT" => FeatureValueTag::Int,
                                "ENUM" => FeatureValueTag::Enum,
                                "STRING" => FeatureValueTag::String,
                                "STRING_SET" => FeatureValueTag::StringSet,
                                other => {
                                    return Err(de::Error::unknown_variant(
                                        other,
                                        &["BOOL", "U_INT", "INT", "ENUM", "STRING", "STRING_SET"],
                                    ));
                                }
                            });
                        }
                        "value" => {
                            if value.is_some() {
                                return Err(de::Error::duplicate_field("value"));
                            }
                            let Some(tag) = tag else {
                                return Err(de::Error::custom(
                                    "feature value 'kind' must precede 'value' in DTO",
                                ));
                            };
                            value = Some(parse_feature_value(tag, &mut map)?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(other, &["kind", "value"]));
                        }
                    }
                }
                let Some(_) = tag else {
                    return Err(de::Error::missing_field("kind"));
                };
                value.ok_or_else(|| de::Error::missing_field("value"))
            }
        }
        deserializer.deserialize_map(FeatureValueVisitor)
    }
}

fn parse_feature_value<'de, A>(tag: FeatureValueTag, map: &mut A) -> Result<FeatureValue, A::Error>
where
    A: MapAccess<'de>,
{
    match tag {
        FeatureValueTag::Bool => Ok(FeatureValue::Bool(map.next_value::<bool>()?)),
        FeatureValueTag::UInt => Ok(FeatureValue::UInt(map.next_value::<u64>()?)),
        FeatureValueTag::Int => Ok(FeatureValue::Int(map.next_value::<i64>()?)),
        FeatureValueTag::Enum => Ok(FeatureValue::Enum(
            map.next_value::<BoundedString<MAX_DTO_STRING_BYTES>>()?.0,
        )),
        FeatureValueTag::String => Ok(FeatureValue::String(
            map.next_value::<BoundedString<MAX_DTO_STRING_BYTES>>()?.0,
        )),
        FeatureValueTag::StringSet => Ok(FeatureValue::StringSet(
            map.next_value_seed(FeatureStringSetSeed)?,
        )),
    }
}

struct FeatureStringSetSeed;
impl<'de> serde::de::DeserializeSeed<'de> for FeatureStringSetSeed {
    type Value = BTreeSet<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StringSetVisitor;
        impl<'de> Visitor<'de> for StringSetVisitor {
            type Value = BTreeSet<String>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                write!(
                    formatter,
                    "an array of at most {MAX_DTO_COLLECTION_ITEMS} bounded strings"
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut seen = 0usize;
                let mut payload = 0usize;
                let mut values = BTreeSet::new();
                while let Some(value) = seq.next_element::<BoundedString<MAX_DTO_STRING_BYTES>>()? {
                    if seen >= MAX_DTO_COLLECTION_ITEMS {
                        return Err(de::Error::custom(format!(
                            "string set exceeds maximum {MAX_DTO_COLLECTION_ITEMS} items"
                        )));
                    }
                    seen += 1;
                    payload = payload.saturating_add(value.0.len());
                    if payload > MAX_DTO_PAYLOAD_BYTES {
                        return Err(de::Error::custom(format!(
                            "string set payload exceeds maximum {MAX_DTO_PAYLOAD_BYTES} bytes"
                        )));
                    }
                    values.insert(value.0);
                }
                Ok(values)
            }
        }
        deserializer.deserialize_seq(StringSetVisitor)
    }
}

impl FeatureValue {
    pub fn value_type(&self) -> FeatureValueType {
        match self {
            Self::Bool(_) => FeatureValueType::Bool,
            Self::UInt(_) => FeatureValueType::UInt,
            Self::Int(_) => FeatureValueType::Int,
            Self::Enum(_) => FeatureValueType::Enum,
            Self::String(_) => FeatureValueType::String,
            Self::StringSet(_) => FeatureValueType::StringSet,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        if let Self::Bool(value) = self {
            Some(*value)
        } else {
            None
        }
    }

    pub fn as_uint(&self) -> Option<u64> {
        if let Self::UInt(value) = self {
            Some(*value)
        } else {
            None
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        if let Self::Int(value) = self {
            Some(*value)
        } else {
            None
        }
    }

    pub fn as_enum(&self) -> Option<&str> {
        if let Self::Enum(value) = self {
            Some(value)
        } else {
            None
        }
    }

    pub fn as_string(&self) -> Option<&str> {
        if let Self::String(value) = self {
            Some(value)
        } else {
            None
        }
    }

    pub fn as_string_set(&self) -> Option<&BTreeSet<String>> {
        if let Self::StringSet(value) = self {
            Some(value)
        } else {
            None
        }
    }

    /// Conservative payload byte estimate for accounting/bounds.
    pub fn payload_bytes(&self) -> usize {
        match self {
            Self::Bool(_) => 1,
            Self::UInt(_) | Self::Int(_) => 8,
            Self::Enum(text) | Self::String(text) => text.len(),
            Self::StringSet(values) => values
                .iter()
                .fold(0usize, |acc, item| acc.saturating_add(item.len())),
        }
    }

    /// Validate bounded MVP value limits.
    pub fn validate_bounds(&self) -> Result<(), DetectionError> {
        match self {
            Self::Enum(text) | Self::String(text) => {
                if text.len() > MAX_FEATURE_STRING_BYTES {
                    return Err(DetectionError::PayloadLimitExceeded(format!(
                        "string/enum length {} exceeds maximum {} bytes",
                        text.len(),
                        MAX_FEATURE_STRING_BYTES
                    )));
                }
            }
            Self::StringSet(values) => {
                if values.len() > MAX_FEATURE_COLLECTION_ITEMS {
                    return Err(DetectionError::PayloadLimitExceeded(format!(
                        "string set cardinality {} exceeds maximum {} items",
                        values.len(),
                        MAX_FEATURE_COLLECTION_ITEMS
                    )));
                }
                for value in values {
                    if value.len() > MAX_FEATURE_STRING_BYTES {
                        return Err(DetectionError::PayloadLimitExceeded(format!(
                            "string set item length {} exceeds maximum {} bytes",
                            value.len(),
                            MAX_FEATURE_STRING_BYTES
                        )));
                    }
                }
            }
            Self::Bool(_) | Self::UInt(_) | Self::Int(_) => {}
        }
        if self.payload_bytes() > MAX_FEATURE_PAYLOAD_BYTES {
            return Err(DetectionError::PayloadLimitExceeded(format!(
                "feature value payload {} exceeds maximum {} bytes",
                self.payload_bytes(),
                MAX_FEATURE_PAYLOAD_BYTES
            )));
        }
        Ok(())
    }
}

/// Closed list of approved reasons why a feature is unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AvailabilityReason {
    UnsupportedFormat,
    HeaderUnparsed,
    FeatureNotImplemented,
    ParserTruncated,
    ParserLimitReached,
    SilentPartialCap,
    BudgetOrDeadline,
    EvidenceCapacity,
    InternalError,
}

impl AvailabilityReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedFormat => "UNSUPPORTED_FORMAT",
            Self::HeaderUnparsed => "HEADER_UNPARSED",
            Self::FeatureNotImplemented => "FEATURE_NOT_IMPLEMENTED",
            Self::ParserTruncated => "PARSER_TRUNCATED",
            Self::ParserLimitReached => "PARSER_LIMIT_REACHED",
            Self::SilentPartialCap => "SILENT_PARTIAL_CAP",
            Self::BudgetOrDeadline => "BUDGET_OR_DEADLINE",
            Self::EvidenceCapacity => "EVIDENCE_CAPACITY",
            Self::InternalError => "INTERNAL_ERROR",
        }
    }
}

/// Truth-preserving availability state for a feature observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "data", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FeatureAvailability {
    Present(FeatureValue),
    AbsentConfirmed,
    Unknown(AvailabilityReason),
}

impl FeatureAvailability {
    pub fn value(&self) -> Option<&FeatureValue> {
        if let Self::Present(value) = self {
            Some(value)
        } else {
            None
        }
    }

    pub fn reason(&self) -> Option<AvailabilityReason> {
        if let Self::Unknown(reason) = self {
            Some(*reason)
        } else {
            None
        }
    }
}

/// Completeness of a feature observation. A `Partial` observation is treated
/// conservatively as UNKNOWN during predicate evaluation; it is never used as
/// confirmed absence or as a complete value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObservationCompleteness {
    Complete,
    Partial,
}

/// Honest parser-version status for Phase 1/1.2 (no independent parser version
/// exists in current BinaryAnalysis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ParserProvenanceStatus {
    NotIndependentlyVersioned,
}

/// Source layer of a feature observation in the MVP (root binary only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FeatureSourceLayer {
    RootBinaryAnalysis,
}

/// Whether a feature value is directly parsed or deterministically derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObservationKind {
    Parsed,
    Derived,
}

/// Provenance metadata attached to a feature observation when supplied by the
/// evaluator caller. Phase 1.2 validates provenance invariants on construction,
/// context insertion and deserialization; it never fabricates a parser version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeatureProvenance {
    artifact_sha256: String,
    source_component: String,
    source_format: Option<BinaryFormat>,
    parser: Option<String>,
    tool_version: String,
    parser_version: Option<String>,
    parser_provenance_status: ParserProvenanceStatus,
    feature_model_version: String,
    source_layer: FeatureSourceLayer,
    raw_or_derived: ObservationKind,
    transformation: Option<String>,
    reproducible: bool,
}

impl FeatureProvenance {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        artifact_sha256: impl Into<String>,
        source_component: impl Into<String>,
        source_format: Option<BinaryFormat>,
        parser: Option<String>,
        tool_version: impl Into<String>,
        parser_provenance_status: ParserProvenanceStatus,
        feature_model_version: impl Into<String>,
        source_layer: FeatureSourceLayer,
        raw_or_derived: ObservationKind,
        transformation: Option<String>,
        reproducible: bool,
    ) -> Result<Self, DetectionError> {
        let provenance = Self {
            artifact_sha256: artifact_sha256.into(),
            source_component: source_component.into(),
            source_format,
            parser,
            tool_version: tool_version.into(),
            parser_version: None,
            parser_provenance_status,
            feature_model_version: feature_model_version.into(),
            source_layer,
            raw_or_derived,
            transformation,
            reproducible,
        };
        provenance.validate()?;
        Ok(provenance)
    }

    pub fn validate(&self) -> Result<(), DetectionError> {
        if !is_valid_sha256_hex(&self.artifact_sha256) {
            return Err(DetectionError::InvalidProvenance(format!(
                "artifact_sha256 must be 64 lowercase hex characters: '{}'",
                self.artifact_sha256
            )));
        }
        if self.source_component != MVP_SOURCE_COMPONENT {
            return Err(DetectionError::InvalidProvenance(format!(
                "source_component must be '{MVP_SOURCE_COMPONENT}'"
            )));
        }
        if self.parser_version.is_some() {
            return Err(DetectionError::InvalidProvenance(
                "parser_version must be null: independent parser version is unavailable"
                    .to_string(),
            ));
        }
        if !is_supported_feature_model_version(&self.feature_model_version) {
            return Err(DetectionError::InvalidProvenance(format!(
                "unsupported feature_model_version '{}'",
                self.feature_model_version
            )));
        }
        if self.tool_version.trim().is_empty() {
            return Err(DetectionError::InvalidProvenance(
                "tool_version must not be empty".to_string(),
            ));
        }
        let expected_parser = match self.source_format {
            Some(BinaryFormat::Pe) => Some("pe"),
            Some(BinaryFormat::Elf) => Some("elf"),
            Some(BinaryFormat::MachO) => Some("macho"),
            Some(BinaryFormat::None) | None => None,
        };
        let Some(expected_parser) = expected_parser else {
            return Err(DetectionError::InvalidProvenance(
                "source_format must be PE, ELF or MACH_O".to_string(),
            ));
        };
        if self.parser.as_deref() != Some(expected_parser) {
            return Err(DetectionError::InvalidProvenance(format!(
                "parser must match source_format '{expected_parser}'"
            )));
        }
        match self.raw_or_derived {
            ObservationKind::Parsed => {
                if self.transformation.is_some() {
                    return Err(DetectionError::InvalidProvenance(
                        "PARSED observations must not carry a transformation label".to_string(),
                    ));
                }
            }
            ObservationKind::Derived => match &self.transformation {
                Some(transformation) if !transformation.trim().is_empty() => {}
                _ => {
                    return Err(DetectionError::InvalidProvenance(
                        "DERIVED observations require a non-empty transformation label".to_string(),
                    ));
                }
            },
        }
        if !self.reproducible {
            return Err(DetectionError::InvalidProvenance(
                "reproducible must be true for deterministic MVP feature observations".to_string(),
            ));
        }
        for (field, value) in [
            ("source_component", Some(self.source_component.as_str())),
            ("parser", self.parser.as_deref()),
            ("tool_version", Some(self.tool_version.as_str())),
            (
                "feature_model_version",
                Some(self.feature_model_version.as_str()),
            ),
            ("transformation", self.transformation.as_deref()),
        ] {
            if let Some(value) = value {
                if value.len() > MAX_FEATURE_STRING_BYTES {
                    return Err(DetectionError::InvalidProvenance(format!(
                        "{field} length {} exceeds maximum {} bytes",
                        value.len(),
                        MAX_FEATURE_STRING_BYTES
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn validate_for_artifact(&self, artifact_sha256: &str) -> Result<(), DetectionError> {
        self.validate()?;
        if self.artifact_sha256 != artifact_sha256 {
            return Err(DetectionError::InvalidProvenance(
                "provenance artifact_sha256 does not match context artifact_sha256".to_string(),
            ));
        }
        Ok(())
    }

    pub fn payload_bytes(&self) -> usize {
        let mut total = 0usize;
        total = total.saturating_add(self.artifact_sha256.len());
        total = total.saturating_add(self.source_component.len());
        if let Some(parser) = &self.parser {
            total = total.saturating_add(parser.len());
        }
        total = total.saturating_add(self.tool_version.len());
        if let Some(parser_version) = &self.parser_version {
            total = total.saturating_add(parser_version.len());
        }
        total = total.saturating_add(self.feature_model_version.len());
        if let Some(transformation) = &self.transformation {
            total = total.saturating_add(transformation.len());
        }
        total
    }

    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn source_component(&self) -> &str {
        &self.source_component
    }

    pub fn source_format(&self) -> Option<BinaryFormat> {
        self.source_format
    }

    pub fn parser(&self) -> Option<&str> {
        self.parser.as_deref()
    }

    pub fn tool_version(&self) -> &str {
        &self.tool_version
    }

    pub fn parser_version(&self) -> Option<&str> {
        self.parser_version.as_deref()
    }

    pub fn parser_provenance_status(&self) -> ParserProvenanceStatus {
        self.parser_provenance_status
    }

    pub fn feature_model_version(&self) -> &str {
        &self.feature_model_version
    }

    pub fn source_layer(&self) -> FeatureSourceLayer {
        self.source_layer
    }

    pub fn raw_or_derived(&self) -> ObservationKind {
        self.raw_or_derived
    }

    pub fn transformation(&self) -> Option<&str> {
        self.transformation.as_deref()
    }

    pub fn reproducible(&self) -> bool {
        self.reproducible
    }
}

#[derive(Deserialize)]
struct FeatureProvenanceRepr {
    artifact_sha256: BoundedString<MAX_DTO_STRING_BYTES>,
    source_component: BoundedString<MAX_DTO_STRING_BYTES>,
    source_format: Option<BinaryFormat>,
    parser: Option<BoundedString<MAX_DTO_STRING_BYTES>>,
    tool_version: BoundedString<MAX_DTO_STRING_BYTES>,
    parser_version: Option<BoundedString<MAX_DTO_STRING_BYTES>>,
    parser_provenance_status: ParserProvenanceStatus,
    feature_model_version: BoundedString<MAX_DTO_STRING_BYTES>,
    source_layer: FeatureSourceLayer,
    raw_or_derived: ObservationKind,
    transformation: Option<BoundedString<MAX_DTO_STRING_BYTES>>,
    reproducible: bool,
}

impl<'de> Deserialize<'de> for FeatureProvenance {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = FeatureProvenanceRepr::deserialize(deserializer)?;
        if repr.parser_version.is_some() {
            return Err(serde::de::Error::custom(
                "parser_version must be null: independent parser version is unavailable",
            ));
        }
        let provenance = Self {
            artifact_sha256: repr.artifact_sha256.0,
            source_component: repr.source_component.0,
            source_format: repr.source_format,
            parser: repr.parser.map(|value| value.0),
            tool_version: repr.tool_version.0,
            parser_version: None,
            parser_provenance_status: repr.parser_provenance_status,
            feature_model_version: repr.feature_model_version.0,
            source_layer: repr.source_layer,
            raw_or_derived: repr.raw_or_derived,
            transformation: repr.transformation.map(|value| value.0),
            reproducible: repr.reproducible,
        };
        provenance.validate().map_err(serde::de::Error::custom)?;
        Ok(provenance)
    }
}

/// One concrete observation for a feature in a feature context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeatureObservation {
    feature_key: FeatureKey,
    availability: FeatureAvailability,
    completeness: ObservationCompleteness,
    provenance: Option<FeatureProvenance>,
}

#[derive(Deserialize)]
struct FeatureObservationRepr {
    feature_key: FeatureKey,
    availability: FeatureAvailability,
    completeness: ObservationCompleteness,
    provenance: Option<FeatureProvenance>,
}

impl<'de> Deserialize<'de> for FeatureObservation {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = FeatureObservationRepr::deserialize(deserializer)?;
        let observation = Self {
            feature_key: repr.feature_key,
            availability: repr.availability,
            completeness: repr.completeness,
            provenance: repr.provenance,
        };
        observation
            .validate_basic()
            .map_err(serde::de::Error::custom)?;
        Ok(observation)
    }
}

impl FeatureObservation {
    pub fn new(
        feature_key: FeatureKey,
        availability: FeatureAvailability,
        completeness: ObservationCompleteness,
        provenance: Option<FeatureProvenance>,
    ) -> Self {
        Self {
            feature_key,
            availability,
            completeness,
            provenance,
        }
    }

    pub fn present(feature_key: FeatureKey, value: FeatureValue) -> Self {
        Self::new(
            feature_key,
            FeatureAvailability::Present(value),
            ObservationCompleteness::Complete,
            None,
        )
    }

    pub fn absent_confirmed(feature_key: FeatureKey) -> Self {
        Self::new(
            feature_key,
            FeatureAvailability::AbsentConfirmed,
            ObservationCompleteness::Complete,
            None,
        )
    }

    pub fn unknown(feature_key: FeatureKey, reason: AvailabilityReason) -> Self {
        Self::new(
            feature_key,
            FeatureAvailability::Unknown(reason),
            ObservationCompleteness::Complete,
            None,
        )
    }

    pub fn partial(mut self) -> Self {
        self.completeness = ObservationCompleteness::Partial;
        self
    }

    pub fn with_provenance(mut self, provenance: FeatureProvenance) -> Self {
        self.provenance = Some(provenance);
        self
    }

    pub fn feature_key(&self) -> &FeatureKey {
        &self.feature_key
    }

    pub fn availability(&self) -> &FeatureAvailability {
        &self.availability
    }

    pub fn completeness(&self) -> ObservationCompleteness {
        self.completeness
    }

    pub fn provenance(&self) -> Option<&FeatureProvenance> {
        self.provenance.as_ref()
    }

    pub fn payload_bytes(&self) -> usize {
        let mut total = self.feature_key.as_str().len();
        if let Some(value) = self.availability.value() {
            total = total.saturating_add(value.payload_bytes());
        }
        if let Some(provenance) = &self.provenance {
            total = total.saturating_add(provenance.payload_bytes());
        }
        total
    }

    pub(crate) fn validate_basic(&self) -> Result<(), DetectionError> {
        if self.feature_key.as_str().is_empty() {
            return Err(DetectionError::EmptyFeatureKey);
        }
        if self.feature_key.as_str().len() > MAX_FEATURE_STRING_BYTES {
            return Err(DetectionError::PayloadLimitExceeded(format!(
                "feature key length {} exceeds maximum {} bytes",
                self.feature_key.as_str().len(),
                MAX_FEATURE_STRING_BYTES
            )));
        }
        if let Some(value) = self.availability.value() {
            value.validate_bounds()?;
        }
        if let Some(provenance) = &self.provenance {
            provenance.validate()?;
        }
        if self.payload_bytes() > MAX_FEATURE_PAYLOAD_BYTES {
            return Err(DetectionError::PayloadLimitExceeded(format!(
                "feature observation payload {} exceeds maximum {} bytes",
                self.payload_bytes(),
                MAX_FEATURE_PAYLOAD_BYTES
            )));
        }
        Ok(())
    }

    pub fn validate(&self, artifact_sha256: &str) -> Result<(), DetectionError> {
        self.validate_basic()?;
        if let Some(provenance) = &self.provenance {
            provenance.validate_for_artifact(artifact_sha256)?;
        }
        Ok(())
    }
}

/// Metadata for one feature in the frozen MVP feature catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeatureSpec {
    key: FeatureKey,
    value_type: FeatureValueType,
    role: FeatureRole,
    supported_formats: Vec<BinaryFormat>,
    allowed_enum_values: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct FeatureSpecRepr {
    key: FeatureKey,
    value_type: FeatureValueType,
    role: FeatureRole,
    supported_formats: BoundedVec<BinaryFormat, MAX_DTO_COLLECTION_ITEMS>,
    allowed_enum_values:
        Option<BoundedVec<BoundedString<MAX_DTO_STRING_BYTES>, MAX_DTO_COLLECTION_ITEMS>>,
}

impl<'de> Deserialize<'de> for FeatureSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = FeatureSpecRepr::deserialize(deserializer)?;
        Ok(Self {
            key: repr.key,
            value_type: repr.value_type,
            role: repr.role,
            supported_formats: repr.supported_formats.0,
            allowed_enum_values: repr
                .allowed_enum_values
                .map(|values| values.0.into_iter().map(|value| value.0).collect()),
        })
    }
}

impl FeatureSpec {
    pub fn new(
        key: FeatureKey,
        value_type: FeatureValueType,
        role: FeatureRole,
        supported_formats: Vec<BinaryFormat>,
        allowed_enum_values: Option<Vec<String>>,
    ) -> Self {
        Self {
            key,
            value_type,
            role,
            supported_formats,
            allowed_enum_values,
        }
    }

    pub fn key(&self) -> &FeatureKey {
        &self.key
    }

    pub fn value_type(&self) -> FeatureValueType {
        self.value_type
    }

    pub fn role(&self) -> FeatureRole {
        self.role
    }

    pub fn supported_formats(&self) -> &[BinaryFormat] {
        &self.supported_formats
    }

    pub fn supports_format(&self, format: BinaryFormat) -> bool {
        self.supported_formats.contains(&format)
    }

    pub fn allows_enum_value(&self, value: &str) -> bool {
        match &self.allowed_enum_values {
            Some(allowed) => allowed.iter().any(|candidate| candidate == value),
            None => true,
        }
    }
}

/// Frozen MVP feature catalog used to validate rules and feature references.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureCatalog {
    specs: BTreeMap<FeatureKey, FeatureSpec>,
}

impl FeatureCatalog {
    pub fn new<I>(specs: I) -> Self
    where
        I: IntoIterator<Item = FeatureSpec>,
    {
        let mut map = BTreeMap::new();
        for spec in specs {
            map.insert(spec.key().clone(), spec);
        }
        Self { specs: map }
    }

    pub fn mvp() -> Self {
        use FeatureRole::{IdentityOnly, MetadataOnly, PredicateEligible};
        let all = vec![BinaryFormat::Pe, BinaryFormat::Elf, BinaryFormat::MachO];
        let spec = |key: &str,
                    value_type: FeatureValueType,
                    role: FeatureRole,
                    formats: Vec<BinaryFormat>,
                    allowed: Option<Vec<&str>>| {
            FeatureSpec::new(
                FeatureKey::new(key),
                value_type,
                role,
                formats,
                allowed.map(|values| values.into_iter().map(str::to_string).collect()),
            )
        };
        Self::new(vec![
            spec(
                "artifact.format",
                FeatureValueType::Enum,
                PredicateEligible,
                all.clone(),
                Some(vec!["PE", "ELF", "MACH_O"]),
            ),
            spec(
                "artifact.sha256",
                FeatureValueType::String,
                IdentityOnly,
                all.clone(),
                None,
            ),
            spec(
                "binary.parser_diagnostic_codes",
                FeatureValueType::StringSet,
                PredicateEligible,
                all.clone(),
                None,
            ),
            spec(
                "pe.section_alignment",
                FeatureValueType::UInt,
                MetadataOnly,
                vec![BinaryFormat::Pe],
                None,
            ),
            spec(
                "pe.file_alignment",
                FeatureValueType::UInt,
                MetadataOnly,
                vec![BinaryFormat::Pe],
                None,
            ),
            spec(
                "pe.alignment_relation_inconsistent",
                FeatureValueType::Bool,
                PredicateEligible,
                vec![BinaryFormat::Pe],
                None,
            ),
            spec(
                "pe.entry_point_rva",
                FeatureValueType::UInt,
                MetadataOnly,
                vec![BinaryFormat::Pe],
                None,
            ),
            spec(
                "pe.sections.parsed_complete",
                FeatureValueType::Bool,
                MetadataOnly,
                vec![BinaryFormat::Pe],
                None,
            ),
            spec(
                "pe.entry_point_in_parsed_sections",
                FeatureValueType::Enum,
                PredicateEligible,
                vec![BinaryFormat::Pe],
                Some(vec!["NO_ENTRY_POINT", "INSIDE", "OUTSIDE"]),
            ),
            spec(
                "binary.sections.parse_complete",
                FeatureValueType::Bool,
                MetadataOnly,
                vec![BinaryFormat::Pe, BinaryFormat::Elf],
                None,
            ),
            spec(
                "binary.sections.rwx_descriptors",
                FeatureValueType::StringSet,
                PredicateEligible,
                vec![BinaryFormat::Pe, BinaryFormat::Elf],
                None,
            ),
            spec(
                "macho.load_commands_complete",
                FeatureValueType::Bool,
                MetadataOnly,
                vec![BinaryFormat::MachO],
                None,
            ),
            spec(
                "macho.encrypted",
                FeatureValueType::Bool,
                PredicateEligible,
                vec![BinaryFormat::MachO],
                None,
            ),
        ])
    }

    pub fn spec(&self, key: &FeatureKey) -> Option<&FeatureSpec> {
        self.specs.get(key)
    }

    pub fn spec_by_key(&self, key: &str) -> Option<&FeatureSpec> {
        self.specs.get(key)
    }

    pub fn contains(&self, key: &FeatureKey) -> bool {
        self.specs.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.specs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.specs.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&FeatureKey, &FeatureSpec)> {
        self.specs.iter()
    }
}

/// Deterministic feature context for evaluating rules against synthetic or
/// pre-materialized feature observations. Construction and deserialization
/// validate canonical SHA-256 identity, supported feature-model version,
/// provenance invariants and payload bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FeatureContext {
    artifact_sha256: String,
    feature_model_version: String,
    features: BTreeMap<FeatureKey, FeatureObservation>,
}

impl FeatureContext {
    pub fn new(artifact_sha256: impl Into<String>) -> Result<Self, DetectionError> {
        let artifact_sha256 = artifact_sha256.into();
        if !is_valid_sha256_hex(&artifact_sha256) {
            return Err(DetectionError::InvalidArtifactSha256(artifact_sha256));
        }
        Ok(Self {
            artifact_sha256,
            feature_model_version: crate::DETECTION_FEATURE_MODEL_VERSION.to_string(),
            features: BTreeMap::new(),
        })
    }

    pub fn artifact_sha256(&self) -> &str {
        &self.artifact_sha256
    }

    pub fn feature_model_version(&self) -> &str {
        &self.feature_model_version
    }

    pub fn total_payload_bytes(&self) -> usize {
        self.features
            .values()
            .fold(0usize, |acc, item| acc.saturating_add(item.payload_bytes()))
    }

    pub fn insert_observation(
        &mut self,
        observation: FeatureObservation,
    ) -> Result<(), DetectionError> {
        let key = observation.feature_key().clone();
        if key.as_str().is_empty() {
            return Err(DetectionError::EmptyFeatureKey);
        }
        if self.features.contains_key(&key) {
            return Err(DetectionError::DuplicateFeatureObservation(
                key.as_str().to_string(),
            ));
        }
        if self.features.len() >= MAX_FEATURE_CONTEXT_OBSERVATIONS {
            return Err(DetectionError::PayloadLimitExceeded(format!(
                "feature context observation count exceeds maximum {} entries",
                MAX_FEATURE_CONTEXT_OBSERVATIONS
            )));
        }
        observation.validate(&self.artifact_sha256)?;
        let next_total = self
            .total_payload_bytes()
            .saturating_add(observation.payload_bytes());
        if next_total > MAX_FEATURE_PAYLOAD_BYTES {
            return Err(DetectionError::PayloadLimitExceeded(format!(
                "feature context payload {} exceeds maximum {} bytes",
                next_total, MAX_FEATURE_PAYLOAD_BYTES
            )));
        }
        self.features.insert(key, observation);
        Ok(())
    }

    pub fn insert_present(
        &mut self,
        key: impl Into<FeatureKey>,
        value: FeatureValue,
    ) -> Result<(), DetectionError> {
        self.insert_observation(FeatureObservation::present(key.into(), value))
    }

    pub fn insert_absent_confirmed(
        &mut self,
        key: impl Into<FeatureKey>,
    ) -> Result<(), DetectionError> {
        self.insert_observation(FeatureObservation::absent_confirmed(key.into()))
    }

    pub fn insert_unknown(
        &mut self,
        key: impl Into<FeatureKey>,
        reason: AvailabilityReason,
    ) -> Result<(), DetectionError> {
        self.insert_observation(FeatureObservation::unknown(key.into(), reason))
    }

    pub fn get(&self, key: &str) -> Option<&FeatureObservation> {
        self.features.get(key)
    }

    pub fn len(&self) -> usize {
        self.features.len()
    }

    pub fn is_empty(&self) -> bool {
        self.features.is_empty()
    }

    pub fn observations(&self) -> impl Iterator<Item = (&FeatureKey, &FeatureObservation)> {
        self.features.iter()
    }
}

#[derive(Deserialize)]
struct FeatureContextRepr {
    artifact_sha256: BoundedString<MAX_DTO_STRING_BYTES>,
    feature_model_version: BoundedString<MAX_DTO_STRING_BYTES>,
    features: FeatureContextFeatures,
}

struct FeatureContextFeatures(BTreeMap<FeatureKey, FeatureObservation>);

impl<'de> Deserialize<'de> for FeatureContextFeatures {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct FeaturesVisitor;
        impl<'de> Visitor<'de> for FeaturesVisitor {
            type Value = FeatureContextFeatures;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                write!(
                    formatter,
                    "a feature map of at most {MAX_DTO_FEATURE_OBSERVATIONS} entries"
                )
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                if let Some(lower) = map.size_hint() {
                    if lower > MAX_DTO_FEATURE_OBSERVATIONS {
                        return Err(de::Error::custom(format!(
                            "feature observation lower bound {lower} exceeds maximum {MAX_DTO_FEATURE_OBSERVATIONS}"
                        )));
                    }
                }
                let mut features = BTreeMap::new();
                let mut total_payload = 0usize;
                while let Some((key, observation)) =
                    map.next_entry::<FeatureKey, FeatureObservation>()?
                {
                    if features.len() >= MAX_DTO_FEATURE_OBSERVATIONS {
                        return Err(de::Error::custom(format!(
                            "feature observation count exceeds maximum {MAX_DTO_FEATURE_OBSERVATIONS}"
                        )));
                    }
                    if observation.feature_key() != &key {
                        return Err(de::Error::custom(
                            "feature map key does not match observation.feature_key",
                        ));
                    }
                    observation.validate_basic().map_err(de::Error::custom)?;
                    total_payload = total_payload.saturating_add(observation.payload_bytes());
                    if total_payload > MAX_DTO_PAYLOAD_BYTES {
                        return Err(de::Error::custom(format!(
                            "feature context payload exceeds maximum {MAX_DTO_PAYLOAD_BYTES} bytes"
                        )));
                    }
                    let observation_key: FeatureKey = key;
                    if features.insert(observation_key, observation).is_some() {
                        return Err(de::Error::custom("duplicate feature observation key"));
                    }
                }
                Ok(FeatureContextFeatures(features))
            }
        }
        deserializer.deserialize_map(FeaturesVisitor)
    }
}

impl<'de> Deserialize<'de> for FeatureContext {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let repr = FeatureContextRepr::deserialize(deserializer)?;
        if !is_valid_sha256_hex(&repr.artifact_sha256.0) {
            return Err(serde::de::Error::custom(
                "artifact_sha256 must be 64 lowercase hex characters",
            ));
        }
        if !is_supported_feature_model_version(&repr.feature_model_version.0) {
            return Err(serde::de::Error::custom(format!(
                "unsupported feature_model_version '{}'",
                repr.feature_model_version.0
            )));
        }
        let mut context = Self {
            artifact_sha256: repr.artifact_sha256.0,
            feature_model_version: repr.feature_model_version.0,
            features: BTreeMap::new(),
        };
        for (key, observation) in repr.features.0 {
            if observation.feature_key() != &key {
                return Err(serde::de::Error::custom(
                    "feature map key does not match observation.feature_key",
                ));
            }
            context
                .insert_observation(observation)
                .map_err(serde::de::Error::custom)?;
        }
        Ok(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const SHA2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn mvp_catalog_contains_all_frozen_mvp_features_and_roles() {
        let catalog = FeatureCatalog::mvp();
        assert_eq!(catalog.len(), 13);
        for key in [
            "artifact.format",
            "artifact.sha256",
            "binary.parser_diagnostic_codes",
            "pe.section_alignment",
            "pe.file_alignment",
            "pe.alignment_relation_inconsistent",
            "pe.entry_point_rva",
            "pe.sections.parsed_complete",
            "pe.entry_point_in_parsed_sections",
            "binary.sections.parse_complete",
            "binary.sections.rwx_descriptors",
            "macho.load_commands_complete",
            "macho.encrypted",
        ] {
            assert!(catalog.spec_by_key(key).is_some(), "missing {key}");
        }
        let role = |key: &str| catalog.spec_by_key(key).expect("spec").role();
        assert_eq!(role("artifact.format"), FeatureRole::PredicateEligible);
        assert_eq!(role("artifact.sha256"), FeatureRole::IdentityOnly);
        assert_eq!(
            role("binary.parser_diagnostic_codes"),
            FeatureRole::PredicateEligible
        );
        assert_eq!(role("pe.section_alignment"), FeatureRole::MetadataOnly);
        assert_eq!(role("pe.file_alignment"), FeatureRole::MetadataOnly);
        assert_eq!(
            role("pe.alignment_relation_inconsistent"),
            FeatureRole::PredicateEligible
        );
        assert_eq!(role("pe.entry_point_rva"), FeatureRole::MetadataOnly);
        assert_eq!(
            role("pe.sections.parsed_complete"),
            FeatureRole::MetadataOnly
        );
        assert_eq!(
            role("pe.entry_point_in_parsed_sections"),
            FeatureRole::PredicateEligible
        );
        assert_eq!(
            role("binary.sections.parse_complete"),
            FeatureRole::MetadataOnly
        );
        assert_eq!(
            role("binary.sections.rwx_descriptors"),
            FeatureRole::PredicateEligible
        );
        assert_eq!(
            role("macho.load_commands_complete"),
            FeatureRole::MetadataOnly
        );
        assert_eq!(role("macho.encrypted"), FeatureRole::PredicateEligible);

        let format = catalog.spec_by_key("artifact.format").expect("format");
        assert_eq!(format.value_type(), FeatureValueType::Enum);
        assert!(format.supports_format(BinaryFormat::Pe));
        assert!(format.allows_enum_value("PE"));
        assert!(!format.allows_enum_value("NONE"));
        let rwx = catalog
            .spec_by_key("binary.sections.rwx_descriptors")
            .expect("rwx");
        assert_eq!(rwx.value_type(), FeatureValueType::StringSet);
        assert!(rwx.supports_format(BinaryFormat::Pe));
        assert!(rwx.supports_format(BinaryFormat::Elf));
        assert!(!rwx.supports_format(BinaryFormat::MachO));
    }

    #[test]
    fn context_is_ordered_and_rejects_duplicates_empty_keys_and_invalid_sha() {
        let mut context = FeatureContext::new("a".repeat(64)).expect("valid sha");
        context
            .insert_present("b.key", FeatureValue::Bool(true))
            .expect("insert b");
        context
            .insert_present("a.key", FeatureValue::UInt(1))
            .expect("insert a");
        assert_eq!(context.len(), 2);
        assert_eq!(
            context.observations().next().map(|(k, _)| k.as_str()),
            Some("a.key")
        );
        assert!(matches!(
            context.insert_present("a.key", FeatureValue::UInt(2)),
            Err(DetectionError::DuplicateFeatureObservation(_))
        ));
        let mut empty = FeatureContext::new("a".repeat(64)).expect("valid sha");
        assert!(matches!(
            empty.insert_present("", FeatureValue::Bool(true)),
            Err(DetectionError::EmptyFeatureKey)
        ));
        for bad in [
            "",
            "abc",
            &"A".repeat(64),
            &"g".repeat(64),
            &format!("0x{}", "a".repeat(62)),
            &format!(" {} ", "a".repeat(64)),
        ] {
            assert!(matches!(
                FeatureContext::new(bad),
                Err(DetectionError::InvalidArtifactSha256(_))
            ));
        }
    }

    #[test]
    fn feature_value_and_context_payload_bounds_are_enforced() {
        let max_string = "x".repeat(MAX_FEATURE_STRING_BYTES);
        let too_long = "x".repeat(MAX_FEATURE_STRING_BYTES + 1);
        assert!(
            FeatureValue::String(max_string.clone())
                .validate_bounds()
                .is_ok()
        );
        assert!(FeatureValue::String(too_long).validate_bounds().is_err());
        let max_set: BTreeSet<String> = (0..MAX_FEATURE_COLLECTION_ITEMS)
            .map(|i| format!("s{i}"))
            .collect();
        assert!(
            FeatureValue::StringSet(max_set.clone())
                .validate_bounds()
                .is_ok()
        );
        let mut too_many = max_set;
        too_many.insert("extra".to_string());
        assert!(FeatureValue::StringSet(too_many).validate_bounds().is_err());

        let mut ctx = FeatureContext::new(SHA).expect("valid sha");
        assert!(
            ctx.insert_present(
                "artifact.sha256",
                FeatureValue::String("x".repeat(MAX_FEATURE_STRING_BYTES + 1))
            )
            .is_err()
        );
        assert!(
            ctx.insert_present(
                "binary.sections.rwx_descriptors",
                FeatureValue::StringSet(
                    (0..=MAX_FEATURE_COLLECTION_ITEMS)
                        .map(|i| format!("d{i}"))
                        .collect()
                )
            )
            .is_err()
        );
    }

    #[test]
    fn provenance_validates_invariants_and_serializes_null_parser_version() {
        let valid = FeatureProvenance::new(
            SHA,
            MVP_SOURCE_COMPONENT,
            Some(BinaryFormat::Pe),
            Some("pe".to_string()),
            "0.2.0",
            ParserProvenanceStatus::NotIndependentlyVersioned,
            crate::DETECTION_FEATURE_MODEL_VERSION,
            FeatureSourceLayer::RootBinaryAnalysis,
            ObservationKind::Derived,
            Some("pe_alignment_relation_v1".to_string()),
            true,
        )
        .expect("valid provenance");
        let encoded = serde_json::to_value(&valid).expect("serialize");
        assert_eq!(encoded["artifact_sha256"], json!(SHA));
        assert!(encoded["parser_version"].is_null());
        assert_eq!(
            encoded["parser_provenance_status"],
            json!("NOT_INDEPENDENTLY_VERSIONED")
        );
        let decoded: FeatureProvenance = serde_json::from_value(encoded).expect("deserialize");
        assert_eq!(decoded, valid);

        assert!(
            FeatureProvenance::new(
                SHA,
                MVP_SOURCE_COMPONENT,
                Some(BinaryFormat::Pe),
                Some("elf".to_string()),
                "0.2.0",
                ParserProvenanceStatus::NotIndependentlyVersioned,
                crate::DETECTION_FEATURE_MODEL_VERSION,
                FeatureSourceLayer::RootBinaryAnalysis,
                ObservationKind::Parsed,
                None,
                true,
            )
            .is_err()
        );
        assert!(
            FeatureProvenance::new(
                SHA,
                MVP_SOURCE_COMPONENT,
                Some(BinaryFormat::Pe),
                Some("pe".to_string()),
                "0.2.0",
                ParserProvenanceStatus::NotIndependentlyVersioned,
                crate::DETECTION_FEATURE_MODEL_VERSION,
                FeatureSourceLayer::RootBinaryAnalysis,
                ObservationKind::Parsed,
                None,
                false,
            )
            .is_err()
        );
        assert!(
            FeatureProvenance::new(
                SHA,
                MVP_SOURCE_COMPONENT,
                Some(BinaryFormat::Pe),
                Some("pe".to_string()),
                "0.2.0",
                ParserProvenanceStatus::NotIndependentlyVersioned,
                "unsupported.version",
                FeatureSourceLayer::RootBinaryAnalysis,
                ObservationKind::Parsed,
                None,
                true,
            )
            .is_err()
        );
        let mut fake_parser_version = serde_json::to_value(&valid).expect("serialize");
        fake_parser_version["parser_version"] = json!("fabricated-parser-9.9");
        assert!(serde_json::from_value::<FeatureProvenance>(fake_parser_version).is_err());
    }

    #[test]
    fn context_deserialization_rejects_invalid_sha_version_provenance_and_mismatch() {
        let mut ctx = FeatureContext::new(SHA).expect("valid sha");
        ctx.insert_present("artifact.format", FeatureValue::Enum("PE".into()))
            .unwrap();
        let valid = serde_json::to_value(&ctx).expect("serialize");
        let decoded: FeatureContext = serde_json::from_value(valid.clone()).expect("deserialize");
        assert_eq!(decoded, ctx);

        let mut bad_sha = valid.clone();
        bad_sha["artifact_sha256"] = json!("not-a-sha");
        assert!(serde_json::from_value::<FeatureContext>(bad_sha).is_err());

        let mut bad_version = valid.clone();
        bad_version["feature_model_version"] = json!("layertrace.detection.features.v99");
        assert!(serde_json::from_value::<FeatureContext>(bad_version).is_err());

        let obs = json!({
            "feature_key": "artifact.format",
            "availability": {"state": "PRESENT", "data": {"kind": "ENUM", "value": "PE"}},
            "completeness": "COMPLETE",
            "provenance": {
                "artifact_sha256": SHA2,
                "source_component": MVP_SOURCE_COMPONENT,
                "source_format": "PE",
                "parser": "pe",
                "tool_version": "0.2.0",
                "parser_version": null,
                "parser_provenance_status": "NOT_INDEPENDENTLY_VERSIONED",
                "feature_model_version": crate::DETECTION_FEATURE_MODEL_VERSION,
                "source_layer": "ROOT_BINARY_ANALYSIS",
                "raw_or_derived": "PARSED",
                "transformation": null,
                "reproducible": true
            }
        });
        let mut mismatch = valid.clone();
        mismatch["features"] = json!({"artifact.format": obs});
        assert!(serde_json::from_value::<FeatureContext>(mismatch).is_err());
    }
}
