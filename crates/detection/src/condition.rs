//! Bounded, deterministic condition AST and predicates.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::dto::{
    BoundedString, MAX_DTO_COLLECTION_ITEMS, MAX_DTO_CONDITION_DEPTH,
    MAX_DTO_CONDITION_NODES, MAX_DTO_PAYLOAD_BYTES, MAX_DTO_STRING_BYTES,
    MAX_DTO_TOKEN_BYTES,
};
use crate::feature::{FeatureKey, FeatureValue};

/// Logical and predicate condition tree. All/Any are non-empty in valid rules;
/// validation enforces node/depth limits and predicate type compatibility.
///
/// External deserialization is explicitly bounded during parsing:
/// `MAX_DTO_CONDITION_DEPTH` logical levels, `MAX_DTO_CONDITION_NODES` AST
/// nodes, `MAX_DTO_STRING_BYTES` operand strings and `MAX_DTO_PAYLOAD_BYTES`
/// accumulated operand payload. Destruction is iterative so dropping even a
/// deeply nested programmatically constructed tree does not recurse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Condition {
    All(Vec<Condition>),
    Any(Vec<Condition>),
    Not(Box<Condition>),
    Predicate(Predicate),
}

impl Drop for Condition {
    fn drop(&mut self) {
        let mut stack: Vec<Condition> = Vec::new();
        drain_condition_children(self, &mut stack);
        while let Some(mut node) = stack.pop() {
            drain_condition_children(&mut node, &mut stack);
            // `node` has no remaining recursive children beyond shallow
            // placeholders, so its own Drop is bounded.
        }
    }
}

fn drain_condition_children(node: &mut Condition, stack: &mut Vec<Condition>) {
    match node {
        Condition::All(children) | Condition::Any(children) => {
            stack.append(children);
        }
        Condition::Not(child) => {
            let old = std::mem::replace(child.as_mut(), Condition::All(Vec::new()));
            stack.push(old);
        }
        Condition::Predicate(_) => {}
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConditionTag {
    All,
    Any,
    Not,
    Predicate,
}

struct ConditionParseState {
    nodes: usize,
    payload_bytes: usize,
}

struct ConditionSeed<'a> {
    state: &'a mut ConditionParseState,
    depth: usize,
}

impl<'de, 'a> DeserializeSeed<'de> for ConditionSeed<'a> {
    type Value = Condition;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        if self.depth > MAX_DTO_CONDITION_DEPTH {
            return Err(de::Error::custom(format!(
                "condition nesting depth {} exceeds maximum {} during deserialization",
                self.depth, MAX_DTO_CONDITION_DEPTH
            )));
        }
        if self.state.nodes >= MAX_DTO_CONDITION_NODES {
            return Err(de::Error::custom(format!(
                "condition node count exceeds maximum {} during deserialization",
                MAX_DTO_CONDITION_NODES
            )));
        }
        self.state.nodes = self.state.nodes.saturating_add(1);
        deserializer.deserialize_struct(
            "Condition",
            &["kind", "value"],
            ConditionVisitor {
                state: self.state,
                depth: self.depth,
            },
        )
    }
}

struct ConditionVisitor<'a> {
    state: &'a mut ConditionParseState,
    depth: usize,
}

impl<'de, 'a> Visitor<'de> for ConditionVisitor<'a> {
    type Value = Condition;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a condition map with 'kind' and 'value' fields")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut tag: Option<ConditionTag> = None;
        let mut condition: Option<Condition> = None;
        while let Some(key) = map.next_key::<BoundedString<MAX_DTO_TOKEN_BYTES>>()? {
            match key.0.as_str() {
                "kind" => {
                    if tag.is_some() {
                        return Err(de::Error::duplicate_field("kind"));
                    }
                    let value = map.next_value::<BoundedString<MAX_DTO_TOKEN_BYTES>>()?;
                    tag = Some(match value.0.as_str() {
                        "ALL" => ConditionTag::All,
                        "ANY" => ConditionTag::Any,
                        "NOT" => ConditionTag::Not,
                        "PREDICATE" => ConditionTag::Predicate,
                        other => {
                            return Err(de::Error::unknown_variant(
                                other,
                                &["ALL", "ANY", "NOT", "PREDICATE"],
                            ));
                        }
                    });
                }
                "value" => {
                    if condition.is_some() {
                        return Err(de::Error::duplicate_field("value"));
                    }
                    let Some(tag) = tag else {
                        return Err(de::Error::custom(
                            "condition 'kind' must precede 'value' in DTO",
                        ));
                    };
                    condition = Some(parse_condition_value(
                        tag,
                        &mut map,
                        &mut *self.state,
                        self.depth,
                    )?);
                }
                other => {
                    return Err(de::Error::unknown_field(other, &["kind", "value"]));
                }
            }
        }
        if tag.is_none() {
            return Err(de::Error::missing_field("kind"));
        }
        condition.ok_or_else(|| de::Error::missing_field("value"))
    }
}

fn parse_condition_value<'de, A>(
    tag: ConditionTag,
    map: &mut A,
    state: &mut ConditionParseState,
    depth: usize,
) -> Result<Condition, A::Error>
where
    A: MapAccess<'de>,
{
    let child_depth = depth.saturating_add(1);
    match tag {
        ConditionTag::All => {
            let children = map.next_value_seed(ConditionListSeed {
                state,
                depth: child_depth,
            })?;
            Ok(Condition::All(children))
        }
        ConditionTag::Any => {
            let children = map.next_value_seed(ConditionListSeed {
                state,
                depth: child_depth,
            })?;
            Ok(Condition::Any(children))
        }
        ConditionTag::Not => {
            let child = map.next_value_seed(ConditionSeed {
                state,
                depth: child_depth,
            })?;
            Ok(Condition::Not(Box::new(child)))
        }
        ConditionTag::Predicate => {
            let predicate = map.next_value::<Predicate>()?;
            let payload = expected_payload_bytes(predicate.expected());
            state.payload_bytes = state.payload_bytes.checked_add(payload).ok_or_else(|| {
                de::Error::custom("condition operand payload overflow during deserialization")
            })?;
            if state.payload_bytes > MAX_DTO_PAYLOAD_BYTES {
                return Err(de::Error::custom(format!(
                    "condition operand payload {} exceeds maximum {} bytes during deserialization",
                    state.payload_bytes, MAX_DTO_PAYLOAD_BYTES
                )));
            }
            Ok(Condition::Predicate(predicate))
        }
    }
}

struct ConditionListSeed<'a> {
    state: &'a mut ConditionParseState,
    depth: usize,
}

impl<'de, 'a> DeserializeSeed<'de> for ConditionListSeed<'a> {
    type Value = Vec<Condition>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ConditionListVisitor<'a> {
            state: &'a mut ConditionParseState,
            depth: usize,
        }
        impl<'de, 'a> Visitor<'de> for ConditionListVisitor<'a> {
            type Value = Vec<Condition>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                write!(
                    formatter,
                    "an array of at most {MAX_DTO_CONDITION_NODES} conditions"
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut children = Vec::new();
                while let Some(child) = seq.next_element_seed(ConditionSeed {
                    state: &mut *self.state,
                    depth: self.depth,
                })? {
                    if children.len() >= MAX_DTO_CONDITION_NODES {
                        return Err(de::Error::custom(format!(
                            "condition child count exceeds maximum {MAX_DTO_CONDITION_NODES} during deserialization"
                        )));
                    }
                    children.push(child);
                }
                Ok(children)
            }
        }
        deserializer.deserialize_seq(ConditionListVisitor {
            state: self.state,
            depth: self.depth,
        })
    }
}

impl<'de> Deserialize<'de> for Condition {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut state = ConditionParseState {
            nodes: 0,
            payload_bytes: 0,
        };
        ConditionSeed {
            state: &mut state,
            depth: 1,
        }
        .deserialize(deserializer)
    }
}

fn expected_payload_bytes(expected: &ExpectedValue) -> usize {
    match expected {
        ExpectedValue::None | ExpectedValue::Count(_) => 0,
        ExpectedValue::Scalar(value) => value.payload_bytes(),
        ExpectedValue::Range { min, max } => {
            min.payload_bytes().saturating_add(max.payload_bytes())
        }
        ExpectedValue::Values(values) => values
            .iter()
            .fold(0usize, |acc, value| acc.saturating_add(value.payload_bytes())),
        ExpectedValue::Strings(values) => values
            .iter()
            .fold(0usize, |acc, value| acc.saturating_add(value.len())),
    }
}

/// Leaf predicate operator. `All`, `Any` and `Not` are logical `Condition`
/// variants; the collection operator is `SetContainsAny` (distinct from the
/// logical `Any`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PredicateOperator {
    FeaturePresent,
    FeatureAbsent,
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
    BetweenInclusive,
    InSet,
    SetContains,
    SetContainsAny,
    CountAtLeast,
    CountAtMost,
    CountEquals,
}

impl PredicateOperator {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FeaturePresent => "FEATURE_PRESENT",
            Self::FeatureAbsent => "FEATURE_ABSENT",
            Self::Eq => "EQ",
            Self::Lt => "LT",
            Self::Le => "LE",
            Self::Gt => "GT",
            Self::Ge => "GE",
            Self::BetweenInclusive => "BETWEEN_INCLUSIVE",
            Self::InSet => "IN_SET",
            Self::SetContains => "SET_CONTAINS",
            Self::SetContainsAny => "SET_CONTAINS_ANY",
            Self::CountAtLeast => "COUNT_AT_LEAST",
            Self::CountAtMost => "COUNT_AT_MOST",
            Self::CountEquals => "COUNT_EQUALS",
        }
    }
}

/// Typed expected operand for a leaf predicate. Floating-point values are not
/// supported by design.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExpectedValue {
    None,
    Scalar(FeatureValue),
    Range { min: FeatureValue, max: FeatureValue },
    Values(Vec<FeatureValue>),
    Strings(Vec<String>),
    Count(u64),
}

impl ExpectedValue {
    pub fn none() -> Self {
        Self::None
    }

    pub fn scalar(value: FeatureValue) -> Self {
        Self::Scalar(value)
    }

    pub fn range(min: FeatureValue, max: FeatureValue) -> Self {
        Self::Range { min, max }
    }

    pub fn values(values: Vec<FeatureValue>) -> Self {
        Self::Values(values)
    }

    pub fn strings(values: Vec<String>) -> Self {
        Self::Strings(values)
    }

    pub fn count(value: u64) -> Self {
        Self::Count(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedTag {
    None,
    Scalar,
    Range,
    Values,
    Strings,
    Count,
}

impl<'de> Deserialize<'de> for ExpectedValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ExpectedValueVisitor;
        impl<'de> Visitor<'de> for ExpectedValueVisitor {
            type Value = ExpectedValue;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an expected value map with 'kind' and 'value'")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut tag: Option<ExpectedTag> = None;
                let mut value: Option<ExpectedValue> = None;
                while let Some(key) = map.next_key::<BoundedString<MAX_DTO_TOKEN_BYTES>>()? {
                    match key.0.as_str() {
                        "kind" => {
                            if tag.is_some() {
                                return Err(de::Error::duplicate_field("kind"));
                            }
                            let raw = map.next_value::<BoundedString<MAX_DTO_TOKEN_BYTES>>()?;
                            tag = Some(match raw.0.as_str() {
                                "NONE" => ExpectedTag::None,
                                "SCALAR" => ExpectedTag::Scalar,
                                "RANGE" => ExpectedTag::Range,
                                "VALUES" => ExpectedTag::Values,
                                "STRINGS" => ExpectedTag::Strings,
                                "COUNT" => ExpectedTag::Count,
                                other => {
                                    return Err(de::Error::unknown_variant(
                                        other,
                                        &[
                                            "NONE", "SCALAR", "RANGE", "VALUES", "STRINGS",
                                            "COUNT",
                                        ],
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
                                    "expected-value 'kind' must precede 'value' in DTO",
                                ));
                            };
                            if tag == ExpectedTag::None {
                                return Err(de::Error::custom(
                                    "NONE expected value must not carry a value field",
                                ));
                            }
                            value = Some(parse_expected_value(tag, &mut map)?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(other, &["kind", "value"]));
                        }
                    }
                }
                let Some(tag) = tag else {
                    return Err(de::Error::missing_field("kind"));
                };
                if tag == ExpectedTag::None {
                    return Ok(ExpectedValue::None);
                }
                value.ok_or_else(|| de::Error::missing_field("value"))
            }
        }
        deserializer.deserialize_map(ExpectedValueVisitor)
    }
}

fn parse_expected_value<'de, A>(
    tag: ExpectedTag,
    map: &mut A,
) -> Result<ExpectedValue, A::Error>
where
    A: MapAccess<'de>,
{
    match tag {
        ExpectedTag::None => Err(de::Error::custom(
            "NONE expected value must not carry a value field",
        )),
        ExpectedTag::Scalar => Ok(ExpectedValue::Scalar(map.next_value::<FeatureValue>()?)),
        ExpectedTag::Range => {
            #[derive(Deserialize)]
            struct RangeRepr {
                min: FeatureValue,
                max: FeatureValue,
            }
            let range = map.next_value::<RangeRepr>()?;
            let payload = range
                .min
                .payload_bytes()
                .saturating_add(range.max.payload_bytes());
            if payload > MAX_DTO_PAYLOAD_BYTES {
                return Err(de::Error::custom(format!(
                    "range operand payload {payload} exceeds maximum {MAX_DTO_PAYLOAD_BYTES} bytes"
                )));
            }
            Ok(ExpectedValue::Range {
                min: range.min,
                max: range.max,
            })
        }
        ExpectedTag::Values => Ok(ExpectedValue::Values(
            map.next_value_seed(FeatureValueListSeed)?,
        )),
        ExpectedTag::Strings => Ok(ExpectedValue::Strings(
            map.next_value_seed(BoundedStringListSeed)?,
        )),
        ExpectedTag::Count => Ok(ExpectedValue::Count(map.next_value::<u64>()?)),
    }
}

struct FeatureValueListSeed;
impl<'de> DeserializeSeed<'de> for FeatureValueListSeed {
    type Value = Vec<FeatureValue>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VisitorImpl;
        impl<'de> Visitor<'de> for VisitorImpl {
            type Value = Vec<FeatureValue>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                write!(
                    formatter,
                    "an array of at most {MAX_DTO_COLLECTION_ITEMS} feature values"
                )
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::new();
                let mut payload = 0usize;
                while let Some(value) = seq.next_element::<FeatureValue>()? {
                    if values.len() >= MAX_DTO_COLLECTION_ITEMS {
                        return Err(de::Error::custom(format!(
                            "expected value collection exceeds maximum {MAX_DTO_COLLECTION_ITEMS} items"
                        )));
                    }
                    payload = payload.saturating_add(value.payload_bytes());
                    if payload > MAX_DTO_PAYLOAD_BYTES {
                        return Err(de::Error::custom(format!(
                            "expected value payload exceeds maximum {MAX_DTO_PAYLOAD_BYTES} bytes"
                        )));
                    }
                    values.push(value);
                }
                Ok(values)
            }
        }
        deserializer.deserialize_seq(VisitorImpl)
    }
}

struct BoundedStringListSeed;
impl<'de> DeserializeSeed<'de> for BoundedStringListSeed {
    type Value = Vec<String>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct VisitorImpl;
        impl<'de> Visitor<'de> for VisitorImpl {
            type Value = Vec<String>;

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
                let mut values = Vec::new();
                let mut payload = 0usize;
                while let Some(value) =
                    seq.next_element::<BoundedString<MAX_DTO_STRING_BYTES>>()?
                {
                    if values.len() >= MAX_DTO_COLLECTION_ITEMS {
                        return Err(de::Error::custom(format!(
                            "expected string list exceeds maximum {MAX_DTO_COLLECTION_ITEMS} items"
                        )));
                    }
                    payload = payload.saturating_add(value.0.len());
                    if payload > MAX_DTO_PAYLOAD_BYTES {
                        return Err(de::Error::custom(format!(
                            "expected string payload exceeds maximum {MAX_DTO_PAYLOAD_BYTES} bytes"
                        )));
                    }
                    values.push(value.0);
                }
                Ok(values)
            }
        }
        deserializer.deserialize_seq(VisitorImpl)
    }
}

/// One leaf predicate over a feature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Predicate {
    feature: FeatureKey,
    operator: PredicateOperator,
    expected: ExpectedValue,
}

impl Predicate {
    pub fn new(feature: FeatureKey, operator: PredicateOperator, expected: ExpectedValue) -> Self {
        Self {
            feature,
            operator,
            expected,
        }
    }

    pub fn feature(&self) -> &FeatureKey {
        &self.feature
    }

    pub fn operator(&self) -> PredicateOperator {
        self.operator
    }

    pub fn expected(&self) -> &ExpectedValue {
        &self.expected
    }
}

impl Condition {
    pub fn predicate(predicate: Predicate) -> Self {
        Self::Predicate(predicate)
    }

    pub fn all(children: Vec<Condition>) -> Self {
        Self::All(children)
    }

    pub fn any(children: Vec<Condition>) -> Self {
        Self::Any(children)
    }

    pub fn not(child: Condition) -> Self {
        Self::Not(Box::new(child))
    }

    /// Iterative node/depth statistics. Depth is 1 for a root leaf/logical
    /// node, incrementing by one for each logical wrapper/child level.
    pub fn stats(&self) -> (usize, usize) {
        let mut nodes = 0usize;
        let mut max_depth = 0usize;
        let mut stack: Vec<(&Condition, usize)> = vec![(self, 1)];
        while let Some((node, depth)) = stack.pop() {
            nodes = nodes.saturating_add(1);
            max_depth = max_depth.max(depth);
            match node {
                Condition::All(children) | Condition::Any(children) => {
                    for child in children.iter().rev() {
                        stack.push((child, depth.saturating_add(1)));
                    }
                }
                Condition::Not(child) => stack.push((child, depth.saturating_add(1))),
                Condition::Predicate(_) => {}
            }
        }
        (nodes, max_depth)
    }

    pub fn node_count(&self) -> usize {
        self.stats().0
    }

    pub fn depth(&self) -> usize {
        self.stats().1
    }

    /// Return leaf predicates in deterministic depth-first left-to-right order
    /// together with canonical condition paths (`root`, `root.0`, `root.0.not`).
    pub fn leaf_predicates(&self) -> Vec<(String, &Predicate)> {
        let mut leaves = Vec::new();
        let mut stack: Vec<(&Condition, String)> = vec![(self, "root".to_string())];
        while let Some((node, path)) = stack.pop() {
            match node {
                Condition::All(children) | Condition::Any(children) => {
                    for (index, child) in children.iter().enumerate().rev() {
                        stack.push((child, format!("{path}.{index}")));
                    }
                }
                Condition::Not(child) => stack.push((child, format!("{path}.not"))),
                Condition::Predicate(predicate) => leaves.push((path, predicate)),
            }
        }
        leaves
    }

    pub fn leaf_count(&self) -> usize {
        self.leaf_predicates().len()
    }

    /// Collect leaf predicates in deterministic order for validation.
    pub fn leaves(&self) -> Vec<(String, &Predicate)> {
        self.leaf_predicates()
    }
}
