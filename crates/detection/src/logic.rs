//! Strong Kleene three-valued logic.

use serde::{Deserialize, Serialize};

/// Three-valued truth value used by deterministic detection rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TruthValue {
    True,
    False,
    Unknown,
}

impl TruthValue {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::True => "TRUE",
            Self::False => "FALSE",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn from_bool(value: bool) -> Self {
        if value {
            Self::True
        } else {
            Self::False
        }
    }

    /// Strong Kleene negation.
    pub fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    /// Strong Kleene conjunction (AND).
    pub fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    /// Strong Kleene disjunction (OR).
    pub fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }

    /// Strong Kleene conjunction of a sequence.
    pub fn all<I>(values: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        let mut result = Self::True;
        for value in values {
            result = result.and(value);
        }
        result
    }

    /// Strong Kleene disjunction of a sequence.
    pub fn any<I>(values: I) -> Self
    where
        I: IntoIterator<Item = Self>,
    {
        let mut result = Self::False;
        for value in values {
            result = result.or(value);
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::TruthValue::{self, False, True, Unknown};

    #[test]
    fn not_truth_table_all_rows() {
        assert_eq!(True.not(), False);
        assert_eq!(False.not(), True);
        assert_eq!(Unknown.not(), Unknown);
    }

    #[test]
    fn and_truth_table_all_rows() {
        let expected = [
            (True, True, True),
            (True, False, False),
            (True, Unknown, Unknown),
            (False, True, False),
            (False, False, False),
            (False, Unknown, False),
            (Unknown, True, Unknown),
            (Unknown, False, False),
            (Unknown, Unknown, Unknown),
        ];
        for (left, right, result) in expected {
            assert_eq!(left.and(right), result, "{left:?} AND {right:?}");
        }
    }

    #[test]
    fn or_truth_table_all_rows() {
        let expected = [
            (True, True, True),
            (True, False, True),
            (True, Unknown, True),
            (False, True, True),
            (False, False, False),
            (False, Unknown, Unknown),
            (Unknown, True, True),
            (Unknown, False, Unknown),
            (Unknown, Unknown, Unknown),
        ];
        for (left, right, result) in expected {
            assert_eq!(left.or(right), result, "{left:?} OR {right:?}");
        }
    }

    #[test]
    fn nary_all_and_any_fold_strong_kleene() {
        assert_eq!(TruthValue::all([True, True, True]), True);
        assert_eq!(TruthValue::all([True, Unknown, True]), Unknown);
        assert_eq!(TruthValue::all([Unknown, False, Unknown]), False);
        assert_eq!(TruthValue::all([False, Unknown]), False);
        assert_eq!(TruthValue::any([False, False, False]), False);
        assert_eq!(TruthValue::any([False, Unknown, False]), Unknown);
        assert_eq!(TruthValue::any([Unknown, True, False]), True);
        assert_eq!(TruthValue::any([Unknown, False]), Unknown);
    }

    #[test]
    fn unknown_never_becomes_false_under_not_or_unknown_combinations() {
        assert_eq!(Unknown.not(), Unknown);
        assert_eq!(Unknown.and(True), Unknown);
        assert_eq!(Unknown.or(False), Unknown);
        assert_eq!(TruthValue::all([Unknown, True]), Unknown);
        assert_eq!(TruthValue::any([Unknown, False]), Unknown);
    }
}
