use std::fmt;

use serde::de::{self, Deserializer};
use serde::{Deserialize, Serialize, Serializer};

/// What the engagement requires before a tier may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    /// The guard lets the action through.
    Auto,
    /// A human must approve the action before it runs.
    Human,
    /// The action is never allowed in this engagement.
    Forbidden,
}

impl Approval {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Human => "human",
            Self::Forbidden => "forbidden",
        }
    }

    #[must_use]
    pub const fn is_allowed(self) -> bool {
        !matches!(self, Self::Forbidden)
    }
}

impl fmt::Display for Approval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `f.pad` honours the width and alignment given to `{:<9}`; `write_str`
        // silently ignores them, which glued labels to their descriptions.
        f.pad(self.as_str())
    }
}

/// Risk tier of an action, from purely passive to high impact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    /// Tier 0 — passive: no packet leaves towards the target.
    T0,
    /// Tier 1 — safe active probing within rate limits.
    T1,
    /// Tier 2 — intrusive but non-destructive (fuzzing, discovery, unsafe verbs).
    T2,
    /// Tier 3 — high impact (exploitation, credential attacks, exfiltration).
    T3,
}

impl Tier {
    pub const ALL: [Self; 4] = [Self::T0, Self::T1, Self::T2, Self::T3];

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::T0 => 0,
            Self::T1 => 1,
            Self::T2 => 2,
            Self::T3 => 3,
        }
    }

    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::T0),
            1 => Some(Self::T1),
            2 => Some(Self::T2),
            3 => Some(Self::T3),
            _ => None,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::T0 => "tier-0",
            Self::T1 => "tier-1",
            Self::T2 => "tier-2",
            Self::T3 => "tier-3",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::T0 => "passive, no packet leaves towards the target",
            Self::T1 => "safe active probing within rate limits",
            Self::T2 => "intrusive but non-destructive, human approval",
            Self::T3 => "high impact, denied by default",
        }
    }

    /// Highest tier wins; used when several rules escalate the same action.
    #[must_use]
    pub fn max(self, other: Self) -> Self {
        if self.as_u8() >= other.as_u8() {
            self
        } else {
            other
        }
    }
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for Tier {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(self.as_u8())
    }
}

impl<'de> Deserialize<'de> for Tier {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = u8::deserialize(deserializer)?;
        Self::from_u8(value).ok_or_else(|| de::Error::custom("unknown tier (0 to 3)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_ordering_follows_risk() {
        assert!(Tier::T0 < Tier::T1);
        assert!(Tier::T2 < Tier::T3);
        assert_eq!(Tier::T1.max(Tier::T3), Tier::T3);
        assert_eq!(Tier::T3.max(Tier::T0), Tier::T3);
    }

    #[test]
    fn approval_display_honours_padding() {
        assert_eq!(format!("{:<9}", Approval::Auto), "auto     ");
        assert_eq!(format!("{:<9}", Approval::Forbidden), "forbidden");
        assert_eq!(format!("{}", Approval::Human), "human");
        assert_eq!(format!("{:>9}", Approval::Auto), "     auto");
    }

    #[test]
    fn tier_u8_roundtrip() {
        for tier in Tier::ALL {
            assert_eq!(Tier::from_u8(tier.as_u8()), Some(tier));
        }
        assert_eq!(Tier::from_u8(4), None);
    }
}
