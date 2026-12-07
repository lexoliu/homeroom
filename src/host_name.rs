//! The host's Tailscale MagicDNS name as a validated value type.

use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// A DNS hostname: the MagicDNS name of the Mac the client connects to.
///
/// Parsed once at the trust boundary (user input, stored configuration) and
/// carried as a value type afterwards. Validation follows RFC 1123 host name
/// syntax: labels of ASCII letters, digits and hyphens, at most 63 bytes each
/// and 253 bytes in total, with a single optional trailing dot for the FQDN
/// spelling `tailscale status` reports. The stored form is lowercased and
/// keeps no trailing dot, so equality matches DNS semantics.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostName(String);

/// Why an input string is not a valid [`HostName`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HostNameError {
    /// Nothing was entered.
    #[error("host name is empty")]
    Empty,
    /// The whole name exceeds the DNS wire-format limit.
    #[error("host name is too long ({0} bytes, at most 253 allowed)")]
    TooLong(usize),
    /// Two dots in a row, or a dot where a label should be.
    #[error("host name contains an empty label")]
    EmptyLabel,
    /// One label exceeds the 63-byte DNS limit.
    #[error("label `{0}` is too long (at most 63 bytes allowed)")]
    LabelTooLong(String),
    /// A label carries a character outside `a-z`, `0-9`, `-`.
    #[error("label `{label}` contains invalid character `{character}`")]
    InvalidCharacter {
        /// The label containing the character.
        label: String,
        /// The offending character.
        character: char,
    },
    /// Hyphens may not open or close a label.
    #[error("label `{0}` must not start or end with a hyphen")]
    LeadingOrTrailingHyphen(String),
}

impl HostName {
    /// Validates `input` as a DNS host name.
    ///
    /// A single trailing dot (the FQDN spelling Tailscale's `DNSName` field
    /// uses) is accepted and stripped; ASCII letters are lowercased.
    ///
    /// # Errors
    ///
    /// Returns the first [`HostNameError`] the input fails on.
    pub fn parse(input: &str) -> Result<Self, HostNameError> {
        input.parse()
    }

    /// The normalized host name: lowercase ASCII, no trailing dot.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for HostName {
    type Err = HostNameError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let name = input.strip_suffix('.').unwrap_or(input);
        if name.is_empty() {
            return Err(HostNameError::Empty);
        }
        if name.len() > 253 {
            return Err(HostNameError::TooLong(name.len()));
        }
        for label in name.split('.') {
            if label.is_empty() {
                return Err(HostNameError::EmptyLabel);
            }
            if label.len() > 63 {
                return Err(HostNameError::LabelTooLong(label.to_string()));
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(HostNameError::LeadingOrTrailingHyphen(label.to_string()));
            }
            for character in label.chars() {
                if !(character.is_ascii_alphanumeric() || character == '-') {
                    return Err(HostNameError::InvalidCharacter {
                        label: label.to_string(),
                        character,
                    });
                }
            }
        }
        Ok(Self(name.to_lowercase()))
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl AsRef<str> for HostName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Serialize for HostName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for HostName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = <Cow<'de, str>>::deserialize(deserializer)?;
        raw.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::{HostName, HostNameError};

    fn assert_invalid(input: &str, expected: HostNameError) {
        let error = input
            .parse::<HostName>()
            .expect_err(&format!("{input:?} should not parse"));
        assert_eq!(error, expected, "wrong error for {input:?}");
    }

    #[test]
    fn parses_a_magicdns_name() {
        let name = "macbook.tail-abc123.ts.net".parse::<HostName>().unwrap();
        assert_eq!(name.as_str(), "macbook.tail-abc123.ts.net");
    }

    #[test]
    fn accepts_and_strips_a_trailing_fqdn_dot() {
        let name = "macbook.tail-abc123.ts.net.".parse::<HostName>().unwrap();
        assert_eq!(name.as_str(), "macbook.tail-abc123.ts.net");
    }

    #[test]
    fn accepts_a_single_label_machine_name() {
        let name = "macbook".parse::<HostName>().unwrap();
        assert_eq!(name.as_str(), "macbook");
    }

    #[test]
    fn accepts_digits_and_hyphens_inside_labels() {
        let name = "mbp-2024.dorm-1a".parse::<HostName>().unwrap();
        assert_eq!(name.as_str(), "mbp-2024.dorm-1a");
    }

    #[test]
    fn lowercases_ascii_letters() {
        let name = "MacBook.TAIL-ABC.ts.NET".parse::<HostName>().unwrap();
        assert_eq!(name.as_str(), "macbook.tail-abc.ts.net");
        assert_eq!(name, "macbook.tail-abc.ts.net".parse().unwrap());
    }

    #[test]
    fn rejects_empty_input() {
        for input in ["", "."] {
            assert_invalid(input, HostNameError::Empty);
        }
    }

    #[test]
    fn rejects_empty_labels() {
        for input in ["a..b", ".a", "a..b."] {
            assert_invalid(input, HostNameError::EmptyLabel);
        }
        // One trailing dot is FQDN spelling, not an empty label.
        assert!("a.".parse::<HostName>().is_ok());
    }

    #[test]
    fn rejects_oversized_labels_and_names() {
        let long_label = "a".repeat(64);
        assert_invalid(
            &format!("{long_label}.ts.net"),
            HostNameError::LabelTooLong(long_label.clone()),
        );

        let mut name = String::new();
        while name.len() <= 253 {
            name.push_str(&format!("{}.", "a".repeat(50)));
        }
        assert_invalid(&name, HostNameError::TooLong(name.len() - 1));
    }

    #[test]
    fn rejects_invalid_characters() {
        for (input, character) in [
            ("my_mac.ts.net", '_'),
            ("my mac.ts.net", ' '),
            ("mac/1", '/'),
            ("mac:100", ':'),
            ("m@il", '@'),
        ] {
            assert_invalid(
                input,
                HostNameError::InvalidCharacter {
                    label: input.split('.').next().unwrap().to_string(),
                    character,
                },
            );
        }
        assert_invalid(
            "mäc.ts.net",
            HostNameError::InvalidCharacter {
                label: "mäc".to_string(),
                character: 'ä',
            },
        );
    }

    #[test]
    fn rejects_hyphens_at_label_edges() {
        for input in ["-mac", "mac-", "-a.-b", "ok.-end"] {
            let label = input
                .split('.')
                .find(|label| label.starts_with('-') || label.ends_with('-'))
                .unwrap()
                .to_string();
            assert_invalid(input, HostNameError::LeadingOrTrailingHyphen(label));
        }
    }

    #[test]
    fn displays_the_normalized_name() {
        let name = "Mac.tail.NET.".parse::<HostName>().unwrap();
        assert_eq!(name.to_string(), "mac.tail.net");
    }

    #[test]
    fn serde_round_trips_through_json() {
        let name = "mac.tail.net".parse::<HostName>().unwrap();
        let json = serde_json::to_string(&name).unwrap();
        assert_eq!(json, "\"mac.tail.net\"");
        let back: HostName = serde_json::from_str(&json).unwrap();
        assert_eq!(back, name);
    }

    #[test]
    fn serde_rejects_stored_invalid_names() {
        let error = serde_json::from_str::<HostName>("\"not a host\"")
            .expect_err("stored invalid name should fail");
        assert!(error.to_string().contains("invalid character"));
    }
}
