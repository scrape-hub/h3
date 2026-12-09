// Ported from quiche (https://github.com/google/quiche), revision
// 2c4a124642f095f995cd2e9e2fe10decc08df662:
// quiche/quic/core/quic_stream_priority.cc.
//
// Copyright 2022 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in licenses/quiche-LICENSE at the root of this repository.

//! The `priority` field value (RFC 9218) as quiche interprets and writes it
//! (`ParsePriorityFieldValue`, `SerializePriorityFieldValue`).

/// Urgency and incremental flag of a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Priority {
    pub(crate) urgency: u8,
    pub(crate) incremental: bool,
}

impl Priority {
    /// RFC 9218 section 4: urgency 3, not incremental.
    pub(crate) const DEFAULT: Priority = Priority {
        urgency: 3,
        incremental: false,
    };

    /// Parses a `priority` field value, a Structured Fields dictionary
    /// (RFC 8941 section 3.2). `u` counts when it is an integer from 0 to 7,
    /// `i` when it is a boolean; other members and all parameters are
    /// ignored. `None` if the value is not a dictionary.
    pub(crate) fn parse(value: &[u8]) -> Option<Priority> {
        let value = std::str::from_utf8(value).ok()?;
        let mut members: Vec<(&str, Option<&str>)> = Vec::new();
        if !value.trim_matches(' ').is_empty() {
            for member in value.split(',') {
                let member = member.trim_matches(|c| c == ' ' || c == '\t');
                // Parameters follow the first ';'.
                let item = member.split(';').next().unwrap_or_default();
                let (key, bare_item) = match item.split_once('=') {
                    Some((key, bare_item)) => (key, Some(bare_item)),
                    None => (item, None),
                };
                if !is_key(key) {
                    return None;
                }
                // The last member with a key wins.
                members.retain(|(k, _)| *k != key);
                members.push((key, bare_item));
            }
        }

        let mut priority = Priority::DEFAULT;
        for (key, bare_item) in members {
            match (key, bare_item) {
                ("u", Some(item)) => {
                    if let Some(urgency) = integer(item).filter(|u| (0..=7).contains(u)) {
                        priority.urgency = urgency as u8;
                    }
                }
                // A member without a value is the boolean true.
                ("i", None) | ("i", Some("?1")) => priority.incremental = true,
                ("i", Some("?0")) => priority.incremental = false,
                _ => {}
            }
        }
        Some(priority)
    }

    /// The field value the stack writes for this priority: `u` unless it is
    /// 3, `i` if incremental, joined by `", "` (quiche) or `","` (neqo).
    pub(crate) fn serialize(&self, style: super::PriorityUpdate) -> Vec<u8> {
        let mut members = Vec::new();
        if self.urgency != Self::DEFAULT.urgency && self.urgency <= 7 {
            members.push(format!("u={}", self.urgency));
        }
        if self.incremental {
            members.push("i".to_string());
        }
        let separator = match style {
            super::PriorityUpdate::Quiche => ", ",
            super::PriorityUpdate::Neqo => ",",
        };
        members.join(separator).into_bytes()
    }
}

/// RFC 8941 `key`: `( lcalpha / "*" ) *( lcalpha / DIGIT / "_" / "-" / "." / "*" )`.
fn is_key(key: &str) -> bool {
    let mut chars = key.chars();
    matches!(chars.next(), Some('a'..='z' | '*'))
        && chars.all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_' | '-' | '.' | '*'))
}

/// RFC 8941 `sf-integer`: `["-"] 1*15DIGIT`.
fn integer(item: &str) -> Option<i64> {
    let digits = item.strip_prefix('-').unwrap_or(item);
    if digits.is_empty() || digits.len() > 15 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    item.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(urgency: u8, incremental: bool) -> Priority {
        Priority {
            urgency,
            incremental,
        }
    }

    #[test]
    fn parse() {
        assert_eq!(Priority::parse(b"u=4, i"), Some(p(4, true)));
        assert_eq!(Priority::parse(b"u=0,i"), Some(p(0, true)));
        assert_eq!(Priority::parse(b"u=1"), Some(p(1, false)));
        assert_eq!(Priority::parse(b"i=?0, u=6"), Some(p(6, false)));
        assert_eq!(Priority::parse(b"i;foo=1"), Some(p(3, true)));
        assert_eq!(Priority::parse(b""), Some(Priority::DEFAULT));
        // Out of range or wrong type: ignored.
        assert_eq!(Priority::parse(b"u=9, i=1"), Some(Priority::DEFAULT));
        assert_eq!(Priority::parse(b"u=2, u=8"), Some(Priority::DEFAULT));
        // Not a dictionary.
        assert_eq!(Priority::parse(b"U=1"), None);
        assert_eq!(Priority::parse(b"u=1,"), None);
    }

    #[test]
    fn serialize() {
        let quiche = super::super::PriorityUpdate::Quiche;
        assert_eq!(p(4, true).serialize(quiche), b"u=4, i");
        assert_eq!(p(0, true).serialize(quiche), b"u=0, i");
        assert_eq!(p(1, false).serialize(quiche), b"u=1");
        assert_eq!(p(3, true).serialize(quiche), b"i");
        assert_eq!(Priority::DEFAULT.serialize(quiche), b"");
        // neqo's `Display for Priority` (neqo-http3 0.36).
        let neqo = super::super::PriorityUpdate::Neqo;
        assert_eq!(p(0, true).serialize(neqo), b"u=0,i");
        assert_eq!(p(5, false).serialize(neqo), b"u=5");
        assert_eq!(p(3, true).serialize(neqo), b"i");
    }
}
