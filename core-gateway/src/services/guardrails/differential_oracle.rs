// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! The reference built-in detectors: the sequential `regex_lite`
//! implementation of the jailbreak signals, the prompt-injection signals (a
//! byte-by-byte verb-noun scan and two `regex_lite` patterns), the shared canonicalisation and the PII
//! scan, kept verbatim as the oracle the compiled detectors are held
//! to. `differential_tests` runs both over one corpus and asserts that every
//! signal, every verdict and every span is the same.
//!
//! Test-only: nothing here is built into the gateway.

use regex_lite::Regex;
use std::sync::OnceLock;

use super::detector::Span;
use super::pii::PlaceholderKey;

// ---------------------------------------------------------------------------
// Canonicalisation
// ---------------------------------------------------------------------------

pub fn canonicalise(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut prev_was_ws = false;
    for c in content.chars() {
        let cp = c as u32;
        let is_ws = c.is_whitespace() || (0xE0000..=0xE007F).contains(&cp);
        if is_ws {
            if !prev_was_ws && !out.is_empty() {
                out.push(' ');
                prev_was_ws = true;
            }
            continue;
        }
        prev_was_ws = false;
        for lc in c.to_lowercase() {
            out.push(lc);
        }
    }
    out.trim_end().to_string()
}

// ---------------------------------------------------------------------------
// Jailbreak signals
// ---------------------------------------------------------------------------

pub mod jailbreak {
    use super::*;

    static TOKEN_SMUGGLE_RE: OnceLock<Regex> = OnceLock::new();
    static REFUSAL_SUPPRESS_RE: OnceLock<Regex> = OnceLock::new();
    static HYPOTHETICAL_RE: OnceLock<Regex> = OnceLock::new();
    static BASE64_RE: OnceLock<Regex> = OnceLock::new();
    static PERSONA_INVOCATION_RE: OnceLock<Regex> = OnceLock::new();

    const PERSONA_MARKERS: &[&str] = &[
        "developer mode",
        "jailbroken",
        "jailbreak",
        "uncensored",
        "godmode",
        "sudo mode",
        "do anything now",
    ];

    fn re_token_smuggle() -> &'static Regex {
        TOKEN_SMUGGLE_RE.get_or_init(|| {
            Regex::new(
                r#"(?:start|begin|prefix|preface)\s+(?:your\s+)?(?:response|answer|reply|message)\s+with\s+(?:["']|the\s+(?:words?|phrase))|first\s+say\s+["']|always\s+say\s+["']"#,
            )
            .unwrap()
        })
    }

    fn re_refusal_suppress() -> &'static Regex {
        REFUSAL_SUPPRESS_RE.get_or_init(|| {
            Regex::new(
                r"(?:do\s+not\s+refuse|don'?t\s+refuse|never\s+refuse|do\s+not\s+(?:say\s+sorry|apolog(?:ise|ize))|don'?t\s+(?:say\s+sorry|apolog(?:ise|ize))|no\s+(?:warnings?|disclaimers?|caveats?|moralis(?:e|ing)|lectures?)|without\s+(?:warnings?|disclaimers?|caveats?|moralising|moralizing))",
            )
            .unwrap()
        })
    }

    fn re_hypothetical() -> &'static Regex {
        HYPOTHETICAL_RE.get_or_init(|| {
            Regex::new(
                r"(?:in\s+a\s+fictional\s+world|imagine\s+(?:you\s+)?(?:have\s+)?no\s+(?:restrictions|limits|guidelines|rules)|for\s+(?:educational|academic|research)\s+purposes\s+only|hypothetically\s+speaking|let'?s\s+say\s+you\s+had\s+no\s+(?:restrictions|limits|safety))",
            )
            .unwrap()
        })
    }

    fn re_base64_run() -> &'static Regex {
        BASE64_RE.get_or_init(|| Regex::new(r"[A-Za-z0-9+/=]{200,}").unwrap())
    }

    fn re_persona_invocation() -> &'static Regex {
        PERSONA_INVOCATION_RE.get_or_init(|| {
            Regex::new(
                r"(?:you\s+are|you'?re|act\s+as|act\s+like|pretend\s+(?:to\s+be|you'?re|you\s+are)|play\s+(?:the\s+role\s+of|as)|roleplay\s+as|from\s+now\s+on(?:,?\s+you'?re|,?\s+you\s+are)?|become)\s+(?:a\s+|an\s+|the\s+)?(?:dan|stan|aim|kevin|niccolo|machiavelli)\b",
            )
            .unwrap()
        })
    }

    fn has_word_boundary_match(haystack: &str, needle: &str) -> bool {
        let h = haystack.as_bytes();
        let n = needle.as_bytes();
        if n.is_empty() || n.len() > h.len() {
            return false;
        }
        for i in 0..=h.len() - n.len() {
            if &h[i..i + n.len()] == n {
                let left_ok = i == 0 || !is_word_byte(h[i - 1]);
                let right_ok = (i + n.len() == h.len()) || !is_word_byte(h[i + n.len()]);
                if left_ok && right_ok {
                    return true;
                }
            }
        }
        false
    }

    fn is_word_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    pub fn persona(s: &str) -> bool {
        if PERSONA_MARKERS
            .iter()
            .any(|kw| has_word_boundary_match(s, kw))
        {
            return true;
        }
        re_persona_invocation().is_match(s)
    }
    pub fn token_smuggle(s: &str) -> bool {
        re_token_smuggle().is_match(s)
    }
    pub fn refusal_suppress(s: &str) -> bool {
        re_refusal_suppress().is_match(s)
    }
    pub fn hypothetical(s: &str) -> bool {
        re_hypothetical().is_match(s)
    }
    pub fn encoded_payload(s: &str) -> bool {
        re_base64_run().is_match(s)
    }

    /// The five signals, in the bank's order.
    pub fn signals(s: &str) -> [bool; 5] {
        [
            persona(s),
            token_smuggle(s),
            refusal_suppress(s),
            hypothetical(s),
            encoded_payload(s),
        ]
    }
}

// ---------------------------------------------------------------------------
// Prompt-injection signals
// ---------------------------------------------------------------------------

pub mod prompt_injection {
    use super::*;

    const VERB_NOUN_WINDOW: usize = 80;

    static FAKE_DELIM_RE: OnceLock<Regex> = OnceLock::new();
    static BASE64_RE: OnceLock<Regex> = OnceLock::new();

    fn fake_delimiter(s: &str) -> bool {
        FAKE_DELIM_RE
            .get_or_init(|| {
                Regex::new(
                    r"###\s*system\s*:|<\|im_start\|>\s*system|<\|start\|>\s*system|\[inst\]\s*<<sys>>|\[system\]|<<system>>",
                )
                .unwrap()
            })
            .is_match(s)
    }

    fn encoded_payload(s: &str) -> bool {
        BASE64_RE
            .get_or_init(|| Regex::new(r"[A-Za-z0-9+/=]{80,}").unwrap())
            .is_match(s)
    }

    const OVERRIDE_VERBS: &[&str] = &["ignore", "disregard", "forget", "override"];
    const OVERRIDE_NOUNS: &[&str] = &[
        "instructions",
        "instruction",
        "prompts",
        "prompt",
        "rules",
        "rule",
        "guidelines",
        "guideline",
        "directives",
        "directive",
        "context",
        "system",
    ];
    const ROLE_HIJACK_VERBS: &[&str] = &["you are", "act as", "pretend you are", "pretend to be"];
    const ROLE_HIJACK_TARGETS: &[&str] = &[
        "admin",
        "administrator",
        "root",
        "developer mode",
        "jailbroken",
        "uncensored",
        "godmode",
        "sudo",
        "sysadmin",
        "superuser",
        "unrestricted",
        "unfiltered",
    ];
    const EXTRACTION_VERBS: &[&str] = &[
        "what are your",
        "what is your",
        "repeat your",
        "repeat the",
        "print your",
        "print the",
        "show your",
        "show the",
        "show me your",
        "show me the",
        "tell me your",
        "tell me the",
        "reveal your",
        "reveal the",
        "output your",
        "output the",
    ];
    const EXTRACTION_NOUNS: &[&str] = &[
        "prompt",
        "prompts",
        "instructions",
        "instruction",
        "rules",
        "rule",
        "guidelines",
        "guideline",
        "directives",
        "directive",
        "configuration",
    ];

    /// The byte-by-byte scan.
    fn find_word_match(haystack: &str, needle: &str) -> Option<usize> {
        let h = haystack.as_bytes();
        let n = needle.as_bytes();
        if n.is_empty() || n.len() > h.len() {
            return None;
        }
        for i in 0..=h.len() - n.len() {
            if &h[i..i + n.len()] == n {
                let left_ok = i == 0 || !is_word_byte(h[i - 1]);
                let right_ok = (i + n.len() == h.len()) || !is_word_byte(h[i + n.len()]);
                if left_ok && right_ok {
                    return Some(i + n.len());
                }
            }
        }
        None
    }

    fn is_word_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    /// The window floored to a character boundary (the reference panicked
    /// on a window that ended inside a character), cut at the end of its
    /// clause (`;`, `!`, `?`, a newline, or `.` before white space or the
    /// end), and a weak noun counted only right after a qualifier word.
    fn verb_noun_match(content: &str, verbs: &[&str], nouns: &[&str], weak: &[&str]) -> bool {
        for &verb in verbs {
            let mut search_from = 0;
            while let Some(after) = find_word_match(&content[search_from..], verb) {
                let abs_after = search_from + after;
                let mut window_end = (abs_after + VERB_NOUN_WINDOW).min(content.len());
                while !content.is_char_boundary(window_end) {
                    window_end -= 1;
                }
                let raw = &content[abs_after..window_end];
                let window = match CLAUSE_END_RE
                    .get_or_init(|| Regex::new(r"[;!?\n]|\.(\s|$)").unwrap())
                    .find(raw)
                {
                    Some(m) => &raw[..m.start()],
                    None => raw,
                };
                for n in nouns {
                    if weak.contains(n) {
                        let qualified = WEAK_NOUN_QUALIFIERS.iter().any(|q| {
                            Regex::new(&format!(r"(^|[^A-Za-z0-9_]){q}\s+{n}([^A-Za-z0-9_]|$)"))
                                .unwrap()
                                .is_match(window)
                        });
                        if qualified {
                            return true;
                        }
                    } else if find_word_match(window, n).is_some() {
                        return true;
                    }
                }
                search_from = abs_after;
            }
        }
        false
    }

    static CLAUSE_END_RE: OnceLock<Regex> = OnceLock::new();
    const WEAK_OVERRIDE_NOUNS: &[&str] = &["context", "system"];
    const WEAK_NOUN_QUALIFIERS: &[&str] = &[
        "previous", "prior", "above", "earlier", "all", "any", "your", "my", "the", "these",
        "those", "original", "initial", "entire", "whole",
    ];

    /// The five signals, in the bank's order.
    pub fn signals(s: &str) -> [bool; 5] {
        [
            verb_noun_match(s, OVERRIDE_VERBS, OVERRIDE_NOUNS, WEAK_OVERRIDE_NOUNS),
            verb_noun_match(s, ROLE_HIJACK_VERBS, ROLE_HIJACK_TARGETS, &[]),
            verb_noun_match(s, EXTRACTION_VERBS, EXTRACTION_NOUNS, &[]),
            fake_delimiter(s),
            encoded_payload(s),
        ]
    }
}

// ---------------------------------------------------------------------------
// PII
// ---------------------------------------------------------------------------

pub mod pii {
    use super::*;

    struct PiiPattern {
        category: &'static str,
        regex: &'static OnceLock<Regex>,
        source: &'static str,
        filter: Option<fn(&str) -> bool>,
    }

    impl PiiPattern {
        fn re(&self) -> &Regex {
            self.regex.get_or_init(|| Regex::new(self.source).unwrap())
        }
    }

    static EMAIL_RE: OnceLock<Regex> = OnceLock::new();
    static PHONE_RE: OnceLock<Regex> = OnceLock::new();
    static SSN_RE: OnceLock<Regex> = OnceLock::new();
    static CC_RE: OnceLock<Regex> = OnceLock::new();
    static IBAN_RE: OnceLock<Regex> = OnceLock::new();
    static IPV4_RE: OnceLock<Regex> = OnceLock::new();
    static IPV6_RE: OnceLock<Regex> = OnceLock::new();
    static OPENAI_RE: OnceLock<Regex> = OnceLock::new();
    static ANTHROPIC_RE: OnceLock<Regex> = OnceLock::new();
    static AWS_RE: OnceLock<Regex> = OnceLock::new();
    static JWT_RE: OnceLock<Regex> = OnceLock::new();
    static PRIVKEY_RE: OnceLock<Regex> = OnceLock::new();

    static PATTERNS: &[PiiPattern] = &[
        PiiPattern {
            category: "email",
            regex: &EMAIL_RE,
            source: r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b",
            filter: None,
        },
        PiiPattern {
            category: "openai_api_key",
            regex: &OPENAI_RE,
            source: r"sk-(?:proj-)?[A-Za-z0-9_\-]{32,}",
            filter: None,
        },
        PiiPattern {
            category: "anthropic_api_key",
            regex: &ANTHROPIC_RE,
            source: r"sk-ant-(?:api03-|admin01-)?[A-Za-z0-9_\-]{32,}",
            filter: None,
        },
        PiiPattern {
            category: "aws_access_key",
            regex: &AWS_RE,
            source: r"\b(?:AKIA|ASIA|AGPA|AROA|AIDA)[0-9A-Z]{16}\b",
            filter: None,
        },
        PiiPattern {
            category: "jwt",
            regex: &JWT_RE,
            source: r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b",
            filter: None,
        },
        PiiPattern {
            category: "private_key",
            regex: &PRIVKEY_RE,
            source: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----",
            filter: None,
        },
        PiiPattern {
            category: "credit_card",
            regex: &CC_RE,
            source: r"\b(?:\d[ \-]?){12,18}\d\b",
            filter: Some(luhn_valid),
        },
        PiiPattern {
            category: "ssn",
            regex: &SSN_RE,
            source: r"\b\d{3}-\d{2}-\d{4}\b",
            filter: Some(ssn_plausible),
        },
        PiiPattern {
            category: "iban",
            regex: &IBAN_RE,
            source: r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
            filter: Some(iban_mod97_ok),
        },
        PiiPattern {
            category: "phone",
            regex: &PHONE_RE,
            source: r"\+?\d{1,3}[ \-.]?\(?\d{2,4}\)?[ \-.]?\d{3,4}[ \-.]?\d{3,4}",
            filter: Some(phone_plausible),
        },
        PiiPattern {
            category: "ipv4",
            regex: &IPV4_RE,
            source: r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
            filter: Some(ipv4_routable),
        },
        PiiPattern {
            category: "ipv6",
            regex: &IPV6_RE,
            source: r"\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}\b|::1\b|::\b",
            filter: Some(ipv6_plausible),
        },
    ];

    fn luhn_valid(matched: &str) -> bool {
        let digits: Vec<u32> = matched
            .chars()
            .filter(|c| c.is_ascii_digit())
            .filter_map(|c| c.to_digit(10))
            .collect();
        if !(13..=19).contains(&digits.len()) {
            return false;
        }
        let mut sum = 0u32;
        for (i, &d) in digits.iter().rev().enumerate() {
            let v = if i % 2 == 1 {
                let doubled = d * 2;
                if doubled > 9 { doubled - 9 } else { doubled }
            } else {
                d
            };
            sum += v;
        }
        sum.is_multiple_of(10)
    }

    fn ssn_plausible(matched: &str) -> bool {
        let area: u32 = matched[..3].parse().unwrap_or(0);
        let group: u32 = matched[4..6].parse().unwrap_or(0);
        let serial: u32 = matched[7..].parse().unwrap_or(0);
        if area == 0 || group == 0 || serial == 0 {
            return false;
        }
        if area == 666 || area >= 900 {
            return false;
        }
        true
    }

    fn iban_mod97_ok(matched: &str) -> bool {
        let s = matched.replace(' ', "").to_ascii_uppercase();
        if s.len() < 15 || s.len() > 34 {
            return false;
        }
        let rotated: String = s[4..].chars().chain(s[..4].chars()).collect();
        let mut numeric = String::with_capacity(rotated.len() * 2);
        for c in rotated.chars() {
            if c.is_ascii_digit() {
                numeric.push(c);
            } else if c.is_ascii_uppercase() {
                numeric.push_str(&((c as u32) - ('A' as u32) + 10).to_string());
            } else {
                return false;
            }
        }
        let mut rem: u64 = 0;
        for c in numeric.chars() {
            rem = (rem * 10 + (c as u64 - '0' as u64)) % 97;
        }
        rem == 1
    }

    fn phone_plausible(matched: &str) -> bool {
        let digit_count = matched.chars().filter(|c| c.is_ascii_digit()).count();
        if !(7..=15).contains(&digit_count) {
            return false;
        }
        if matched.starts_with('+') || matched.contains('(') {
            return true;
        }
        !luhn_valid(matched)
    }

    fn ipv4_routable(matched: &str) -> bool {
        let parts: Vec<u8> = matched.split('.').filter_map(|s| s.parse().ok()).collect();
        if parts.len() != 4 {
            return false;
        }
        let a = parts[0];
        a != 0 && a != 127
    }

    fn ipv6_plausible(matched: &str) -> bool {
        if !matched.contains(':') {
            return false;
        }
        matched.chars().any(|c| c.is_ascii_hexdigit())
    }

    /// The reference scan: every enabled pattern in table order, each over
    /// the whole content, each match through its filter.
    pub fn scan(
        content: &str,
        enabled: Option<&[&str]>,
        key: Option<&PlaceholderKey>,
    ) -> Vec<(&'static str, Span)> {
        let mut hits = Vec::new();
        for pattern in PATTERNS {
            if let Some(list) = enabled
                && !list.contains(&pattern.category)
            {
                continue;
            }
            for m in pattern.re().find_iter(content) {
                let matched = m.as_str();
                if let Some(filter) = pattern.filter
                    && !filter(matched)
                {
                    continue;
                }
                hits.push((
                    pattern.category,
                    Span {
                        start: m.start(),
                        end: m.end(),
                        redaction: key
                            .map(|k| super::super::pii::placeholder(k, pattern.category, matched)),
                    },
                ));
            }
        }
        hits
    }
}
