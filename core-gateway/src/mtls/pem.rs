// Copyright 2026 Brutor AI Ltd.
// SPDX-License-Identifier: Apache-2.0

//! # Strict PEM decoding
//!
//! The trust bundles' PEM sources and the proxy CA file are read with these
//! rules, stricter than a general PEM reader: the text is a sequence of
//! `-----BEGIN <label>-----` … `-----END <label>-----` blocks with nothing
//! but whitespace (spaces, tabs, CR, LF) between and around them; a block's
//! body is standard base64 with padding, in canonical form, split over
//! lines; the END label equals the BEGIN label. Anything else refuses the
//! whole text. Linear in the input, no recursion.

use base64::Engine as _;

/// A decoded PEM block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub label: String,
    pub der: Vec<u8>,
}

/// Why a text is not a strict PEM document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PemError {
    /// Text outside the blocks that is not whitespace.
    TextOutsideBlocks,
    /// A BEGIN line without its END line, or an END line without a BEGIN.
    Unterminated,
    /// The END label is not the BEGIN label, or a label is malformed.
    Label,
    /// The body is not canonical base64.
    Body,
}

const BEGIN: &str = "-----BEGIN ";
const END: &str = "-----END ";
const DASHES: &str = "-----";

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

/// The label of a `-----BEGIN <label>-----` or `-----END <label>-----` line.
/// A label is printable ASCII without `-` at either end.
fn label_of<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let label = line.strip_prefix(prefix)?.strip_suffix(DASHES)?;
    let valid = !label.is_empty()
        && label.bytes().all(|b| (0x20..0x7f).contains(&b))
        && !label.starts_with(['-', ' '])
        && !label.ends_with(['-', ' ']);
    valid.then_some(label)
}

/// Decode `text` into its blocks, in order. An empty or whitespace-only text
/// is no blocks.
pub fn decode(text: &str) -> Result<Vec<Block>, PemError> {
    let mut blocks = Vec::new();
    // (label, body) of the block being read.
    let mut open: Option<(String, String)> = None;
    for raw in text.split('\n') {
        let line = raw.trim_matches(is_space);
        match &mut open {
            None => {
                if line.is_empty() {
                    continue;
                }
                if line.starts_with(END) {
                    return Err(PemError::Unterminated);
                }
                if !line.starts_with(BEGIN) {
                    return Err(PemError::TextOutsideBlocks);
                }
                let label = label_of(line, BEGIN).ok_or(PemError::Label)?;
                open = Some((label.to_string(), String::new()));
            }
            Some((label, body)) => {
                if line.starts_with(BEGIN) {
                    return Err(PemError::Unterminated);
                }
                if line.starts_with(END) {
                    let end = label_of(line, END).ok_or(PemError::Label)?;
                    if end != label {
                        return Err(PemError::Label);
                    }
                    let der = base64::engine::general_purpose::STANDARD
                        .decode(body.as_bytes())
                        .map_err(|_| PemError::Body)?;
                    if der.is_empty() {
                        return Err(PemError::Body);
                    }
                    blocks.push(Block {
                        label: std::mem::take(label),
                        der,
                    });
                    open = None;
                    continue;
                }
                if line.contains(is_space) || line.contains('-') {
                    return Err(PemError::Body);
                }
                body.push_str(line);
            }
        }
    }
    if open.is_some() {
        return Err(PemError::Unterminated);
    }
    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn block(label: &str, body: &str) -> String {
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    #[test]
    fn blocks_are_decoded_in_order_with_whitespace_between() {
        let text = format!(
            "\r\n{}  \r\n\n{}",
            block("CERTIFICATE", "AQID"),
            block("CERTIFICATE", "BAUG\r\nBw==")
        );
        let blocks = decode(&text).expect("decodes");
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].der, vec![1, 2, 3]);
        assert_eq!(blocks[1].der, vec![4, 5, 6, 7]);
        assert_eq!(decode("  \n\t\r\n"), Ok(vec![]));
    }

    #[test]
    fn anything_outside_the_rules_refuses_the_whole_text() {
        assert_eq!(
            decode(&format!("hello\n{}", block("CERTIFICATE", "AQID"))),
            Err(PemError::TextOutsideBlocks)
        );
        assert_eq!(
            decode("-----BEGIN CERTIFICATE-----\nAQID\n"),
            Err(PemError::Unterminated)
        );
        assert_eq!(
            decode("-----END CERTIFICATE-----\n"),
            Err(PemError::Unterminated)
        );
        assert_eq!(
            decode("-----BEGIN CERTIFICATE-----\nAQID\n-----END PUBLIC KEY-----\n"),
            Err(PemError::Label)
        );
        assert_eq!(decode(&block("CERTIFICATE", "AQI")), Err(PemError::Body));
        assert_eq!(decode(&block("CERTIFICATE", "AQ_D")), Err(PemError::Body));
        assert_eq!(decode(&block("CERTIFICATE", "AQ ID")), Err(PemError::Body));
        assert_eq!(decode(&block("CERTIFICATE", "")), Err(PemError::Body));
        // Non-canonical padding bits.
        assert_eq!(decode(&block("CERTIFICATE", "AQJ=")), Err(PemError::Body));
        assert_eq!(
            decode("-----BEGIN -----\nAQID\n-----END -----\n"),
            Err(PemError::Label)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        /// Any input up to 64 KiB: no panic, and an answer in bounded time.
        #[test]
        fn any_text_is_answered_without_panic(text in ".{0,2048}") {
            let started = std::time::Instant::now();
            let _ = decode(&text);
            prop_assert!(started.elapsed() < std::time::Duration::from_secs(1));
        }

        #[test]
        fn any_large_text_is_answered_in_bounded_time(
            unit in prop::sample::select(vec![
                "-----BEGIN CERTIFICATE-----\n", "AQID\n", "-----END CERTIFICATE-----\n",
                "-", "\r\n", "====", "x",
            ]),
            repeat in 1usize..=4096,
        ) {
            let text: String = unit.repeat(repeat).chars().take(64 * 1024).collect();
            let started = std::time::Instant::now();
            let _ = decode(&text);
            prop_assert!(started.elapsed() < std::time::Duration::from_secs(1));
        }

        #[test]
        fn what_is_encoded_decodes_back(bytes in prop::collection::vec(any::<u8>(), 1..2048)) {
            let body = base64::engine::general_purpose::STANDARD.encode(&bytes);
            let lines: Vec<String> = body
                .as_bytes()
                .chunks(64)
                .map(|c| String::from_utf8(c.to_vec()).expect("ascii"))
                .collect();
            let text = block("CERTIFICATE", &lines.join("\n"));
            let blocks = decode(&text).expect("decodes");
            prop_assert_eq!(blocks.len(), 1);
            prop_assert_eq!(&blocks[0].der, &bytes);
        }
    }
}
