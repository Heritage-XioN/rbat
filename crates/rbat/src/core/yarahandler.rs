//! # YARA Rules Compilation and Memory Scanning Engine
//!
//! Provides embedded YARA rule management, compilation, and high-performance in-memory
//! payload scanning for static binary triage.
//!
//! ## Overview
//!
//! YARA signature matching in `rbat` operates as a concurrent heuristic plugin stage to detect
//! known packers, protectors, suspicious strings, and API hooking indicators:
//! - **Embedded Rule Assets**: Pre-compiled YARA rules bundled directly into the library compilation
//!   via [`RustEmbed`], including `api_hooking.yar`, `packer_signatures.yar`, and `suspicious_strings.yar`.
//! - **In-Memory Buffer Scanning**: Evaluates raw byte slices without disk writes, recording matched
//!   rule identifiers, string offsets, and matched byte slices.
//! - **Section Boundary Mapping**: Matches are cross-referenced with pre-computed [`SectionRange`] tables
//!   to resolve the enclosing binary section (e.g. `.text`, `.rdata`, `.data`), distinguishing code-resident
//!   indicators from static data strings.
//!
//! ## Core Types
//!
//! - [`YaraHandler`]: Stateless utility engine for compiling raw YARA rule byte slices and executing
//!   in-memory payload scans against binary buffers.
//! - [`YaraMatches`]: Zero-copy borrowed match representation containing string offsets, section names,
//!   match lengths, and decoded string contents.
//! - [`YaraMatchesOwned`]: Fully owned match structure suitable for serialization, thread transfer,
//!   or long-term storage where matches outlive the target binary buffer.
//!
//! ## Examples
//!
//! ### Compiling and Scanning In-Memory Buffers
//!
//! ```rust,no_run
//! use rbat::core::yarahandler::YaraHandler;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Read rule definitions from disk
//! let rule_bytes = std::fs::read("rules/signatures.yar")?;
//! let rules = YaraHandler::compile_yara_rule(&rule_bytes)?;
//!
//! // Scan a buffer containing a known API hooking indicator
//! let mut buffer = vec![0u8; 128];
//! let pattern = b"SetWindowsHookEx";
//! buffer[16..16 + pattern.len()].copy_from_slice(pattern);
//!
//! let matches = YaraHandler::scan_mem(&rules, &buffer, &[])?;
//! assert!(matches.contains_key("$hook"));
//! # Ok(())
//! # }
//! ```
//!
//! ### Inspecting Matches and Converting to Owned Variants
//!
//! ```rust
//! use std::borrow::Cow;
//! use rbat::core::yarahandler::{YaraMatches, YaraMatchesOwned};
//!
//! let match_entry = YaraMatches::new(
//!     0x1040,
//!     ".text",
//!     16,
//!     Cow::Borrowed("SetWindowsHookEx"),
//! );
//!
//! assert_eq!(match_entry.offset(), 0x1040);
//! assert_eq!(match_entry.section(), ".text");
//! assert_eq!(match_entry.length(), 16);
//! assert_eq!(match_entry.data(), "SetWindowsHookEx");
//!
//! let owned = match_entry.to_owned();
//! assert_eq!(owned.offset(), 0x1040);
//! assert_eq!(owned.section(), ".text");
//! assert_eq!(owned.length(), 16);
//! assert_eq!(owned.data(), "SetWindowsHookEx");
//! ```

use crate::core::types::{analysis::SectionRange, result::RbatResult};
use ahash::AHashMap;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use yara::{Compiler, Rules};

/// Built-in binary assets embedded directly into the library compilation.
#[derive(RustEmbed)]
#[folder = "./assets/yara/"]
pub(crate) struct EmbedYaraRule;

/// Stateless utility engine for compiling and executing YARA rule scans against in-memory buffers.
///
/// Provides static associated functions to compile raw YARA rule byte slices (such as those read
/// from disk via [`std::fs::read`] or embedded assets) and execute in-memory payload scans with automatic section mapping.
///
/// # Example
///
/// ```rust,no_run
/// use rbat::core::yarahandler::YaraHandler;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let rule_bytes = std::fs::read("rules/signatures.yar")?;
/// let rules = YaraHandler::compile_yara_rule(&rule_bytes)?;
/// let matches = YaraHandler::scan_mem(&rules, &[0x00; 100], &[])?;
/// assert!(matches.is_empty());
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
pub struct YaraHandler;

impl YaraHandler {
    /// Compiles YARA rules from a raw byte slice and returns a compiled [`Rules`] object.
    ///
    /// Validates UTF-8 encoding of `rule_bytes` and compiles the rule strings using
    /// the [`Yara Compiler`].
    ///
    /// # Parameters
    ///
    /// - `rule_bytes`: Raw YARA rule definitions as a byte slice (e.g. read from disk via
    ///   [`std::fs::read`] or custom rule buffers).
    ///
    /// # Returns
    ///
    /// A compiled [`Rules`] object ready for memory scanning.
    ///
    /// # Errors
    ///
    /// - [`CompileYaraRuleError`]: If the YARA compiler encounters syntax or semantic errors.
    /// - [`DecodeUtf8Error`]: If `rule_bytes` is not valid UTF-8.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use rbat::core::yarahandler::YaraHandler;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let rule_bytes = std::fs::read("rules/signatures.yar")?;
    /// let rules = YaraHandler::compile_yara_rule(&rule_bytes)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`CompileYaraRuleError`]: crate::core::types::RbatError::CompileYaraRuleError
    /// [`DecodeUtf8Error`]: crate::core::types::RbatError::DecodeUtf8Error
    /// [`Yara Compiler`]: yara::Compiler
    pub fn compile_yara_rule(rule_bytes: &[u8]) -> RbatResult<Rules> {
        let rules = std::str::from_utf8(rule_bytes)?;
        let compiler = Compiler::new()?.add_rules_str(rules)?;
        let compiled_rule_file = compiler.compile_rules()?;
        Ok(compiled_rule_file)
    }

    /// Scans a memory buffer using the provided compiled YARA rules.
    ///
    /// Iterates through all rule string hits and maps each match offset to its corresponding
    /// binary section name based on the provided [`SectionRange`] table.
    ///
    /// # Parameters
    ///
    /// - `compiled_rules`: Reference to a compiled [`Rules`] instance.
    /// - `buffer`: Raw target binary byte slice to inspect.
    /// - `section_ranges`: Pre-computed section offset intervals for resolving section names.
    ///
    /// # Returns
    ///
    /// A map keyed by YARA string identifier (e.g., `"$api_sethook"`), containing vectors of
    /// [`YaraMatches`] recording the offset, resolved section, length, and decoded string.
    ///
    /// # Errors
    ///
    /// - [`ScanYaraPayloadError`]: If the scan engine encounters an internal scanning error.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use rbat::core::yarahandler::YaraHandler;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let rule_bytes = std::fs::read("rules/signatures.yar")?;
    /// let rules = YaraHandler::compile_yara_rule(&rule_bytes)?;
    /// let matches = YaraHandler::scan_mem(&rules, b"SetWindowsHookEx", &[])?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// [`ScanYaraPayloadError`]: crate::core::types::RbatError::ScanYaraPayloadError
    pub fn scan_mem<'buf>(
        compiled_rules: &'buf Rules,
        buffer: &'buf [u8],
        section_ranges: &[SectionRange<'buf>],
    ) -> RbatResult<AHashMap<&'buf str, Vec<YaraMatches<'buf>>>> {
        let mut scanner = compiled_rules.scanner()?;
        let results = scanner.scan_mem(buffer)?;
        let mut yara_result: AHashMap<&'buf str, Vec<YaraMatches<'buf>>> = AHashMap::new();

        if !results.is_empty() {
            for rule in results {
                for yr_string in rule.strings {
                    if yr_string.matches.is_empty() {
                        continue;
                    }

                    for m in yr_string.matches {
                        let section_name =
                            SectionRange::get_section_for_offset(section_ranges, m.offset);
                        let matched_bytes = &buffer[m.offset..m.offset + m.length];
                        let decoded_string = String::from_utf8_lossy(matched_bytes);

                        yara_result.entry(yr_string.identifier).or_default().push(
                            YaraMatches::new(m.offset, section_name, m.length, decoded_string),
                        );
                    }
                }
            }
        }
        Ok(yara_result)
    }
}

/// Details of a single YARA rule signature match within a binary section.
///
/// Contains the starting byte offset, enclosing section name, byte length, and
/// lossily decoded string representation of the matched sequence. Borrows string
/// slices where possible to minimize heap allocations during scanning.
///
/// # Examples
///
/// ```rust
/// use std::borrow::Cow;
/// use rbat::core::yarahandler::YaraMatches;
///
/// let yara_match = YaraMatches::new(
///     0x2000,
///     ".rdata",
///     10,
///     Cow::Borrowed("LD_PRELOAD"),
/// );
///
/// assert_eq!(yara_match.offset(), 0x2000);
/// assert_eq!(yara_match.section(), ".rdata");
/// assert_eq!(yara_match.length(), 10);
/// assert_eq!(yara_match.data(), "LD_PRELOAD");
/// ```
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
pub struct YaraMatches<'buf> {
    /// File offset where the match starts.
    offset: usize,
    /// Name of the binary section where the match was located.
    #[serde(borrow)]
    section: &'buf str,
    /// Length of the matching byte sequence.
    length: usize,
    /// Human-readable representation of the matched data.
    #[serde(borrow)]
    data: Cow<'buf, str>,
}

impl<'buf> YaraMatches<'buf> {
    /// Creates a new [`YaraMatches`] instance.
    ///
    /// # Parameters
    ///
    /// - `offset`: Zero-indexed file byte offset where the match begins.
    /// - `section`: Name of the binary section containing the match offset.
    /// - `length`: Byte length of the matched sequence.
    /// - `data`: Decoded string representation of the matched bytes.
    ///
    /// # Returns
    ///
    /// A new [`YaraMatches`] instance.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::borrow::Cow;
    /// use rbat::core::yarahandler::YaraMatches;
    ///
    /// let m = YaraMatches::new(0x100, ".text", 4, Cow::Borrowed("test"));
    /// assert_eq!(m.offset(), 0x100);
    /// assert_eq!(m.section(), ".text");
    /// ```
    pub fn new(offset: usize, section: &'buf str, length: usize, data: Cow<'buf, str>) -> Self {
        Self {
            offset,
            section,
            length,
            data,
        }
    }

    /// Returns the zero-indexed file byte offset where the match begins.
    ///
    /// # Returns
    ///
    /// The starting byte offset within the analyzed file.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::borrow::Cow;
    /// use rbat::core::yarahandler::YaraMatches;
    ///
    /// let m = YaraMatches::new(0x500, ".text", 8, Cow::Borrowed("hook_api"));
    /// assert_eq!(m.offset(), 0x500);
    /// ```
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns the name of the binary section containing the match.
    ///
    /// If the offset did not fall into any known section range, returns `"<unknown>"`.
    ///
    /// # Returns
    ///
    /// A borrowed string slice of the enclosing section name.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::borrow::Cow;
    /// use rbat::core::yarahandler::YaraMatches;
    ///
    /// let m = YaraMatches::new(0x1000, ".rdata", 6, Cow::Borrowed("ptrace"));
    /// assert_eq!(m.section(), ".rdata");
    /// ```
    pub fn section(&self) -> &'buf str {
        self.section
    }

    /// Returns the byte length of the matched string or signature.
    ///
    /// # Returns
    ///
    /// The length of the match in bytes.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::borrow::Cow;
    /// use rbat::core::yarahandler::YaraMatches;
    ///
    /// let m = YaraMatches::new(0x200, ".data", 12, Cow::Borrowed("UPX0_section"));
    /// assert_eq!(m.length(), 12);
    /// ```
    pub fn length(&self) -> usize {
        self.length
    }

    /// Returns a string slice of the lossily decoded matched payload.
    ///
    /// # Returns
    ///
    /// A string slice representing the matched sequence.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::borrow::Cow;
    /// use rbat::core::yarahandler::YaraMatches;
    ///
    /// let m = YaraMatches::new(0x300, ".text", 7, Cow::Borrowed("Virtual"));
    /// assert_eq!(m.data(), "Virtual");
    /// ```
    pub fn data(&self) -> &str {
        &self.data
    }

    /// Returns a cloned [`Cow`] handle to the matched payload string.
    ///
    /// # Returns
    ///
    /// A [`Cow<'buf, str>`] containing the matched text data.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::borrow::Cow;
    /// use rbat::core::yarahandler::YaraMatches;
    ///
    /// let m = YaraMatches::new(0x400, ".text", 5, Cow::Borrowed("Alloc"));
    /// assert_eq!(m.data_cow(), Cow::Borrowed("Alloc"));
    /// ```
    pub fn data_cow(&self) -> Cow<'buf, str> {
        self.data.clone()
    }

    /// Converts this borrowed match into a fully owned [`YaraMatchesOwned`].
    ///
    /// Copies borrowed string slices into heap-allocated [`String`] instances,
    /// allowing the match data to outlive the original buffer.
    ///
    /// # Returns
    ///
    /// A new [`YaraMatchesOwned`] instance.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use std::borrow::Cow;
    /// use rbat::core::yarahandler::YaraMatches;
    ///
    /// let borrowed = YaraMatches::new(0x1000, ".text", 6, Cow::Borrowed("hooked"));
    /// let owned = borrowed.to_owned();
    /// assert_eq!(owned.offset(), 0x1000);
    /// assert_eq!(owned.section(), ".text");
    /// assert_eq!(owned.length(), 6);
    /// assert_eq!(owned.data(), "hooked");
    /// ```
    pub fn to_owned(&self) -> YaraMatchesOwned {
        YaraMatchesOwned::from(self)
    }
}

/// Fully owned variant of [`YaraMatches`] with no borrowed references.
///
/// All `&'buf str` and `Cow<'buf, str>` fields are converted to owned `String`
/// values, allowing the match data to outlive the original binary buffer.
///
/// Created via [`YaraMatches::to_owned()`] or [`from`].
///
/// # Examples
///
/// ```rust
/// use rbat::core::yarahandler::YaraMatchesOwned;
///
/// let owned = YaraMatchesOwned::new(0x2000, ".data", 10, "suspect_buf");
/// assert_eq!(owned.offset(), 0x2000);
/// assert_eq!(owned.section(), ".data");
/// assert_eq!(owned.length(), 10);
/// assert_eq!(owned.data(), "suspect_buf");
/// ```
/// [`from`]: YaraMatchesOwned::from
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct YaraMatchesOwned {
    /// File offset where the match starts.
    offset: usize,
    /// Name of the binary section where the match was located.
    section: String,
    /// Length of the matching byte sequence.
    length: usize,
    /// Human-readable representation of the matched data.
    data: String,
}

impl YaraMatchesOwned {
    /// Creates a new [`YaraMatchesOwned`] instance.
    ///
    /// # Parameters
    ///
    /// - `offset`: Zero-indexed file byte offset where the match begins.
    /// - `section`: Enclosing section name.
    /// - `length`: Byte length of the matched sequence.
    /// - `data`: Decoded string representation of the matched bytes.
    ///
    /// # Returns
    ///
    /// A new [`YaraMatchesOwned`] instance.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use rbat::core::yarahandler::YaraMatchesOwned;
    ///
    /// let m = YaraMatchesOwned::new(0x800, ".text", 8, "payload1");
    /// assert_eq!(m.offset(), 0x800);
    /// assert_eq!(m.section(), ".text");
    /// ```
    pub fn new(
        offset: usize,
        section: impl Into<String>,
        length: usize,
        data: impl Into<String>,
    ) -> Self {
        Self {
            offset,
            section: section.into(),
            length,
            data: data.into(),
        }
    }

    /// Returns the zero-indexed file byte offset where the match begins.
    ///
    /// # Returns
    ///
    /// The starting byte offset within the analyzed file.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use rbat::core::yarahandler::YaraMatchesOwned;
    ///
    /// let m = YaraMatchesOwned::new(0x300, ".text", 4, "test");
    /// assert_eq!(m.offset(), 0x300);
    /// ```
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns a string slice of the binary section name containing the match.
    ///
    /// # Returns
    ///
    /// A string slice of the section name.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use rbat::core::yarahandler::YaraMatchesOwned;
    ///
    /// let m = YaraMatchesOwned::new(0x300, ".text", 4, "test");
    /// assert_eq!(m.section(), ".text");
    /// ```
    pub fn section(&self) -> &str {
        &self.section
    }

    /// Returns the byte length of the matched string or signature.
    ///
    /// # Returns
    ///
    /// The length in bytes.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use rbat::core::yarahandler::YaraMatchesOwned;
    ///
    /// let m = YaraMatchesOwned::new(0x300, ".text", 4, "test");
    /// assert_eq!(m.length(), 4);
    /// ```
    pub fn length(&self) -> usize {
        self.length
    }

    /// Returns a string slice of the decoded matched payload.
    ///
    /// # Returns
    ///
    /// A string slice representing the matched text.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use rbat::core::yarahandler::YaraMatchesOwned;
    ///
    /// let m = YaraMatchesOwned::new(0x300, ".text", 4, "test");
    /// assert_eq!(m.data(), "test");
    /// ```
    pub fn data(&self) -> &str {
        &self.data
    }
}

impl<'buf> From<&YaraMatches<'buf>> for YaraMatchesOwned {
    /// Creates a fully owned copy with all borrowed slices converted to [`String`].
    ///
    /// This allows YARA match data to outlive the original binary buffer.
    fn from(value: &YaraMatches<'buf>) -> Self {
        YaraMatchesOwned {
            offset: value.offset,
            section: value.section.to_string(),
            length: value.length,
            data: value.data.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::types::RbatError;

    #[test]
    fn test_compile_yara_rule_valid() {
        // Test compilation of all three embedded rule files
        let files = [
            "api_hooking.yar",
            "packer_signatures.yar",
            "suspicious_strings.yar",
        ];
        for file in files {
            let file_data = EmbedYaraRule::get(file).expect("embedded asset exists");
            let result = YaraHandler::compile_yara_rule(&file_data.data);
            assert!(
                result.is_ok(),
                "Failed to compile embedded YARA rule asset: {file}"
            );
        }
    }

    #[test]
    fn test_compile_yara_rule_invalid_syntax() {
        let invalid_rule = b"rule BrokenRule { strings: $a = /unclosed condition: $a }";
        let result = YaraHandler::compile_yara_rule(invalid_rule);
        assert!(
            result.is_err(),
            "Expected compilation error on invalid syntax"
        );
    }

    #[test]
    fn test_compile_yara_rule_invalid_utf8() {
        let invalid_utf8 = [0xFF, 0xFE, 0xFD];
        let result = YaraHandler::compile_yara_rule(&invalid_utf8);
        assert!(matches!(result.err(), Some(RbatError::DecodeUtf8Error(_))));
    }

    #[test]
    fn test_scan_mem_matching_with_sections() {
        let file = EmbedYaraRule::get("api_hooking.yar").expect("embedded asset exists");
        let rules = YaraHandler::compile_yara_rule(&file.data).expect("rules compile");

        // Construct synthetic buffer containing matching strings
        // Windows hook string at offset 32: "SetWindowsHookEx"
        // Linux hook string at offset 128: "LD_PRELOAD"
        let mut buffer = vec![0u8; 256];
        let sethook = b"SetWindowsHookEx";
        buffer[32..32 + sethook.len()].copy_from_slice(sethook);

        let ld_preload = b"LD_PRELOAD";
        buffer[128..128 + ld_preload.len()].copy_from_slice(ld_preload);

        // Define sections: .text covers 0..100, .rdata covers 100..200
        let sections = vec![
            SectionRange {
                start: 0,
                end: 100,
                name: ".text",
            },
            SectionRange {
                start: 100,
                end: 200,
                name: ".rdata",
            },
        ];

        let matches = YaraHandler::scan_mem(&rules, &buffer, &sections).expect("scan succeeds");

        assert!(!matches.is_empty(), "Expected YARA matches in buffer");

        // Verify SetWindowsHookEx match
        let hook_matches = matches
            .get("$api_sethook")
            .expect("Expected $api_sethook match");
        assert_eq!(hook_matches.len(), 1);
        let m = &hook_matches[0];
        assert_eq!(m.offset(), 32);
        assert_eq!(m.section(), ".text");
        assert_eq!(m.length(), sethook.len());
        assert_eq!(m.data(), "SetWindowsHookEx");

        // Verify LD_PRELOAD match
        let preload_matches = matches
            .get("$env_preload")
            .expect("Expected $env_preload match");
        assert_eq!(preload_matches.len(), 1);
        let m2 = &preload_matches[0];
        assert_eq!(m2.offset(), 128);
        assert_eq!(m2.section(), ".rdata");
        assert_eq!(m2.length(), ld_preload.len());
        assert_eq!(m2.data(), "LD_PRELOAD");
    }

    #[test]
    fn test_scan_mem_without_matching_section() {
        let file = EmbedYaraRule::get("api_hooking.yar").expect("embedded asset exists");
        let rules = YaraHandler::compile_yara_rule(&file.data).expect("rules compile");

        let mut buffer = vec![0u8; 100];
        let ptrace = b"ptrace";
        buffer[20..20 + ptrace.len()].copy_from_slice(ptrace);

        // Section does not cover offset 20
        let sections = vec![SectionRange {
            start: 50,
            end: 100,
            name: ".text",
        }];

        let matches = YaraHandler::scan_mem(&rules, &buffer, &sections).expect("scan succeeds");
        let ptrace_matches = matches.get("$api_ptrace").expect("Expected $api_ptrace");
        assert_eq!(ptrace_matches.len(), 1);
        assert_eq!(ptrace_matches[0].section(), "<unknown>");
        assert_eq!(ptrace_matches[0].offset(), 20);
        assert_eq!(ptrace_matches[0].length(), ptrace.len());
    }

    #[test]
    fn test_scan_mem_no_matches() {
        let file = EmbedYaraRule::get("api_hooking.yar").expect("embedded asset exists");
        let rules = YaraHandler::compile_yara_rule(&file.data).expect("rules compile");

        let buffer = vec![0u8; 512];
        let matches = YaraHandler::scan_mem(&rules, &buffer, &[]).expect("scan succeeds");
        assert!(matches.is_empty(), "Expected zero matches on null buffer");
    }

    #[test]
    fn test_convert_yaramatches_to_owned() {
        let borrowed = YaraMatches::new(0x1000, ".text", 16, Cow::Borrowed("SetWindowsHookEx"));

        let owned_via_method = borrowed.to_owned();
        assert_eq!(owned_via_method.offset(), 0x1000);
        assert_eq!(owned_via_method.section(), ".text");
        assert_eq!(owned_via_method.length(), 16);
        assert_eq!(owned_via_method.data(), "SetWindowsHookEx");

        let owned_via_from = YaraMatchesOwned::from(&borrowed);
        assert_eq!(owned_via_method, owned_via_from);
    }

    #[test]
    fn test_yaramatches_getters_and_clone() {
        let m = YaraMatches::new(0x200, ".data", 5, Cow::Owned("abcde".to_string()));
        assert_eq!(m.offset(), 0x200);
        assert_eq!(m.section(), ".data");
        assert_eq!(m.length(), 5);
        assert_eq!(m.data(), "abcde");
        assert_eq!(m.data_cow(), Cow::Borrowed("abcde"));

        let cloned = m.clone();
        assert_eq!(m, cloned);
        assert_eq!(format!("{m:?}"), format!("{cloned:?}"));
    }

    #[test]
    fn test_yaramatches_owned_new_and_serde() {
        let owned = YaraMatchesOwned::new(0x500, ".rodata", 8, "test_str");
        assert_eq!(owned.offset(), 0x500);
        assert_eq!(owned.section(), ".rodata");
        assert_eq!(owned.length(), 8);
        assert_eq!(owned.data(), "test_str");

        // Test serde round-trip
        let serialized = serde_json::to_string(&owned).expect("serialize owned");
        let deserialized: YaraMatchesOwned =
            serde_json::from_str(&serialized).expect("deserialize owned");
        assert_eq!(owned, deserialized);
    }

    #[test]
    fn test_yaramatches_serde_borrowed() {
        let m = YaraMatches::new(0x300, ".text", 4, Cow::Borrowed("ABCD"));
        let serialized = serde_json::to_string(&m).expect("serialize borrowed");
        let deserialized: YaraMatches =
            serde_json::from_str(&serialized).expect("deserialize borrowed");
        assert_eq!(m, deserialized);
    }
}
