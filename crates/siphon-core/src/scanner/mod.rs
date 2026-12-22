//! Core scanning engine.
//!
//! This file previously claimed "RegexSet for two-phase matching — phase 1
//! identifies which patterns match, phase 2 extracts spans." No `RegexSet`
//! exists in the crate and there are no two phases. `CLAUDE.md` repeated the
//! claim as pipeline stages 3 and 4.
//!
//! What actually happens: the pattern list is narrowed, then every survivor
//! runs as its own `Regex` in parallel (`active_patterns.par_iter()`).
//! Narrowing is by category filter, `baseline_only`, and the Aho-Corasick
//! context prefilter, which drops a context-gated pattern when none of its
//! keywords appear in the text or the envelope.
//!
//! A `RegexSet` phase 1 was measured before correcting this, in case the doc
//! described something worth building. It is not:
//!
//! - The 584 patterns exceed the regex crate's default 10 MB compile limit
//!   outright (`CompiledTooBig`); a set needs `size_limit` raised to 64 MB
//!   before it will build.
//! - It would cut cold start from ~310 ms to ~223 ms — but add ~3.5 ms per
//!   document for the phase-1 pass, which is seven times the entire current
//!   scan (~0.47 ms steady state).
//!
//! That is the wrong trade for a long-lived service, which pays startup once
//! and per-document cost forever.

use once_cell::sync::Lazy;
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use crate::context;
// pattern_specificity + is_context_required are accessed via the
// effective_specificity / effective_context_required helpers below
// so the override layer is consistently applied. Direct imports
// dropped intentionally — anyone tempted to use them directly should
// reach for the helpers instead.
use crate::inspection::{Inspection, Unread};
use crate::models::{Match, PatternDef};
use crate::normalize;
use crate::patterns::PATTERNS;
use crate::scoring::deduplicate_overlapping;
use crate::validation::validate_text_input;

// ---------------------------------------------------------------------------
// StageEvent — optional per-candidate trace emitted by the scanner when a
// trace sink is attached to ScanConfig. Each event describes one transition
// in the pipeline (regex → validation → context → confidence → dedup →
// emit). Events are keyed by (category, sub_category, span) so the UI can
// regroup them into a per-candidate timeline.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageEvent {
    /// Which stage this event is about.
    /// One of: "regex", "validation", "context", "ctx_required",
    /// "require_context", "min_confidence", "emit", "alt_regex",
    /// "alt_validation", "alt_ctx_required", "alt_confidence", "alt_emit".
    pub stage: String,
    /// "pass" | "drop" | "emit".
    pub outcome: String,
    pub category: String,
    pub sub_category: String,
    pub span: (usize, usize),
    pub text: String,
    /// Present when the stage computed or checked a confidence value.
    pub confidence: Option<f64>,
    /// Human-readable explanation of why a candidate was dropped.
    pub reason: Option<String>,
    /// Pass number: "primary" or "alt". Useful when the UI wants to
    /// group events by pipeline phase.
    pub pass: String,
}

/// Thread-safe sink for stage events. `None` means tracing is disabled —
/// the scanner skips emission entirely so there's no cost to callers that
/// don't opt in.
pub type TraceSink = Option<Arc<Mutex<Vec<StageEvent>>>>;

/// Thread-safe sink for "a cap stopped collection". `None` (default) means
/// the caller is not asking.
///
/// Every cap in this module is a denial-of-service bound, not a statement
/// about the document: stopping at 10,000 matches of one pattern is the
/// right thing to do, and reporting the result as if it were the whole
/// document is not. A caller that only counts findings can ignore this. A
/// caller that *transforms* the text — redact, tokenize, obfuscate — cannot,
/// because it rewrites exactly the spans it was handed and leaves every
/// uncollected one intact. `InputGuard` reads this and fails closed.
pub type TruncationSink = Option<Arc<AtomicBool>>;

/// Record that a cap stopped collection. Cheap and lock-free: the hot path
/// pays an `Option` check when nobody is asking.
fn mark_truncated(sink: &TruncationSink) {
    if let Some(flag) = sink {
        flag.store(true, Ordering::Relaxed);
    }
}

/// Is there room for another match? Marks truncation when there is not.
///
/// Every post-dedup stage (entropy, EDM, LSH, runtime patterns) stops at
/// `max_matches`. Routing all of them through one predicate means "we
/// stopped adding" is recorded the same way wherever it happens, rather
/// than at whichever sites someone remembered.
fn room_for_more(len: usize, max_matches: usize, sink: &TruncationSink) -> bool {
    if len < max_matches {
        true
    } else {
        mark_truncated(sink);
        false
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_trace(
    sink: &TraceSink,
    pass: &str,
    stage: &str,
    outcome: &str,
    cat: &str,
    sub: &str,
    span: (usize, usize),
    text: &str,
    confidence: Option<f64>,
    reason: Option<&str>,
) {
    if let Some(s) = sink {
        if let Ok(mut g) = s.lock() {
            g.push(StageEvent {
                stage: stage.to_string(),
                outcome: outcome.to_string(),
                category: cat.to_string(),
                sub_category: sub.to_string(),
                span,
                text: text.to_string(),
                confidence,
                reason: reason.map(|s| s.to_string()),
                pass: pass.to_string(),
            });
        }
    }
}

/// Maximum number of matches returned per scan.
pub const MAX_MATCHES: usize = 50_000;

/// Maximum scan time in seconds.
pub const MAX_SCAN_SECONDS: u64 = 120;

/// Largest text the scanner will accept.
///
/// Re-exported rather than defined here. This path used to carry its own
/// `10 * 1024 * 1024`, which nothing read — the pipeline enforces the cap
/// through [`crate::validation::validate_text_input`] — so when the real cap
/// moved to 30 MB this constant silently stayed at 10 and disagreed with
/// enforcement by 3x. A caller reaching for `scanner::MAX_INPUT_SIZE` to
/// pre-check its input would have rejected text the scanner accepts.
///
/// A re-export cannot drift.
pub use crate::validation::MAX_INPUT_SIZE;

/// Scanner configuration.
pub struct ScanConfig {
    /// Categories to scan (None = all).
    pub categories: Option<HashSet<String>>,
    /// Only return matches with context keywords.
    pub require_context: bool,
    /// Maximum matches to return.
    pub max_matches: usize,
    /// Whether to deduplicate overlapping matches.
    pub deduplicate: bool,
    /// Minimum confidence threshold.
    pub min_confidence: f64,
    /// Only run baseline (always-run) patterns — skip context-gated patterns entirely.
    pub baseline_only: bool,
    /// Context text from outside the scanned text.
    ///
    /// Context gating is proximity-based: a gated pattern only fires when a
    /// keyword appears within `context_distance` bytes of the match, inside
    /// the text being scanned. That breaks down when one logical document is
    /// scanned as separate units — an email body reading "SSN and DOB
    /// attached" is in a different part from the spreadsheet of bare 9-digit
    /// numbers it describes, so the gate never opens and ~30% of the pattern
    /// corpus is silently unavailable for attachments.
    ///
    /// Setting this supplies the surrounding material (message body, subject,
    /// filenames) so a gated pattern can also be satisfied by a keyword found
    /// there. Envelope context has no proximity to the match, so it is weaker
    /// evidence and scored lower than a local keyword — see
    /// [`crate::scoring::ContextSource`].
    ///
    /// `None` (default) preserves the previous behaviour exactly.
    ///
    /// Indexed once per scan. For one scanned unit that is fine; for the
    /// parts of a single message it is not — see [`Self::shared_envelope`].
    pub context_envelope: Option<String>,
    /// An envelope indexed once and shared across the parts of one message,
    /// with this part's own bytes excluded by range.
    ///
    /// Same evidence as [`Self::context_envelope`], amortised. Build it with
    /// [`crate::mime::ParsedMessage::envelope_index`] and take a per-part view
    /// with `for_key(&part.path)`; the index is built once for the message
    /// rather than once per part, which is the difference between `O(message)`
    /// and `O(parts × message)`.
    ///
    /// Set this **or** `context_envelope`, not both. If both are set this one
    /// wins and `context_envelope` is ignored: a message-level envelope is
    /// strictly better information, and silently merging two envelopes would
    /// double-count evidence.
    pub shared_envelope: Option<crate::context::SharedEnvelope>,
    /// Entropy scan mode for detecting high-entropy secrets.
    pub entropy_scan: EntropyMode,
    /// Optional EDM (Exact Data Match) engine for known-value detection.
    pub edm: Option<Arc<crate::edm::ExactDataMatcher>>,
    /// Optional LSH (Locality-Sensitive Hashing) vault for document similarity.
    pub lsh: Option<Arc<crate::lsh::DocumentVault>>,
    /// Optional per-pipeline-stage trace sink. When `Some`, the scanner
    /// records a [`StageEvent`] every time a candidate passes through
    /// or is dropped by a stage (regex, validation, context, confidence,
    /// emit). Used by the admin console's FP Troubleshooter and Live
    /// Scan trace view. `None` (default) disables tracing entirely.
    pub trace: TraceSink,
    /// Set to `true` by the scanner when a match cap stopped collection, so
    /// the returned matches are a prefix of what is in the text rather than
    /// all of it. `None` (default) means the caller is not asking.
    pub truncated: TruncationSink,
    /// Optional set of `(category, sub_category)` pairs the scanner
    /// must not emit. Built once at startup from the deployable
    /// PatternOverrides file (`crate::overrides::PatternOverrides`)
    /// and consulted at the end of every scan. `None` (default) means
    /// no overrides are applied — every compile-time pattern is live.
    pub disabled_patterns: Option<Arc<HashSet<(String, String)>>>,
    /// Optional per-pattern field overrides (specificity, context_required)
    /// keyed by `(category, sub_category)`. Built from
    /// `PatternOverrides::override_lookup()` at startup. The scanner
    /// consults this at scoring + context-gating time.
    pub pattern_field_overrides:
        Option<Arc<HashMap<(String, String), crate::overrides::PatternOverride>>>,
    /// Optional runtime patterns compiled from the deployable
    /// PatternOverrides file's `custom_categories`. Evaluated AFTER
    /// the static loop on every scan. Built once per pod startup;
    /// each scan clones the Arc into its ScanConfig.
    pub runtime_patterns: Option<Arc<Vec<crate::overrides::RuntimePattern>>>,
    /// Optional per-pattern regex overrides keyed by `(category,
    /// sub_category)`. When present, the static scan loop swaps the
    /// compile-time regex for the override (case_insensitive baked in
    /// at compile time per the override's flag). Other static-pattern
    /// fields (specificity, context_required) are handled separately
    /// via `pattern_field_overrides`. Phase 3d.2.
    pub pattern_regex_overrides: Option<Arc<HashMap<(String, String), regex::Regex>>>,
    /// Active match-list bindings (Phase 4.7c.2). Each entry is
    /// `(action, CompiledList)`. Scanner consults these at the end
    /// of the pipeline: `allow` drops the finding; `block` / `mask` /
    /// `tag` annotate the finding's metadata with
    /// `list_action=<action>` + `list_matched=<list_id>`. Precedence
    /// (block > allow > mask > tag) is applied per-finding when
    /// multiple lists match the same text.
    pub list_bindings: Option<Arc<Vec<(String, crate::overrides::CompiledList)>>>,
    /// Per-(category, sub_category) distinct-value thresholds
    /// (Phase 9). When the number of distinct match texts in a
    /// tuple exceeds the limit, every match for that tuple gets
    /// `metadata.unique_count_breach = "true"`,
    /// `metadata.unique_count = <N>`, and `metadata.action = "block"`.
    /// Scanner does not drop breached matches — the analyst sees
    /// everything; downstream forwarders decide treatment.
    pub max_unique_per_subcategory: Option<Arc<HashMap<(String, String), usize>>>,
}

/// Entropy scanning mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EntropyMode {
    /// Disabled (default).
    #[default]
    Off,
    /// Only flag high-entropy tokens near context keywords
    /// (secret, key, token, password, auth, credential, etc.).
    Gated,
    /// Only flag high-entropy tokens in assignment patterns
    /// (key=VALUE, "token": "VALUE", export SECRET=VALUE).
    Assignment,
    /// Flag all high-entropy tokens regardless of context.
    All,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            categories: None,
            require_context: false,
            max_matches: MAX_MATCHES,
            deduplicate: true,
            min_confidence: 0.0,
            baseline_only: false,
            context_envelope: None,
            shared_envelope: None,
            entropy_scan: EntropyMode::Off,
            edm: None,
            lsh: None,
            trace: None,
            truncated: None,
            disabled_patterns: None,
            pattern_field_overrides: None,
            runtime_patterns: None,
            pattern_regex_overrides: None,
            list_bindings: None,
            max_unique_per_subcategory: None,
        }
    }
}

// ─── List binding verdict (Phase 4.7c.2) ─────────────────────────
// Walk every active binding, collect actions for lists that match
// the finding text, then apply precedence. Returns None when no list
// binding matched (finding passes through unchanged).
//
// Precedence: block > allow > mask > tag. Rationale:
//   · block ALWAYS wins — analyst-declared hard stop on known-bad.
//   · allow beats mask/tag — 'this is a known exception, skip all
//     further handling' is the point of allow-lists.
//   · mask beats tag — redaction is more consequential than audit
//     annotation.
fn resolve_list_verdict(
    text: &str,
    bindings: &[(String, crate::overrides::CompiledList)],
) -> Option<(&'static str, String)> {
    let mut block: Option<String> = None;
    let mut allow: Option<String> = None;
    let mut mask: Option<String> = None;
    let mut tag: Option<String> = None;
    for (action, list) in bindings {
        if !list.matches(text) {
            continue;
        }
        match action.as_str() {
            "block" if block.is_none() => block = Some(list.id.clone()),
            "allow" if allow.is_none() => allow = Some(list.id.clone()),
            "mask" if mask.is_none() => mask = Some(list.id.clone()),
            "tag" if tag.is_none() => tag = Some(list.id.clone()),
            _ => {}
        }
    }
    if let Some(id) = block {
        return Some(("block", id));
    }
    if let Some(id) = allow {
        return Some(("allow", id));
    }
    if let Some(id) = mask {
        return Some(("mask", id));
    }
    if let Some(id) = tag {
        return Some(("tag", id));
    }
    None
}

// ─── PatternOverrides field-level helpers ─────────────────────────
// Wrap pattern_specificity() and is_context_required() so their
// callers don't need to know whether the (category, sub_category)
// they're looking at has an override applied. Both helpers fall
// through to the compile-time defaults when no override is present.
fn effective_specificity(
    category: &str,
    sub_category: &str,
    overrides: Option<&Arc<HashMap<(String, String), crate::overrides::PatternOverride>>>,
) -> f64 {
    if let Some(map) = overrides {
        if let Some(po) = map.get(&(category.to_string(), sub_category.to_string())) {
            if let Some(s) = po.specificity {
                return s;
            }
        }
    }
    crate::models::pattern_specificity(sub_category)
}

/// Settle ties between rules that claim the same value with the same score.
///
/// Keep the rules whose whole keyword is in the text and drop those that match
/// only its opening words: for "Cedula Ciudadania: 1710034065" the Colombian
/// rule knows "cedula", the Ecuadorian one knows the phrase. Nothing is
/// dropped unless a fully named rule holds the same span, so the value itself
/// is always still reported.
fn prefer_fully_named(
    matches: &mut Vec<Match>,
    index: &context::ContextHitIndex,
    offset_map: &[normalize::Offset],
) {
    let key = |m: &Match| (m.span, m.confidence.to_bits());
    let mut shared: HashMap<_, usize> = HashMap::new();
    for m in matches.iter() {
        *shared.entry(key(m)).or_default() += 1;
    }
    if shared.values().all(|&n| n < 2) {
        return;
    }
    let to_norm = |raw: usize| {
        if offset_map.is_empty() {
            raw
        } else {
            offset_map.partition_point(|&o| (o as usize) < raw)
        }
    };
    let named = |m: &Match| {
        let (start, end) = (to_norm(m.span.0), to_norm(m.span.1));
        index.names_fully(&m.category, &m.sub_category, start, end)
    };
    let settled: HashSet<_> = matches
        .iter()
        .filter(|m| shared[&key(m)] > 1 && named(m))
        .map(key)
        .collect();
    matches.retain(|m| !settled.contains(&key(m)) || named(m));

    // Several still named: prefer the one whose keyword fewest patterns
    // share. "Ohio driver license number" names Ohio with "ohio driver
    // license" and every state with "driver license number"; the generic
    // phrase used to tie, and the wrong state won 71 times in 153.
    if settled.is_empty() {
        return;
    }
    let owners = index.owners_by_position();
    let rarity = |m: &Match| {
        let (start, end) = (to_norm(m.span.0), to_norm(m.span.1));
        index
            .rarest_name(&m.category, &m.sub_category, start, end, &owners)
            .unwrap_or(u32::MAX)
    };
    let mut best: HashMap<_, u32> = HashMap::new();
    for m in matches.iter().filter(|m| settled.contains(&key(m))) {
        let r = rarity(m);
        best.entry(key(m))
            .and_modify(|b| *b = (*b).min(r))
            .or_insert(r);
    }
    matches.retain(|m| best.get(&key(m)).is_none_or(|&b| rarity(m) == b));
}

/// Has an override explicitly said this pattern needs no context?
fn context_waived(
    category: &str,
    sub_category: &str,
    overrides: Option<&Arc<HashMap<(String, String), crate::overrides::PatternOverride>>>,
) -> bool {
    overrides
        .and_then(|map| map.get(&(category.to_string(), sub_category.to_string())))
        .is_some_and(|po| po.context_required == Some(false))
}

fn effective_context_required(
    category: &str,
    sub_category: &str,
    def_context_required: bool,
    overrides: Option<&Arc<HashMap<(String, String), crate::overrides::PatternOverride>>>,
) -> bool {
    if let Some(map) = overrides {
        if let Some(po) = map.get(&(category.to_string(), sub_category.to_string())) {
            if let Some(c) = po.context_required {
                return c;
            }
        }
    }
    // Primary source: the PatternDef field. Secondary: the hardcoded
    // is_context_required() runtime list, which lived independently
    // for years. The two are kept in lockstep by
    // `context_required_drift_zero` in tests/audit_spec.rs; the OR
    // is defense-in-depth so a new pattern added to only one place
    // still gates until the drift test catches it.
    def_context_required || crate::models::is_context_required(sub_category)
}

/// `true` if an ASCII whitespace run sits between two ASCII digits — the only
/// shape in which normalization stage 5 joins two numbers into one. The set
/// matches stage 5's (`is_ascii_ws` in the normalizer), including vertical
/// tab, form feed and the U+001C–U+001F information separators.
fn has_whitespace_between_digits(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() {
            let mut j = i + 1;
            while j < bytes.len()
                && matches!(
                    bytes[j],
                    b' ' | b'\t' | b'\n' | b'\r' | 0x0B | 0x0C | 0x1C..=0x1F
                )
            {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j].is_ascii_digit() {
                return true;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    false
}

/// Substring-search context check for runtime (custom) patterns.
/// Static patterns use the global Aho-Corasick matcher built from
/// CONTEXT_KEYWORDS at startup; runtime patterns can't participate in
/// that build (their keywords aren't in the static table) so we do a
/// per-pattern lowercase substring scan in a `±proximity_chars`
/// window. Linear scan stays cheap because custom patterns typically
/// declare a handful of keywords — building a per-pattern AC matcher
/// would cost more than it saves at that volume.
fn runtime_context_hit(
    text: &str,
    match_span: (usize, usize),
    keywords: &[String],
    proximity_chars: usize,
) -> bool {
    if keywords.is_empty() {
        return false;
    }
    // Window is byte-indexed; proximity_chars is approximate. For
    // ASCII text chars≈bytes; for multi-byte text we may scan a
    // slightly smaller window than declared (errs strict).
    let start = match_span.0.saturating_sub(proximity_chars);
    let end = match_span.1.saturating_add(proximity_chars).min(text.len());

    // Walk to nearest char boundaries so the slice is valid UTF-8.
    let mut s = start;
    while s > 0 && !text.is_char_boundary(s) {
        s -= 1;
    }
    let mut e = end;
    while e < text.len() && !text.is_char_boundary(e) {
        e += 1;
    }

    let window = text[s..e].to_lowercase();
    for kw in keywords {
        if window.contains(&kw.to_lowercase()) {
            return true;
        }
    }
    false
}

impl std::fmt::Debug for ScanConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScanConfig")
            .field("categories", &self.categories)
            .field("require_context", &self.require_context)
            .field("max_matches", &self.max_matches)
            .field("deduplicate", &self.deduplicate)
            .field("min_confidence", &self.min_confidence)
            .field("baseline_only", &self.baseline_only)
            .field("entropy_scan", &self.entropy_scan)
            .field("edm", &self.edm.is_some())
            .field("lsh", &self.lsh.is_some())
            .finish()
    }
}

impl ScanConfig {
    /// Create a new ScanConfig with default settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Restrict scanning to specific categories.
    pub fn with_categories<I, S>(mut self, categories: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.categories = Some(categories.into_iter().map(Into::into).collect());
        self
    }

    /// Require context keywords for all matches.
    pub fn with_require_context(mut self, require: bool) -> Self {
        self.require_context = require;
        self
    }

    /// Set maximum matches per scan.
    pub fn with_max_matches(mut self, max: usize) -> Self {
        self.max_matches = max;
        self
    }

    /// Enable or disable deduplication of overlapping matches.
    pub fn with_deduplicate(mut self, dedup: bool) -> Self {
        self.deduplicate = dedup;
        self
    }

    /// Set minimum confidence threshold (0.0-1.0).
    pub fn with_min_confidence(mut self, min: f64) -> Self {
        self.min_confidence = min.clamp(0.0, 1.0);
        self
    }

    /// Enable baseline-only mode (skip context-gated patterns).
    pub fn with_baseline_only(mut self, baseline: bool) -> Self {
        self.baseline_only = baseline;
        self
    }

    /// Set entropy scan mode.
    pub fn with_entropy_scan(mut self, mode: EntropyMode) -> Self {
        self.entropy_scan = mode;
        self
    }

    /// Attach an EDM (Exact Data Match) engine.
    pub fn with_edm(mut self, edm: Arc<crate::edm::ExactDataMatcher>) -> Self {
        self.edm = Some(edm);
        self
    }

    /// Attach an LSH (Document Similarity) vault.
    pub fn with_lsh(mut self, lsh: Arc<crate::lsh::DocumentVault>) -> Self {
        self.lsh = Some(lsh);
        self
    }
}

/// Compiled regex cache: one Regex per pattern, compiled once per process.
///
/// Building this is essentially all of cold start — ~297 ms for 584 patterns
/// at ~0.51 ms each, against ~13.5 ms for the Aho-Corasick keyword automaton
/// and ~0.47 ms for a steady-state scan. So the first scan in a process costs
/// roughly 660x the ones after it.
///
/// That is the right shape for every way Siphon is actually deployed — the
/// services are long-lived and pay it once — but it makes a *process per
/// document* pathological. Scanning 200 files as 200 CLI invocations takes
/// 71.3 s; one `scan-dir` over the same files takes 0.4 s. Anything driving
/// the CLI in bulk wants a single process, not a loop over `siphon scan`.
struct CompiledPattern {
    regex: Regex,
    def: &'static PatternDef,
    /// This pattern needs a second pass over the *un-normalized* text.
    ///
    /// See [`requires_stripped_separator`].
    needs_raw_pass: bool,
    /// Always-run pattern: scanned over the un-normalized text too, whatever
    /// the normalized pass found. See the second pass in
    /// [`scan_text_with_config`].
    always_run: bool,
}

/// Iterator over a pattern's hits, yielding the span that should be
/// *reported* — which is not always the span the regex consumed.
///
/// The `regex` crate has no lookbehind, so a pattern that must assert
/// "not preceded by a digit" has no choice but to *consume* that
/// character. `US Phone Number` did exactly that with `(?:^|[^\d])`,
/// which put the separator inside the reported span and therefore
/// inside `Match::text`: `": 613-859-6932"` rather than
/// `"613-859-6932"`. Everything downstream inherits it —
/// `redacted_text()` renders `': 6'` as its leading three characters,
/// `masked_text()` masks one or two characters that were never part of
/// the value, and a consumer masking by span over-masks the same way.
///
/// A pattern opts out by wrapping the part it wants reported in
/// capture group 1. Group 1 is then the reported span while the full
/// match still does the asserting. No other pattern carries a
/// capturing group, so the other 571 keep the cheaper `find_iter`
/// path untouched — the choice is made per regex, off `captures_len`,
/// so a runtime regex override is honoured too.
enum ReportedMatches<'r, 'h> {
    Whole(regex::Matches<'r, 'h>),
    Group(regex::CaptureMatches<'r, 'h>),
    /// IBANs end at their country's length, and the search resumes there, so
    /// a word or a second IBAN right after one is not swallowed with it.
    Iban {
        re: &'r Regex,
        haystack: &'h str,
        at: usize,
    },
}

impl<'h> Iterator for ReportedMatches<'_, 'h> {
    type Item = (usize, usize, &'h str);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Whole(it) => it.next().map(|m| (m.start(), m.end(), m.as_str())),
            // A group-1 match is guaranteed to exist for the patterns
            // that opt in, but fall back to the whole match rather than
            // silently dropping a hit if a regex override introduces a
            // group that does not participate.
            Self::Group(it) => it
                .next()
                .and_then(|c| c.get(1).or_else(|| c.get(0)))
                .map(|m| (m.start(), m.end(), m.as_str())),
            Self::Iban { re, haystack, at } => {
                let m = re.find_at(haystack, *at)?;
                let len = crate::validation::leading_iban_len(m.as_str())
                    .unwrap_or_else(|| m.as_str().len());
                *at = m.start() + len;
                Some((m.start(), *at, &haystack[m.start()..*at]))
            }
        }
    }
}

/// Pick the match iterator for `re`: group-1 spans when it declares a
/// capturing group, whole-match spans otherwise.
fn reported_matches<'r, 'h>(
    re: &'r Regex,
    haystack: &'h str,
    sub_category: &str,
) -> ReportedMatches<'r, 'h> {
    if sub_category == "IBAN Generic" && re.captures_len() == 1 {
        return ReportedMatches::Iban {
            re,
            haystack,
            at: 0,
        };
    }
    // `captures_len` counts the implicit whole-match group, so > 1
    // means the author wrote at least one capturing group.
    if re.captures_len() > 1 {
        ReportedMatches::Group(re.captures_iter(haystack))
    } else {
        ReportedMatches::Whole(re.find_iter(haystack))
    }
}

/// Separator characters normalization removes from between character groups.
///
/// Stages 6/6b/6c of `normalize` collapse and then strip these when they sit
/// consistently between alphanumeric groups. That is what turns
/// `219 09 9999` back into a social security number — and the same machinery
/// turns `20500-0003` into `205000003`.
const STRIPPABLE_SEPARATORS: &[char] = &['-', '.', ' ', '/', '_'];

/// Does this regex *require* a separator that normalization removes?
///
/// If it does, the pattern can never match normalized text, because the
/// character it insists on is gone before the regex runs. `US ZIP+4 Code` is
/// the clearest case: `\b\d{5}-\d{4}\b` cannot fire on `205000003`, and
/// `205000003` is all the scanner ever sees.
///
/// A pattern that makes the separator *optional* — `[-. ]?`, which most of
/// them do — is unaffected, matching the joined form happily. So the test is
/// specifically for a separator element with no quantifier that permits zero.
///
/// A class that merely *allows* a separator counts too. Google API keys are
/// `AIza` plus 35 characters of `[0-9A-Za-z_-]`; stripping the `-` or `_` that
/// most of them hold leaves fewer than 35, and only 41% were being found.
///
/// This is a source-level analysis rather than a semantic one, which makes it
/// conservative in the safe direction: a false positive costs one extra regex
/// over the raw text, while a false negative leaves a pattern exactly as
/// broken as it is today.
fn requires_stripped_separator(regex: &str) -> bool {
    let b: Vec<char> = regex.chars().collect();
    let n = b.len();
    let mut i = 0;

    // True when the element starting at `i` is made optional by what follows.
    let optional_at = |j: usize| -> bool {
        match b.get(j) {
            Some('?') | Some('*') => true,
            // {0,n} and {0} permit zero; {1,2} and {2} do not.
            Some('{') => {
                let rest: String = b[j..].iter().take(6).collect();
                rest.starts_with("{0")
            }
            _ => false,
        }
    };

    while i < n {
        match b[i] {
            // Escapes: skip the escaped character, and treat an escaped
            // separator as a literal one.
            '\\' => {
                if i + 1 < n && STRIPPABLE_SEPARATORS.contains(&b[i + 1]) && !optional_at(i + 2) {
                    return true;
                }
                i += 2;
            }
            // A character class counts only when every member is itself a
            // separator: `[-.\s/\x{2013}]` is a separator slot, while
            // `[1-5]` and `[0-9A-F]` are not. Ranges disqualify a class
            // outright — a range is by definition a span of ordinary
            // characters.
            '[' => {
                let start = i;
                let mut j = i + 1;
                let negated = b.get(j) == Some(&'^');
                if negated {
                    j += 1;
                }
                if j < n && b[j] == ']' {
                    j += 1;
                }
                let mut members: Vec<char> = Vec::new();
                let mut has_range = false;
                // A separator listed as itself, as in the token alphabet
                // `[0-9A-Za-z_-]`. The value may contain one, and then the
                // normalized text holds a shorter, different value.
                let mut literal_sep = false;
                while j < n && b[j] != ']' {
                    if b[j] == '\\' && j + 1 < n {
                        match b[j + 1] {
                            's' => members.push(' '),
                            // \x{HHHH}: the typographic dashes and no-break
                            // spaces these classes list beside "-".
                            'x' if b.get(j + 2) == Some(&'{') => {
                                let close = (j + 3..n).find(|&k| b[k] == '}').unwrap_or(n - 1);
                                let hex: String = b[j + 3..close].iter().collect();
                                let ch = u32::from_str_radix(&hex, 16)
                                    .ok()
                                    .and_then(char::from_u32)
                                    .unwrap_or('\u{0}');
                                members.push(ch);
                                j = close + 1;
                                continue;
                            }
                            other => {
                                literal_sep |= STRIPPABLE_SEPARATORS.contains(&other);
                                members.push(other);
                            }
                        }
                        j += 2;
                        continue;
                    }
                    // A '-' between two members is a range, not a literal.
                    if b[j] == '-' && !members.is_empty() && j + 1 < n && b[j + 1] != ']' {
                        has_range = true;
                    } else {
                        literal_sep |= STRIPPABLE_SEPARATORS.contains(&b[j]);
                    }
                    members.push(b[j]);
                    j += 1;
                }

                let is_separator_class = !negated
                    && !has_range
                    && !members.is_empty()
                    && members.iter().all(|c| {
                        STRIPPABLE_SEPARATORS.contains(c)
                            || c.is_whitespace()
                            // Typographic dashes and the no-break space, which
                            // normalization folds onto their ASCII forms.
                            || matches!(*c, '\u{2013}' | '\u{2014}' | '\u{00a0}' | '\\')
                    });
                let _ = start;
                if (is_separator_class || (literal_sep && !negated)) && !optional_at(j + 1) {
                    return true;
                }
                i = j + 1;
            }
            c if STRIPPABLE_SEPARATORS.contains(&c) => {
                if !optional_at(i + 1) {
                    return true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

static COMPILED: Lazy<Vec<CompiledPattern>> = Lazy::new(|| {
    let mut compiled = Vec::with_capacity(PATTERNS.len());

    for pat in PATTERNS.iter() {
        let regex_str = if pat.case_insensitive {
            format!("(?i){}", pat.regex)
        } else {
            pat.regex.to_string()
        };

        match Regex::new(&regex_str) {
            Ok(re) => {
                compiled.push(CompiledPattern {
                    regex: re,
                    def: pat,
                    // Normalization reads an O beside digits as a zero, which
                    // turns the country code of `NO93…` or `JO94…` into `N0`.
                    needs_raw_pass: requires_stripped_separator(pat.regex)
                        || pat.sub_category == "IBAN Generic",
                    always_run: is_always_run(pat.sub_category),
                });
            }
            Err(e) => {
                tracing::warn!(
                    pattern = pat.sub_category,
                    error = %e,
                    "Failed to compile pattern, skipping"
                );
            }
        }
    }

    compiled
});

// ---------------------------------------------------------------------------
// Aho-Corasick prefilter: classify patterns as always-run vs context-gated
// ---------------------------------------------------------------------------

/// Specificity threshold — patterns at or above always run.
const SPECIFICITY_THRESHOLD: f64 = 0.85;

/// Curated set of patterns that always run regardless of specificity.
static CRITICAL_ALWAYS_RUN: Lazy<HashSet<&'static str>> = Lazy::new(|| {
    [
        // US core
        "USA SSN",
        "USA ITIN",
        // USA EIN, USA Passport, and USA Passport Card are all
        // removed from always-run. All three use a bare `\d{N}`
        // or near-bare regex with no structural check:
        //   * EIN:           \d{2}[sep?]\d{7}  (9 digits)
        //   * Passport:      \d{9}
        //   * Passport Card: C\d{8}
        // Each fires on every matching digit sequence in any
        // document when always-run, and the blind harness
        // surfaced them as FPs repeatedly. Context gating via
        // is_context_required + the AC prefilter is the correct
        // discipline: the pattern runs whenever an EIN or
        // passport keyword is present in the text.
        "US Phone Number",
        // US MBI removed: context-gated via is_context_required
        // (no published checksum; rely on keyword proximity +
        // tight structural regex).
        "US NPI",
        // Canada
        "Canada SIN",
        // Canada Passport removed: bare `[A-Z]{2}\d{6}` with no
        // check digit. Context-gated.
        // UK
        "UK NIN",
        // UK Passport deliberately removed from always-run — the
        // regex is bare `\b\d{9}\b` with no published check digit.
        // Context-gated via is_context_required. Keeping it
        // always-run would make it fire on every 9-digit sequence
        // in any document.
        // Europe
        "France NIR",
        "Spain DNI",
        "Italy Codice Fiscale",
        "Italy SSN",
        "Sweden PIN",
        "Belgium NRN",
        "Denmark CPR",
        // Asia-Pacific
        "Australia TFN",
        // Australia Medicare and Australia Passport removed:
        // both loose regexes with no publicly-usable check
        // digit. Context-gated via is_context_required in
        // src/models.rs.
        "India Aadhaar",
        "India PAN",
        "China Resident ID",
        "South Korea RRN",
        "Singapore NRIC",
        "Singapore FIN",
        "Hong Kong ID",
        // Latin America
        "Brazil CPF",
        "Brazil CNPJ",
        "Mexico CURP",
        "Argentina CUIL/CUIT",
        "Chile RUN/RUT",
        // Middle East
        "UAE Emirates ID",
        // Saudi Arabia National ID removed: bare `[12]\d{9}`
        // matches any 10-digit sequence starting with 1 or 2.
        // Context-gated via is_context_required.
        // Crypto
        "Bitcoin Address (Legacy)",
        "Bitcoin Address (Bech32)",
        "Ethereum Address",
        "Litecoin Address",
        "Bitcoin Cash Address",
        "Ripple Address",
        // Contact & network
        "E.164 Phone Number",
        "UK Phone Number",
        "IPv4 Address",
        "IPv6 Address",
        "MAC Address",
        // Secrets (important but below threshold)
        "Bearer Token",
        "Generic API Key",
        "Generic Secret Assignment",
        "Slack Webhook",
        // Structurally distinctive
        "GPS Coordinates",
        "PAN",
        "VIN",
        // IMEI has a Luhn check digit and a dedicated validator in
        // validation::validate_match, so it's safe to always-run: any
        // 15-digit sequence that isn't a real IMEI gets dropped at the
        // validator.
        "IMEI",
        // IMEISV is deliberately NOT in this list any more. Its last
        // 2 digits are a Software Version (not a checksum), so the
        // pattern has no structural discipline beyond "16 digits" —
        // every 16-digit invoice number, Luhn-failing credit card, or
        // serial sequence would fire it. We now require an IMEISV
        // keyword to be in range (see `is_context_required` in
        // src/models.rs), which means CRITICAL_ALWAYS_RUN membership
        // would defeat the gate and reintroduce the blind-test FPs.
        "MEID",
        // Postal codes — structurally tight enough to stand alone, and the
        // patterns most damaged by keyword gating: a rendered address block
        // ("Edmonton, Alberta / T5A 1B7") carries no label, so gated postal
        // patterns never ran on real addresses at all. Measured 0/408 on the
        // Canadian MP directory before this promotion.
        "Canada Postal Code",
        "UK Postcode",
        // Removed 2026-09-02: nine patterns whose regex is a bare digit run
        // (British NHS, Germany Tax ID, Netherlands BSN, Poland PESEL, Japan My
        // Number, Israel Teudat Zehut, South Africa ID, MERS MIN, USA Routing
        // Number). Always-run bypasses the prefilter entirely, so each of them
        // matched every digit run of its length in every document — and, being
        // scored above US Phone Number, won deduplication against it. Measured
        // on a held-out corpus split, that took phone recall to 45.9%, with
        // numbers coming back labelled Peru Carnet Extranjeria or British NHS.
        // They are now context-gated; see is_context_required in models.rs.
        // Financial
        "ABA Routing Number",
        "CUSIP",
        "ISIN",
        "SEDOL",
        "LEI",
        "Universal Loan Identifier",
        "Fedwire IMAD",
        "Ticker Symbol",
        "ICCID",
        // URLs with credentials
        "URL with Password",
        "URL with Token",
        // Traffic Light Protocol (FIRST.org TLP 2.0) — always run
        // because a TLP marking at any level carries binding
        // sharing rules that must be enforced regardless of
        // surrounding keywords.
        "TLP:RED",
        "TLP:AMBER+STRICT",
        "TLP:AMBER",
        "TLP:GREEN",
        "TLP:CLEAR",
        "TLP:WHITE",
    ]
    .into_iter()
    .collect()
});

/// Returns true if a pattern should always run (never context-gated).
///
/// A pattern is "always-run" if either:
///   * its `pattern_specificity` is at or above `SPECIFICITY_THRESHOLD`
///     (0.85), which means the regex is structurally tight enough that
///     we trust it without context (JWTs, Bitcoin addresses, AWS keys,
///     etc.), or
///   * its sub_category is explicitly listed in `CRITICAL_ALWAYS_RUN`
///     (national ID / passport patterns that need to fire even without
///     a keyword match because users often write them with just a label).
///
/// Exposed as `pub` so external callers — most notably `src/bin/benchmark.rs`
/// — can classify patterns identically to the scanner. Previously the
/// benchmark hand-copied the CRITICAL_ALWAYS_RUN list into its own
/// `is_critical()` function, which silently drifted as later commits
/// added or removed entries from the authoritative list. Using this
/// function directly prevents that drift class.
pub fn is_always_run(sub_category: &str) -> bool {
    // is_always_run is a static, build-time decision about whether a
    // pattern bypasses the AC prefilter — overrides don't apply here
    // (overrides are about scoring, not prefilter membership). Use the
    // raw module function rather than the override-aware helper.
    let spec = crate::models::pattern_specificity(sub_category);
    spec >= SPECIFICITY_THRESHOLD || CRITICAL_ALWAYS_RUN.contains(sub_category)
}

/// Scan text for sensitive data.
///
/// Uses Aho-Corasick prefilter to skip ~80% of regex patterns when their
/// context keywords aren't present, then runs remaining patterns in parallel.
pub fn scan_text(text: &str) -> crate::Result<Vec<Match>> {
    scan_text_with_config(text, &ScanConfig::default())
}

/// Scan text with custom configuration.
///
/// Uses parallel iteration over compiled regexes with Rayon for throughput.
pub fn scan_text_with_config(text: &str, config: &ScanConfig) -> crate::Result<Vec<Match>> {
    scan_impl(text, config, &config.truncated)
}

/// A scan's matches together with what they cover.
///
/// `inspection` is [`Inspection::Complete`] unless a cap stopped match
/// collection, in which case it carries [`Unread::MatchCapReached`] and
/// `matches` is a prefix of what the text holds. See
/// `docs/architecture/inspection-outcome.md`.
#[derive(Debug, Clone)]
pub struct ScanOutcome {
    pub matches: Vec<Match>,
    pub inspection: Inspection,
}

/// [`scan_text_with_config`] that also says whether the result is whole.
///
/// The scanner's caps are denial-of-service bounds, not statements about
/// the document; a caller that only counts findings can ignore them, a
/// caller that reports "clean" or transforms the text cannot. Until now a
/// caller had to install a [`TruncationSink`] on its config and remember to
/// read it; only `InputGuard` did. This installs one, reads it, and reports
/// the answer as an [`Inspection`], so every ingress gets the same signal
/// without plumbing of its own. A sink the caller did install is honoured
/// too: it is set alongside, never cleared.
pub fn scan_text_inspected(text: &str, config: &ScanConfig) -> crate::Result<ScanOutcome> {
    let flag = Arc::new(AtomicBool::new(false));
    let sink: TruncationSink = Some(Arc::clone(&flag));
    let matches = scan_impl(text, config, &sink)?;
    let mut inspection = Inspection::new();
    if flag.load(Ordering::Relaxed) {
        inspection.unread(Unread::MatchCapReached);
        mark_truncated(&config.truncated);
    }
    Ok(ScanOutcome {
        matches,
        inspection,
    })
}

fn scan_impl(text: &str, config: &ScanConfig, sink: &TruncationSink) -> crate::Result<Vec<Match>> {
    validate_text_input(text)?;

    let start = Instant::now();

    // Normalize text to defeat evasion
    let (normalized, offset_map) = normalize::normalize_text(text);

    // Build Aho-Corasick hit index for context matching
    //
    // Keywords are also looked up in the text as written, because
    // normalization alters words as well as values (`Steuer-ID` becomes
    // `SteuerID`). The raw index is kept for the raw-text pass below.
    let raw_hit_index = if normalized == text {
        None
    } else {
        context::build_hit_index(text)
    };
    let mut hit_index = context::build_hit_index(&normalized);
    if let (Some(index), Some(raw)) = (hit_index.as_mut(), raw_hit_index.as_ref()) {
        index.merge_raw(raw, &offset_map);
    }
    let tables = std::sync::OnceLock::new();

    // Envelope index, built once per scan rather than per candidate. The
    // envelope is the surrounding material (message body, subject, filenames)
    // for cases where one logical document is scanned as separate units; see
    // ScanConfig::context_envelope.
    // A shared envelope arrives already indexed — that is its whole purpose —
    // so the per-scan build is skipped entirely on that path.
    let owned_envelope_index = if config.shared_envelope.is_some() {
        None
    } else {
        config
            .context_envelope
            .as_deref()
            .and_then(context::build_hit_index)
    };
    let (envelope_index, envelope_len, envelope_exclude) = match &config.shared_envelope {
        Some(shared) => (
            shared.hit_index(),
            shared.hit_index().map_or(0, |i| i.text_len()),
            Some(shared.exclude()),
        ),
        None => (
            owned_envelope_index.as_ref(),
            config.context_envelope.as_deref().map_or(0, |e| e.len()),
            None,
        ),
    };

    let compiled = &*COMPILED;

    // Build set of context-gated (category, sub_category) pairs whose keywords
    // were found somewhere in the text. Patterns not in this set get skipped.
    //
    // Perf: previously this walked every compiled pattern (~560) and
    // called has_hit_in_range(cat, sub, 0, text.len()) on each. For a
    // context-heavy scan that was 560 lookups per document just to
    // build this set. has_hit_in_range with a full-text range is
    // exactly equivalent to "is this (cat, sub) present in the hit
    // index at all", so we iterate the hit index's keys directly.
    // The resulting set is a superset of the old one — any (cat, sub)
    // key present in the hit index but not in a compiled pattern is
    // harmless because active_gated is only used as a membership
    // filter downstream.
    //
    // The envelope's keys are unioned in. This prefilter runs before any
    // per-candidate context check, so a gated pattern excluded here is
    // excluded for the whole scan — leaving the envelope out would mean the
    // per-match envelope check downstream could never be reached, and the
    // feature would silently do nothing.
    let mut active_gated: HashSet<(&str, &str)> = if let Some(ref index) = hit_index {
        index
            .hit_keys()
            .filter(|(_cat, sub)| !is_always_run(sub))
            .collect()
    } else {
        HashSet::new()
    };
    if let Some(index) = envelope_index {
        // With a shared envelope the scanned part's own keywords are in the
        // index too, so they are filtered out by range here as well. Missing
        // this would defeat the exclusion entirely: the prefilter runs before
        // any per-match check, so a pattern activated here on the part's own
        // keyword would then be scored against the envelope downstream.
        match envelope_exclude {
            Some(excl) => active_gated.extend(
                index
                    .hit_keys_outside(excl)
                    .filter(|(_cat, sub)| !is_always_run(sub)),
            ),
            None => active_gated.extend(index.hit_keys().filter(|(_cat, sub)| !is_always_run(sub))),
        }
    }

    let prefilter_active = hit_index.is_some() || envelope_index.is_some();

    // Filter patterns: category filter + AC prefilter + baseline_only
    let active_patterns: Vec<&CompiledPattern> = compiled
        .iter()
        .filter(|cp| {
            // Category filter
            if let Some(ref cats) = config.categories {
                if !cats.contains(cp.def.category) {
                    return false;
                }
            }
            // Baseline-only mode: only run always-run patterns
            if config.baseline_only {
                return is_always_run(cp.def.sub_category);
            }
            // AC prefilter: skip context-gated patterns whose keywords aren't present
            if prefilter_active
                && !is_always_run(cp.def.sub_category)
                && !active_gated.contains(&(cp.def.category, cp.def.sub_category))
            {
                return false;
            }
            true
        })
        .collect();

    // Run each pattern in parallel, collect per-pattern match vecs
    // One pattern against one view of the text. Named rather than inlined
    // because it is run over two views: the normalized text, and — for the
    // patterns that need it — the raw text as the author typed it. See
    // `requires_stripped_separator`.
    let run_pattern = |cp: &CompiledPattern,
                       haystack: &str,
                       omap: &[crate::normalize::Offset],
                       hidx: Option<&context::ContextHitIndex>|
     -> Vec<Match> {
        let pat = cp.def;
        let mut local_matches = Vec::new();
        const MAX_MATCHES_PER_PATTERN: usize = 10_000;

        // Phase 3d.2: pattern_regex_overrides — swap the static
        // compiled regex for the analyst-supplied one when present.
        // Cheap reference-only path (no clone of Regex) when no
        // override exists. The compile-time AC prefilter membership
        // and category/sub_category metadata stay the same; only
        // the bytes the regex matches change.
        let active_regex: &Regex = config
            .pattern_regex_overrides
            .as_ref()
            .and_then(|map| map.get(&(pat.category.to_string(), pat.sub_category.to_string())))
            .unwrap_or(&cp.regex);

        // End of the last value that had a keyword near it, so a run of values
        // after one keyword ("Passport numbers: A, B, C, …") keeps it past the
        // keyword window.
        let mut named_run_end: Option<usize> = None;
        const MAX_LIST_GAP: usize = 8;

        for (norm_start, norm_end, matched_text) in
            reported_matches(active_regex, haystack, pat.sub_category)
        {
            if local_matches.len() >= MAX_MATCHES_PER_PATTERN {
                mark_truncated(sink);
                break;
            }
            let cand_span = (norm_start, norm_end);

            // Stage 1 — regex hit.
            emit_trace(
                &config.trace,
                "primary",
                "regex",
                "pass",
                pat.category,
                pat.sub_category,
                cand_span,
                matched_text,
                None,
                None,
            );

            // Structural validation (Luhn, SWIFT, CUSIP, SEDOL, TFN, SSN)
            let valid =
                crate::validation::validate_match(pat.category, pat.sub_category, matched_text);
            // Reported only beside a keyword; see the context gate below.
            let unproven =
                !valid && crate::validation::may_lack_check_digit(pat.sub_category, matched_text);
            if !valid && !unproven {
                emit_trace(
                    &config.trace,
                    "primary",
                    "validation",
                    "drop",
                    pat.category,
                    pat.sub_category,
                    cand_span,
                    matched_text,
                    None,
                    Some("structural validation failed (Luhn / checksum / format)"),
                );
                continue;
            }
            emit_trace(
                &config.trace,
                "primary",
                "validation",
                "pass",
                pat.category,
                pat.sub_category,
                cand_span,
                matched_text,
                None,
                None,
            );

            // Context checking. Local proximity first; the envelope is
            // only consulted when there is no local keyword, so a match
            // beside its keyword is never downgraded to envelope scoring.
            // "Near" includes the header of the match's table column and the
            // heading of its list, however many rows up.
            let named_by_header = || {
                let Some(index) = raw_hit_index.as_ref().or(hit_index.as_ref()) else {
                    return false;
                };
                let at = omap.get(norm_start).map_or(norm_start, |&o| o as usize);
                index.has_hits(pat.category, pat.sub_category)
                    && tables
                        .get_or_init(|| context::Tables::find(text))
                        .header_of(text, at)
                        .is_some_and(|(s, e)| {
                            index.has_hit_in_range(pat.category, pat.sub_category, s, e)
                        })
            };
            let local_context = context::check_context(
                haystack,
                norm_start,
                norm_end,
                pat.category,
                pat.sub_category,
                hidx,
            ) || named_by_header()
                || named_run_end
                    .and_then(|end| haystack.get(end..norm_start))
                    .is_some_and(|gap| {
                        gap.len() <= MAX_LIST_GAP && !gap.contains(char::is_alphanumeric)
                    });
            if local_context {
                named_run_end = Some(norm_end);
            }
            let context_source = if local_context {
                crate::scoring::ContextSource::Local
            } else if match envelope_exclude {
                Some(excl) => envelope_index
                    .is_some_and(|i| i.has_hit_outside(pat.category, pat.sub_category, excl)),
                None => context::envelope_has_context(
                    envelope_index,
                    envelope_len,
                    pat.category,
                    pat.sub_category,
                ),
            } {
                crate::scoring::ContextSource::Envelope
            } else {
                crate::scoring::ContextSource::None
            };
            // The gate opens on either source; only the score differs.
            let has_context = context_source != crate::scoring::ContextSource::None;

            let ctx_required = effective_context_required(
                pat.category,
                pat.sub_category,
                pat.context_required,
                config.pattern_field_overrides.as_ref(),
            );

            if unproven && !has_context {
                emit_trace(
                    &config.trace,
                    "primary",
                    "ctx_required",
                    "drop",
                    pat.category,
                    pat.sub_category,
                    cand_span,
                    matched_text,
                    None,
                    Some("check digit does not match and no context keyword is nearby"),
                );
                continue;
            }
            if ctx_required && !has_context {
                emit_trace(
                    &config.trace,
                    "primary",
                    "ctx_required",
                    "drop",
                    pat.category,
                    pat.sub_category,
                    cand_span,
                    matched_text,
                    None,
                    Some("pattern requires a context keyword nearby; none found"),
                );
                continue;
            }
            // A pattern that only got here because the prefilter saw its
            // keyword must have that keyword near the match. The prefilter
            // looks at the whole document, so without this one mention of
            // "passport" let every passport-shaped string in the file through.
            // An explicit `context_required: false` override opts out.
            if !cp.always_run
                && !has_context
                && !context_waived(
                    pat.category,
                    pat.sub_category,
                    config.pattern_field_overrides.as_ref(),
                )
            {
                emit_trace(
                    &config.trace,
                    "primary",
                    "ctx_required",
                    "drop",
                    pat.category,
                    pat.sub_category,
                    cand_span,
                    matched_text,
                    None,
                    Some("keyword found in the document but not near this match"),
                );
                continue;
            }
            if config.require_context && !has_context {
                emit_trace(
                    &config.trace,
                    "primary",
                    "require_context",
                    "drop",
                    pat.category,
                    pat.sub_category,
                    cand_span,
                    matched_text,
                    None,
                    Some("caller set require_context=true and no context keyword was found"),
                );
                continue;
            }
            emit_trace(
                &config.trace,
                "primary",
                "context",
                "pass",
                pat.category,
                pat.sub_category,
                cand_span,
                matched_text,
                None,
                Some(if has_context {
                    "context keyword matched"
                } else {
                    "no context required"
                }),
            );

            let spec = effective_specificity(
                pat.category,
                pat.sub_category,
                config.pattern_field_overrides.as_ref(),
            );
            // For an unproven value the keyword stands in for the check digit, so
            // it earns no bonus on top.
            let confidence = if unproven {
                spec
            } else {
                crate::scoring::compute_confidence_from_source(spec, context_source, ctx_required)
            };
            if confidence < config.min_confidence {
                emit_trace(
                    &config.trace,
                    "primary",
                    "min_confidence",
                    "drop",
                    pat.category,
                    pat.sub_category,
                    cand_span,
                    matched_text,
                    Some(confidence),
                    Some("below caller min_confidence threshold"),
                );
                continue;
            }

            // Map normalized byte positions back to original byte
            // positions. omap is indexed by normalized byte and
            // stores the corresponding original byte offset.
            //
            // For the end offset we want the byte AFTER the last byte
            // of the match in the original. The previous implementation
            // used `omap[norm_end - 1] + 1`, which silently
            // corrupted spans whenever a byte in the original was part
            // of a multi-byte UTF-8 sequence (the +1 would land in the
            // middle of that sequence). Use `omap[norm_end]`
            // instead — it is the start of the next character in the
            // original, which is exactly the end of the match. Fall
            // back to `text.len()` when the match runs to the end of
            // the normalized buffer (no successor byte to read).
            let (orig_start, orig_end) = if !omap.is_empty() {
                let os = if norm_start < omap.len() {
                    omap[norm_start] as usize
                } else {
                    text.len()
                };
                let oe = if norm_end < omap.len() {
                    omap[norm_end] as usize
                } else {
                    text.len()
                };
                (os, oe)
            } else {
                (norm_start, norm_end)
            };

            // Safety: ensure slice boundaries are valid UTF-8 char boundaries
            let original_text = if orig_end <= text.len()
                && orig_start <= orig_end
                && text.is_char_boundary(orig_start)
                && text.is_char_boundary(orig_end)
            {
                &text[orig_start..orig_end]
            } else {
                matched_text
            };

            let mut m = Match::new(
                original_text.to_string(),
                pat.category.to_string(),
                pat.sub_category.to_string(),
                has_context,
                confidence,
                (orig_start, orig_end),
                ctx_required,
            );

            // BIN enrichment for credit card matches
            if pat.category == "Credit Card Numbers" {
                if let Some((brand, card_type, country, issuer)) =
                    crate::validation::get_bin_info(matched_text)
                {
                    m.metadata.insert("bin_brand".into(), brand);
                    m.metadata.insert("bin_card_type".into(), card_type);
                    m.metadata.insert("bin_country".into(), country);
                    if !issuer.is_empty() {
                        m.metadata.insert("bin_issuer".into(), issuer);
                    }
                    // Known BIN: small confidence boost
                    m.confidence = (m.confidence + 0.05).min(1.0);
                }
            }

            emit_trace(
                &config.trace,
                "primary",
                "emit",
                "emit",
                pat.category,
                pat.sub_category,
                cand_span,
                matched_text,
                Some(m.confidence),
                Some("match emitted to primary result set"),
            );
            local_matches.push(m);
        }

        local_matches
    };

    let per_pattern_matches: Vec<Vec<Match>> = active_patterns
        .par_iter()
        .map(|cp| run_pattern(cp, &normalized, &offset_map, hit_index.as_ref()))
        .collect();

    // Second pass, over the text as written.
    //
    // Normalization strips separators between character groups — which is
    // what turns `219 09 9999` back into a social security number, and also
    // what turns `20500-0003` into `205000003` before `\b\d{5}-\d{4}\b`
    // ever sees it. A pattern that *requires* its separator can therefore
    // never match, and `US ZIP+4 Code` never did.
    //
    // Skipping normalization for those patterns would not help: they are
    // blind to separator evasion either way, because they insist on a literal
    // character. Running them over both views is strictly additive — the
    // normalized pass is untouched, so nothing that matches today stops
    // matching.
    //
    // The pass only runs when normalization actually changed something, so
    // `requires_stripped_separator` being imprecise costs a regex run at
    // worst, never a wrong answer. It used to run a flagged pattern only when
    // that pattern found *nothing* on the normalized text, but a separator
    // the regex makes optional lets a truncated value match there instead:
    // stripping the decimal point turns `USD 12,345.67` into `USD 12,34567`,
    // where the balance rule finds `USD 12`, and that fragment then
    // suppressed the raw pass that would have found the whole amount. Both
    // views are scanned and dedup keeps the longer match — the same
    // reasoning as the always-run rule below. Context is checked against the
    // raw text's own index, since the main one is keyed to normalized
    // positions.
    //
    // Always-run patterns that are not context-gated (validated,
    // high-specificity identifiers — cards, IBANs, keys) take the raw pass
    // unconditionally. Stage 5 removes
    // whitespace between any two non-letters, which is what defeats
    // `4 5 3 2 …` padding — and also what turns a newline-separated list of
    // cards, or a card followed by a year (`4111111111111111 2026`), into one
    // over-long digit run that no `\b`-anchored pattern can match. Picking
    // a run length past which whitespace is "real" would only move the
    // bypass (split the card 12+4 instead), so both views are scanned
    // instead. It cannot widen the false-positive surface: an all-ASCII text
    // with no evasion markers is scanned exactly this way already, because
    // normalization returns it untouched. Nor can it be gated on the primary
    // pass finding nothing — a list where one card survives the join (the
    // last row of a CSV) would hide every other row. Context-gated patterns
    // keep the old rule: whether their keyword is "near" depends on the
    // spacing too, and widening them is a separate decision.
    let raw_pass_matches: Vec<Vec<Match>> = if normalized == text {
        Vec::new()
    } else {
        // The join needs digits on both sides of the whitespace; without one
        // the always-run patterns have nothing to recover, so skip their cost.
        let digit_runs_joined = has_whitespace_between_digits(text);
        active_patterns
            .par_iter()
            .filter(|cp| {
                (digit_runs_joined
                    && cp.always_run
                    && !effective_context_required(
                        cp.def.category,
                        cp.def.sub_category,
                        cp.def.context_required,
                        config.pattern_field_overrides.as_ref(),
                    ))
                    || cp.needs_raw_pass
            })
            .map(|cp| run_pattern(cp, text, &[], raw_hit_index.as_ref()))
            .collect()
    };

    // Check if scan exceeded timeout
    if start.elapsed().as_secs() > MAX_SCAN_SECONDS {
        tracing::warn!(
            "Scan exceeded timeout of {}s, returning partial results",
            MAX_SCAN_SECONDS
        );
    }

    // Flatten primary matches, then the raw-text pass. Dedup runs over both
    // together further down, so a value found in both views collapses to one.
    let collected: Vec<Match> = per_pattern_matches
        .into_iter()
        .flatten()
        .chain(raw_pass_matches.into_iter().flatten())
        .collect();
    if collected.len() > config.max_matches {
        mark_truncated(sink);
    }
    let mut matches: Vec<Match> = collected.into_iter().take(config.max_matches).collect();

    // Second pass: try alternative decodings (base32/64, ROT13, reversal)
    // Only if primary scan found few/no matches and text is short enough.
    //
    // Perf + precision: restrict the second pass to the always-run
    // (high-specificity or curated-critical) pattern set. The previous
    // implementation iterated every compiled pattern (~560) against every
    // alternative, which is quadratic on a path that only matters for
    // short clean-looking documents. Lower-specificity patterns
    // (names, generic IDs, insurance numbers, ...) produce mostly
    // false positives when run against alt-decoded text anyway — a
    // ROT13 or base64-decoded English paragraph is noise, so a
    // "matches" hit from a weak pattern is almost certainly spurious.
    // Keeping the pass restricted to high-specificity patterns both
    // cuts the work and improves precision.
    //
    // We also pre-filter by config.categories once outside the
    // alt-loop instead of rechecking per-pattern per-alt.
    if matches.len() < 3 && text.len() < 4096 && start.elapsed().as_secs() < MAX_SCAN_SECONDS / 2 {
        // (alt text, keyword-free patterns allowed, exact recovery). The
        // ordinary alternative decodings allow keyword-free patterns. The
        // gated recoveries do not: they relax the card-length bounds that
        // make the ordinary ones safe, so only the keyword-backed routes
        // below may use them. When both produce the same text it keeps both
        // properties — the card helper's zero strip and the gated one's often
        // coincide, and either view alone would drop a route.
        let mut alternatives: Vec<(String, bool, bool)> =
            normalize::generate_alternative_decodings(&normalized)
                .into_iter()
                .map(|a| (a, true, false))
                .collect();
        for gated in normalize::generate_keyword_gated_recoveries(&normalized) {
            match alternatives.iter_mut().find(|(a, _, _)| *a == gated.text) {
                Some(seen) => seen.2 |= gated.exact,
                None => alternatives.push((gated.text, false, gated.exact)),
            }
        }
        // Patterns with a keyword anywhere in the document: the only ones the
        // keyword route below can use, whether or not they are gated on it.
        let doc_keyword_hits: HashSet<(&str, &str)> = hit_index
            .as_ref()
            .map(|idx| idx.hit_keys().collect())
            .unwrap_or_default();
        let alt_patterns: Vec<&CompiledPattern> = compiled
            .iter()
            .filter(|cp| {
                is_always_run(cp.def.sub_category)
                    || crate::validation::has_check_digit(cp.def.sub_category)
                    || doc_keyword_hits.contains(&(cp.def.category, cp.def.sub_category))
            })
            .filter(|cp| match &config.categories {
                Some(cats) => cats.contains(cp.def.category),
                None => true,
            })
            .collect();

        for &(ref alt_text, keyword_free_ok, exact_recovery) in &alternatives {
            let check_digit_only = !keyword_free_ok;
            if alt_text.is_empty() {
                continue;
            }
            let (alt_norm, _) = normalize::normalize_text(alt_text);
            // Skip if re-normalizing the alt produced the same text we
            // already scanned in the primary pass — no new information.
            if alt_norm == normalized {
                continue;
            }
            let alt_hit_index: std::cell::OnceCell<Option<context::ContextHitIndex>> =
                std::cell::OnceCell::new();

            for cp in &alt_patterns {
                let ctx_required = effective_context_required(
                    cp.def.category,
                    cp.def.sub_category,
                    cp.def.context_required,
                    config.pattern_field_overrides.as_ref(),
                );
                // Two ways onto the alt path.
                //
                // The original one: an always-run pattern that needs no
                // context and sits at or above the specificity threshold. The
                // alt pass runs against a *transformed* text, so a loose
                // pattern firing there has compounded uncertainty. ROT13 is
                // the sharp case. It maps letters onto letters, so for a
                // letter-shaped pattern it behaves as a generator of plausible
                // candidates rather than as a decoder: the product code
                // `AB1-2CD` normalises to `AB12CD`, whose ROT13 is `NO12PQ` — a
                // structurally valid UK postcode appearing nowhere in the
                // document. Structural validation cannot catch that, because
                // the string genuinely is well formed. Context-required
                // patterns were excluded outright, which closed the IMEISV
                // false-positive class (it fired through alt with no keyword).
                //
                // The second: a pattern with a real check digit, provided one
                // of its keywords sits beside the recovered value in the alt
                // text. Without it, every recovery the alt pass performs —
                // stripped zero padding, letter noise, a base64 tail, a value
                // split over JSON fields — only ever reached cards, because
                // cards are the one always-run, keyword-free identifier; an
                // SSN-adjacent SIN or an IBAN recovered the same way was
                // dropped. Requiring both the arithmetic and the keyword holds
                // a recovered match to a stricter bar than the primary pass,
                // which asks for one or the other. The recovery helpers keep
                // the surrounding text, so a keyword next to the evaded value
                // is still next to it in the alt.
                //
                // The gated recoveries relax the card-length bounds, so the
                // keyword-free route over them is limited to the patterns
                // whose check a manufactured candidate is unlikely to pass.
                let original_route = (!check_digit_only
                    || crate::validation::has_mod97_check(cp.def.sub_category))
                    && !ctx_required
                    && is_always_run(cp.def.sub_category)
                    && crate::models::pattern_specificity(cp.def.sub_category)
                        >= SPECIFICITY_THRESHOLD;
                //
                // The third: a pattern with no check digit (an SSN, a health
                // card, a driver's licence) over an *exact* recovery — the one
                // candidate a recovery offers for the value it restored,
                // standing where the evaded value stood. The pattern is held
                // to the strictest bar the primary pass sets for a plainly
                // written value: its shape, its structural validator, and its
                // keyword beside the match, even where the primary pass needs
                // no keyword. Recoveries that guess (a zero trimmed at a time)
                // stay with the check-digit route, where arithmetic picks the
                // right guess.
                let keyword_route = exact_recovery
                    && doc_keyword_hits.contains(&(cp.def.category, cp.def.sub_category));
                if !original_route
                    && !keyword_route
                    && !crate::validation::has_check_digit(cp.def.sub_category)
                {
                    continue;
                }

                // Apply pattern_regex_overrides on the alt path too so
                // an analyst tightening a pattern in the overrides file
                // doesn't get bypassed via base32/base64/ROT13 decoding.
                let alt_active_regex: &Regex = config
                    .pattern_regex_overrides
                    .as_ref()
                    .and_then(|map| {
                        map.get(&(cp.def.category.to_string(), cp.def.sub_category.to_string()))
                    })
                    .unwrap_or(&cp.regex);

                for (alt_start, alt_end, matched_text) in
                    reported_matches(alt_active_regex, &alt_norm, cp.def.sub_category)
                {
                    let alt_span = (alt_start, alt_end);

                    emit_trace(
                        &config.trace, "alt", "alt_regex", "pass",
                        cp.def.category, cp.def.sub_category, alt_span, matched_text,
                        None, Some("regex fired against an alternative decoding (base32/64 / ROT13 / reversed)"),
                    );

                    if !crate::validation::validate_match(
                        cp.def.category,
                        cp.def.sub_category,
                        matched_text,
                    ) {
                        emit_trace(
                            &config.trace,
                            "alt",
                            "alt_validation",
                            "drop",
                            cp.def.category,
                            cp.def.sub_category,
                            alt_span,
                            matched_text,
                            None,
                            Some("structural validation failed on alt decoding"),
                        );
                        continue;
                    }
                    // Built on first use: most alts never reach this point,
                    // and the index's word-boundary check is what keeps a
                    // short keyword from firing inside an ordinary word.
                    let has_context = !original_route
                        && alt_hit_index
                            .get_or_init(|| context::build_hit_index(&alt_norm))
                            .as_ref()
                            .is_some_and(|idx| {
                                context::check_context(
                                    &alt_norm,
                                    alt_start,
                                    alt_end,
                                    cp.def.category,
                                    cp.def.sub_category,
                                    Some(idx),
                                )
                            });
                    if !original_route && !has_context {
                        emit_trace(
                            &config.trace,
                            "alt",
                            "alt_context",
                            "drop",
                            cp.def.category,
                            cp.def.sub_category,
                            alt_span,
                            matched_text,
                            None,
                            Some("pattern on a recovered alt decoding needs a keyword beside it"),
                        );
                        continue;
                    }
                    let alt_spec = effective_specificity(
                        cp.def.category,
                        cp.def.sub_category,
                        config.pattern_field_overrides.as_ref(),
                    );
                    let confidence = crate::scoring::compute_confidence_with(
                        alt_spec,
                        has_context,
                        ctx_required,
                    );
                    if confidence < config.min_confidence {
                        emit_trace(
                            &config.trace,
                            "alt",
                            "alt_confidence",
                            "drop",
                            cp.def.category,
                            cp.def.sub_category,
                            alt_span,
                            matched_text,
                            Some(confidence),
                            Some("below caller min_confidence threshold"),
                        );
                        continue;
                    }
                    // A value the primary pass already reported under this
                    // rule is not new information. Under another rule, it is —
                    // `IBAN Generic` confirming by check digit what only the
                    // unvalidated `Germany IBAN` found in lowercase — but the
                    // value is still where the primary pass found it, so the
                    // finding takes that match's text and span rather than the
                    // alt's (uppercased, spanning the whole input).
                    let same_value = |a: &str| {
                        a.chars()
                            .filter(char::is_ascii_alphanumeric)
                            .map(|c| c.to_ascii_uppercase())
                            .eq(matched_text
                                .chars()
                                .filter(char::is_ascii_alphanumeric)
                                .map(|c| c.to_ascii_uppercase()))
                    };
                    if matches
                        .iter()
                        .any(|m| m.sub_category == cp.def.sub_category && same_value(&m.text))
                    {
                        continue;
                    }
                    let (report_text, report_span) = matches
                        .iter()
                        .find(|m| same_value(&m.text))
                        .map_or((matched_text.to_string(), (0, text.len())), |m| {
                            (m.text.clone(), m.span)
                        });
                    emit_trace(
                        &config.trace,
                        "alt",
                        "alt_emit",
                        "emit",
                        cp.def.category,
                        cp.def.sub_category,
                        alt_span,
                        matched_text,
                        Some(confidence * 0.9),
                        Some("alt decoding match emitted (confidence multiplied by 0.9)"),
                    );
                    matches.push(Match::new(
                        report_text,
                        cp.def.category.to_string(),
                        cp.def.sub_category.to_string(),
                        has_context,
                        confidence * 0.9,
                        report_span,
                        ctx_required,
                    ));
                }
            }
        }
    }

    // Deduplicate overlapping matches
    if config.deduplicate {
        if let Some(index) = hit_index.as_ref() {
            prefer_fully_named(&mut matches, index, &offset_map);
        }
        deduplicate_overlapping(&mut matches);
    }

    // Entropy-based secret detection (optional)
    if config.entropy_scan != EntropyMode::Off
        && room_for_more(matches.len(), config.max_matches, sink)
    {
        let entropy_matches = scan_high_entropy_tokens(text, &normalized, &offset_map, config);
        for em in entropy_matches {
            if !room_for_more(matches.len(), config.max_matches, sink) {
                break;
            }
            // Skip if already covered by a regex match at the same span
            let dominated = matches
                .iter()
                .any(|m| m.span.0 <= em.span.0 && m.span.1 >= em.span.1);
            if !dominated {
                matches.push(em);
            }
        }
    }

    // EDM (Exact Data Match) — scan for known registered values
    // EDM matches are NEVER dominated by regex matches because they represent
    // confirmed known sensitive values, not pattern guesses.
    if let Some(ref edm) = config.edm {
        if room_for_more(matches.len(), config.max_matches, sink) {
            let edm_matches = edm.scan(text, config.categories.as_ref());
            for em in edm_matches {
                if !room_for_more(matches.len(), config.max_matches, sink) {
                    break;
                }
                {
                    matches.push(Match::new(
                        em.matched_text,
                        format!("EDM: {}", em.category),
                        "Exact Data Match".to_string(),
                        true, // always has context (it's an exact match)
                        em.confidence,
                        em.span,
                        false,
                    ));
                }
            }
        }
    }

    // LSH (Locality-Sensitive Hashing) — check for similar documents
    if let Some(ref lsh) = config.lsh {
        if room_for_more(matches.len(), config.max_matches, sink) {
            let sim_matches = lsh.query(text, None);
            for sm in sim_matches {
                if !room_for_more(matches.len(), config.max_matches, sink) {
                    break;
                }
                matches.push(Match::new(
                    format!("Similar to: {}", sm.doc_id),
                    "Document Similarity".to_string(),
                    sm.sensitivity.clone(),
                    true,
                    sm.similarity.clamp(0.0, 1.0),
                    (0, text.len().min(100)), // span is the whole text
                    false,
                ));
            }
        }
    }

    // PatternOverrides: runtime patterns compiled from
    // custom_categories. Evaluated AFTER the static loop so the
    // compile-time path stays untouched. Each runtime pattern runs
    // its regex against the original text (no normalisation pass —
    // custom regexes are author-controlled and shouldn't depend on
    // siphon-core's NFKC behaviour). Context proximity, when the
    // pattern declares keywords, is a simple ASCII-case-insensitive
    // substring scan in a ±proximity_chars window — small enough
    // for the keyword counts a custom pattern typically carries
    // (single-digit) that an Aho-Corasick build per pattern would
    // be more expensive than the linear scan.
    if let Some(rps) = config.runtime_patterns.as_ref() {
        for rp in rps.iter() {
            for mat in rp.regex.find_iter(text) {
                if !room_for_more(matches.len(), config.max_matches, sink) {
                    break;
                }
                let span = (mat.start(), mat.end());
                let matched_text = mat.as_str();

                let has_context = if rp.context_keywords.is_empty() {
                    false
                } else {
                    runtime_context_hit(text, span, &rp.context_keywords, rp.proximity_chars)
                };

                if rp.context_required && !has_context {
                    emit_trace(
                        &config.trace,
                        "runtime",
                        "ctx_required",
                        "drop",
                        &rp.category,
                        &rp.sub_category,
                        span,
                        matched_text,
                        None,
                        Some("custom pattern requires a keyword nearby; none found"),
                    );
                    continue;
                }
                if config.require_context && !has_context {
                    emit_trace(
                        &config.trace,
                        "runtime",
                        "require_context",
                        "drop",
                        &rp.category,
                        &rp.sub_category,
                        span,
                        matched_text,
                        None,
                        Some("caller set require_context=true and no context keyword was found"),
                    );
                    continue;
                }

                let confidence = crate::scoring::compute_confidence_with(
                    rp.specificity,
                    has_context,
                    rp.context_required,
                );
                if confidence < config.min_confidence {
                    emit_trace(
                        &config.trace,
                        "runtime",
                        "min_confidence",
                        "drop",
                        &rp.category,
                        &rp.sub_category,
                        span,
                        matched_text,
                        Some(confidence),
                        Some("below caller min_confidence threshold"),
                    );
                    continue;
                }

                emit_trace(
                    &config.trace,
                    "runtime",
                    "emit",
                    "emit",
                    &rp.category,
                    &rp.sub_category,
                    span,
                    matched_text,
                    Some(confidence),
                    Some("custom pattern emitted"),
                );

                matches.push(Match::new(
                    matched_text.to_string(),
                    rp.category.clone(),
                    rp.sub_category.clone(),
                    has_context,
                    confidence,
                    span,
                    rp.context_required,
                ));
            }
        }
    }

    // PatternOverrides list bindings (Phase 4.7c.2): consult each
    // active binding against the finding's matched text. `allow`
    // drops the match (exception path); other actions annotate
    // metadata so downstream routers/forwarders can honour them.
    // Precedence (block > allow > mask > tag) is applied per-match.
    if let Some(bindings) = config.list_bindings.as_ref() {
        if !bindings.is_empty() {
            matches.retain_mut(|m| {
                let Some((action, list_id)) = resolve_list_verdict(&m.text, bindings) else {
                    return true;
                };
                if action == "allow" {
                    // Drop — analyst-declared exception.
                    return false;
                }
                // Annotate for downstream consumers. metadata is
                // HashMap<String,String> — trivial inserts.
                m.metadata
                    .insert("list_action".to_string(), action.to_string());
                m.metadata.insert("list_matched".to_string(), list_id);
                true
            });
        }
    }

    // Phase 9: per-(cat, sub) unique-count threshold. When set and
    // the number of DISTINCT match texts for a tuple exceeds the
    // limit, every affected match is tagged — analyst still sees
    // them all; the router/SIEM decides treatment based on metadata.
    if let Some(thresholds) = config.max_unique_per_subcategory.as_ref() {
        if !thresholds.is_empty() {
            // Pre-compute distinct-text counts per (cat, sub). Small
            // scan footprint (usually <100 matches) — simple HashSet
            // of refs is fine.
            let mut distinct: HashMap<(String, String), HashSet<String>> = HashMap::new();
            for m in matches.iter() {
                let key = (m.category.clone(), m.sub_category.clone());
                distinct.entry(key).or_default().insert(m.text.clone());
            }
            // Now tag every match whose tuple exceeded the threshold.
            for m in matches.iter_mut() {
                let key = (m.category.clone(), m.sub_category.clone());
                let Some(limit) = thresholds.get(&key) else {
                    continue;
                };
                let Some(set) = distinct.get(&key) else {
                    continue;
                };
                let n = set.len();
                if n > *limit {
                    m.metadata.insert("unique_count".to_string(), n.to_string());
                    m.metadata
                        .insert("unique_count_limit".to_string(), limit.to_string());
                    m.metadata
                        .insert("unique_count_breach".to_string(), "true".to_string());
                    m.metadata.insert("action".to_string(), "block".to_string());
                }
            }
        }
    }

    // PatternOverrides: drop any match whose (category, sub_category)
    // is on the disabled list. Filter at the very end so every other
    // pipeline stage stays oblivious to overrides — overrides are a
    // policy layer, not a detection-engine concern. Trace events
    // recorded earlier still show what the scanner attempted, which
    // helps the admin console explain WHY a pattern didn't fire.
    if let Some(disabled) = config.disabled_patterns.as_ref() {
        if !disabled.is_empty() {
            matches.retain(|m| !disabled.contains(&(m.category.clone(), m.sub_category.clone())));
        }
    }

    Ok(matches)
}

// ---------------------------------------------------------------------------
// Inline entropy-based secret detection
// ---------------------------------------------------------------------------

/// Minimum token length to consider for entropy analysis.
const ENTROPY_MIN_TOKEN_LEN: usize = 16;

/// Maximum token length (longer tokens are likely not secrets).
const ENTROPY_MAX_TOKEN_LEN: usize = 256;

/// Shannon entropy threshold for flagging a token as a potential secret.
/// Base64/hex-encoded random data typically has entropy >= 4.5 bits/char.
const ENTROPY_THRESHOLD: f64 = 4.5;

/// Context keywords that indicate a high-entropy token is likely a secret.
const ENTROPY_CONTEXT_KEYWORDS: &[&str] = &[
    "secret",
    "key",
    "token",
    "password",
    "passwd",
    "pwd",
    "auth",
    "credential",
    "api_key",
    "apikey",
    "api-key",
    "access_key",
    "secret_key",
    "private_key",
    "signing_key",
    "encryption_key",
    "bearer",
    "authorization",
    "connection_string",
    "conn_str",
    "database_url",
    "aws_secret",
    "github_token",
    "slack_token",
    "jwt",
    "oauth",
    "oauth_token",
    "pat",
    "personal_access_token",
    "access_token",
    "refresh_token",
    "api_token",
    "private",
    "client_secret",
    "hmac",
    // French
    "mot de passe",
    "clé privée",
    "clé api",
    "jeton",
    "identifiant",
    "chaîne de connexion",
    // Spanish
    "contraseña",
    "contrasena",
    "clave privada",
    "clave api",
    "credencial",
    // German
    "passwort",
    "kennwort",
    "zugangsdaten",
    "anmeldedaten",
    "privater schlüssel",
    "api-schlüssel",
    // Italian
    "credenziali",
    "chiave privata",
    "chiave api",
    // Portuguese
    "senha",
    "chave privada",
    "chave api",
];

/// Assignment patterns that precede a value (key=VALUE, "key": "VALUE", etc.).
/// Matches if the text before a token looks like an assignment.
/// Handles: KEY=, "key":, export KEY=, let key =, const KEY:, var key =
static ASSIGNMENT_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"[A-Za-z_][A-Za-z0-9_]*\s*[:=]\s*["']?\s*$"#)
        .expect("assignment regex must compile")
});

/// Runs of characters that are NOT entropy-scan delimiters.
///
/// Used by `scan_high_entropy_tokens` to walk the input in one
/// `find_iter` pass and get each token's byte span directly, instead
/// of the previous `split(delimiters) + normalized[pos..].find(token)`
/// pattern which re-searched the shrinking text window on every
/// iteration. `\s` matches Unicode whitespace (same as the previous
/// char-based closure), and the explicit character class covers the
/// same literal delimiters the old code listed.
static ENTROPY_TOKEN_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"[^\s,;'"()\[\]{}=:]+"#).expect("entropy token regex must compile"));

/// Scan for high-entropy tokens using the configured gating mode.
fn scan_high_entropy_tokens(
    original_text: &str,
    normalized: &str,
    offset_map: &[crate::normalize::Offset],
    config: &ScanConfig,
) -> Vec<Match> {
    let mut results = Vec::new();

    // Snap a byte offset down/up to the nearest UTF-8 char boundary in
    // `normalized`. Entropy windows are computed by subtracting/adding a
    // fixed byte budget from a regex match offset, which can land inside
    // a multibyte sequence; slicing there would panic. `norm_start` /
    // `norm_end` themselves are always boundaries (regex match bounds).
    let floor_boundary = |mut b: usize| {
        while b > 0 && !normalized.is_char_boundary(b) {
            b -= 1;
        }
        b
    };
    let ceil_boundary = |mut b: usize| {
        while b < normalized.len() && !normalized.is_char_boundary(b) {
            b += 1;
        }
        b
    };

    // Walk non-delimiter runs in a single regex pass. The previous
    // implementation tokenized via `split(delimiters)` and then
    // re-searched `normalized[pos..]` for each token's position via
    // `.find(token)`. For most inputs that `.find` succeeds at offset
    // 0 (the split iterator already left the cursor there) but on
    // inputs with repeated delimiters it burned extra work per token
    // and had a pathological case called out in the perf audit. The
    // regex engine already has a Boyer-Moore-style literal prefilter
    // for delimiter scanning, and `find_iter` yields the (start, end)
    // byte span directly so we never need to recompute positions.
    for mat in ENTROPY_TOKEN_RE.find_iter(normalized) {
        let norm_start = mat.start();
        let norm_end = mat.end();
        let token = mat.as_str();

        // Filter by length
        if token.len() < ENTROPY_MIN_TOKEN_LEN || token.len() > ENTROPY_MAX_TOKEN_LEN {
            continue;
        }

        // Skip tokens that are all digits (likely IDs, not secrets)
        if token
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '.')
        {
            continue;
        }

        // Compute Shannon entropy per character
        let entropy = char_entropy(token);
        if entropy < ENTROPY_THRESHOLD {
            continue;
        }

        // Apply gating based on mode
        let (has_context, sub_category) = match config.entropy_scan {
            EntropyMode::Gated => {
                // Check if any context keyword appears within ~80 bytes.
                // Snap both ends to char boundaries so the slice is valid
                // on multibyte input, then lowercase just the window
                // (previously the whole normalized string was lowercased
                // up front and sliced with offsets from the un-lowercased
                // string — a boundary/length mismatch that could panic
                // when a char's lowercase form has a different byte length).
                let search_start = floor_boundary(norm_start.saturating_sub(80));
                let search_end = ceil_boundary((norm_end + 80).min(normalized.len()));
                let context_window = normalized[search_start..search_end].to_lowercase();
                let found = ENTROPY_CONTEXT_KEYWORDS
                    .iter()
                    .any(|kw| context_window.contains(kw));
                if !found {
                    continue;
                }
                (true, "Potential Secret (Context)")
            }
            EntropyMode::Assignment => {
                // All-lowercase tokens (base36 IDs, URL slugs, content hashes)
                // routinely exceed 4.5 bits/char but are not secrets. The
                // assignment context gate has no keyword check to filter them,
                // so restore the guard here where the false-positive risk is
                // highest. Uppercase or digit presence is the distinguishing
                // trait of real credential strings.
                if token
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '-' || c == '_')
                {
                    continue;
                }
                // Check if preceded by an assignment pattern (key=, "key":,
                // export KEY=). Snap the window start to a char boundary —
                // `norm_start - 60` can land inside a multibyte sequence and
                // slicing there would panic on non-ASCII input.
                let prefix_start = floor_boundary(norm_start.saturating_sub(60));
                let prefix = &normalized[prefix_start..norm_start];
                if !ASSIGNMENT_RE.is_match(prefix) {
                    continue;
                }
                (true, "Potential Secret (Assignment)")
            }
            EntropyMode::All => (false, "Potential Secret"),
            EntropyMode::Off => unreachable!(),
        };

        // Check minimum confidence
        let confidence = entropy_to_confidence(entropy);
        if confidence < config.min_confidence {
            continue;
        }

        // Map normalized byte positions back to original byte positions.
        // Use `offset_map[norm_end]` (the start of the byte after the
        // match) rather than the old `offset_map[norm_end - 1] + 1`, which
        // corrupted spans whenever the original byte at that position was
        // part of a multibyte UTF-8 sequence — the same fix already applied
        // to the primary regex path above.
        let (orig_start, orig_end) = if !offset_map.is_empty() {
            let os = if norm_start < offset_map.len() {
                offset_map[norm_start] as usize
            } else {
                original_text.len()
            };
            let oe = if norm_end < offset_map.len() {
                offset_map[norm_end] as usize
            } else {
                original_text.len()
            };
            (os, oe)
        } else {
            (norm_start, norm_end)
        };

        let matched_text = if orig_start < original_text.len()
            && orig_end <= original_text.len()
            && original_text.is_char_boundary(orig_start)
            && original_text.is_char_boundary(orig_end)
        {
            &original_text[orig_start..orig_end]
        } else {
            token
        };

        results.push(Match::new(
            matched_text.to_string(),
            "High Entropy".to_string(),
            sub_category.to_string(),
            has_context,
            confidence,
            (orig_start, orig_end),
            false,
        ));
    }

    results
}

/// Compute Shannon entropy per character of a string (bits per char).
///
/// Fast path: ASCII tokens use a fixed-size `[u32; 128]` stack
/// histogram, which is what practically every entropy candidate
/// actually is — API keys, session tokens, access secrets, JWTs,
/// bearer tokens, etc. all come from ASCII-only alphabets. This
/// replaces a `HashMap<char, u64>` which was heap-allocated per
/// token in the entropy scan loop; on a typical config-file-
/// shaped document the loop runs dozens of times per scan, so
/// the allocations add up.
///
/// Non-ASCII tokens fall back to the previous `HashMap` path so
/// arbitrary Unicode content is still handled correctly.
/// Compute the per-character Shannon entropy of a string in bits.
///
/// For uniform random alphanumeric strings this approaches `log2(64) ≈ 5.95`;
/// natural English prose averages ~2.6; structured data like UUIDs/SHA hashes
/// sit around 4.0; obvious placeholder strings (`xxxxxxxx`, `your_api_key`)
/// fall in the 0.0-3.5 range.
///
/// Exposed as `pub` so the secret-value validators in `validation.rs` can
/// reuse the same calculation that the high-entropy token scanner uses,
/// keeping the entropy semantics identical between the two paths.
pub fn char_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }

    if s.is_ascii() {
        let mut freq = [0u32; 128];
        for &b in s.as_bytes() {
            freq[b as usize] += 1;
        }
        let len = s.len() as f64;
        let mut entropy = 0.0;
        for &count in &freq {
            if count > 0 {
                let p = count as f64 / len;
                entropy -= p * p.log2();
            }
        }
        return entropy;
    }

    // Non-ASCII fallback: heap-allocated HashMap keyed by `char`.
    let mut freq = std::collections::HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_insert(0u64) += 1;
    }
    let len = s.chars().count() as f64;
    let mut entropy = 0.0;
    for &count in freq.values() {
        let p = count as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}

/// Convert entropy score to a confidence value (0.0-1.0).
fn entropy_to_confidence(entropy: f64) -> f64 {
    // Map entropy 4.5-6.0 to confidence 0.40-0.90
    let clamped = entropy.clamp(4.5, 6.0);
    0.40 + (clamped - 4.5) / (6.0 - 4.5) * 0.50
}

#[cfg(test)]
mod tests {
    use super::{scan_text_inspected, scan_text_with_config, ScanConfig};
    use crate::inspection::Unread;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn inspected_scan_is_complete_when_nothing_was_capped() {
        let out =
            scan_text_inspected("credit card 4532015112830366", &ScanConfig::default()).unwrap();
        assert!(out.inspection.is_complete());
        assert!(!out.matches.is_empty());
    }

    #[test]
    fn inspected_scan_reports_match_cap() {
        let text = "card 4532015112830366, card 4916338506082832, card 4485275742308327";
        let config = ScanConfig::default().with_max_matches(1);
        let out = scan_text_inspected(text, &config).unwrap();
        assert_eq!(out.matches.len(), 1);
        assert!(!out.inspection.is_complete());
        assert_eq!(out.inspection.unread_reasons(), &[Unread::MatchCapReached]);
    }

    #[test]
    fn inspected_scan_also_sets_a_sink_the_caller_installed() {
        let text = "card 4532015112830366, card 4916338506082832";
        let flag = Arc::new(AtomicBool::new(false));
        let mut config = ScanConfig::default().with_max_matches(1);
        config.truncated = Some(Arc::clone(&flag));
        let out = scan_text_inspected(text, &config).unwrap();
        assert!(!out.inspection.is_complete());
        assert!(flag.load(Ordering::Relaxed));
    }

    #[test]
    fn plain_scan_still_honours_the_callers_sink() {
        let text = "card 4532015112830366, card 4916338506082832";
        let flag = Arc::new(AtomicBool::new(false));
        let mut config = ScanConfig::default().with_max_matches(1);
        config.truncated = Some(Arc::clone(&flag));
        let m = scan_text_with_config(text, &config).unwrap();
        assert_eq!(m.len(), 1);
        assert!(flag.load(Ordering::Relaxed));
    }
    /// Cost of the raw-text second pass, measured rather than assumed.
    #[test]
    #[ignore]
    fn measure_raw_pass_cost() {
        use std::time::Instant;
        let cfg = super::ScanConfig::default();

        // A document shaped like the ones that actually arrive: prose with a
        // few identifiers in it, long enough that normalization does work.
        let doc = format!(
            "{}\n\nAccount review for Q3.\nCustomer SSN 219-09-9999\n\
             Card on file 4111 1111 1111 1111\nContact: dana@example.com\n\
             Mailing zip code 20500-0003\n{}",
            "Quarterly planning notes and regional summary. ".repeat(40),
            "Further notes follow, with nothing sensitive in them. ".repeat(40)
        );

        // Warm the lazily-compiled pattern set so cold start is not measured.
        let _ = super::scan_text_with_config(&doc, &cfg).unwrap();

        const N: u32 = 300;
        let t = Instant::now();
        for _ in 0..N {
            let _ = super::scan_text_with_config(&doc, &cfg).unwrap();
        }
        let per = t.elapsed().as_secs_f64() * 1000.0 / f64::from(N);

        // How many patterns the second pass actually runs.
        let flagged = super::COMPILED.iter().filter(|c| c.needs_raw_pass).count();
        let (normalized, _) = crate::normalize::normalize_text(&doc);
        println!(
            "BENCH doc={} bytes  normalized_changed={}  flagged={}  {per:.3} ms/scan",
            doc.len(),
            normalized != doc,
            flagged
        );

        let ms = super::scan_text_with_config(&doc, &cfg).unwrap();
        println!(
            "BENCH findings={} [{}]",
            ms.len(),
            ms.iter()
                .map(|m| m.sub_category.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    /// The separator patterns the second pass exists for.
    ///
    /// Each of these mandates a character that normalization removes, so
    /// before the raw-text pass none of them could fire at all.
    #[test]
    fn patterns_requiring_a_separator_now_fire() {
        let cfg = super::ScanConfig {
            min_confidence: 0.0,
            ..Default::default()
        };
        for (text, want) in [
            ("mailing zip code 20500-0003", "US ZIP+4 Code"),
            ("postal code 150-0001 tokyo", "Japan Postal Code"),
            // ISO, so this is Date ISO — Date of Birth is MM-DD-YYYY.
            ("date of birth: 1985-04-12", "Date ISO"),
            // Date of Birth outranks Date US, which has the same shape and
            // the same keywords.
            ("date of birth: 04/12/1985", "Date of Birth"),
            ("CEP 01310-100 Sao Paulo", "Brazil CEP"),
            ("NDC code 0002-7597-01 on the label", "NDC Code"),
        ] {
            let ms = super::scan_text_with_config(text, &cfg).unwrap();
            assert!(
                ms.iter().any(|m| m.sub_category == want),
                "{want} did not fire on {text:?} — got {:?}",
                ms.iter()
                    .map(|m| m.sub_category.as_str())
                    .collect::<Vec<_>>()
            );
        }
    }

    /// Whitespace between two numbers is not padding inside one.
    ///
    /// Stage 5 joins digit runs across whitespace, so each of these used to
    /// normalize into a single over-long run and report nothing — or, for the
    /// CSV, only the row that survived the join.
    #[test]
    fn whitespace_separated_cards_are_each_found() {
        let cfg = super::ScanConfig::default();
        for (text, want) in [
            ("4532015112830366 5105105105105100", 2),
            ("4532015112830366\n5105105105105100\n378282246310005", 3),
            ("4532015112830366\t5105105105105100", 2),
            ("id,card\n1,4532015112830366\n2,5105105105105100", 2),
            ("4532015112830366 2026", 1),
            ("4532015112830366 4532015112830366", 2),
        ] {
            let ms = super::scan_text_with_config(text, &cfg).unwrap();
            let cards = ms
                .iter()
                .filter(|m| m.category == "Credit Card Numbers")
                .count();
            assert_eq!(cards, want, "{text:?} → {ms:?}");
        }
    }

    /// Padding inside a single card is still undone by stage 5.
    #[test]
    fn padded_card_is_still_joined() {
        let cfg = super::ScanConfig::default();
        for text in [
            "4 5 3 2 0 1 5 1 1 2 8 3 0 3 6 6",
            "4532 0151 1283 0366",
            "453201511283 0366",
        ] {
            let ms = super::scan_text_with_config(text, &cfg).unwrap();
            assert!(
                ms.iter().any(|m| m.category == "Credit Card Numbers"),
                "{text:?} → {ms:?}"
            );
        }
    }

    /// The second pass must not report a value twice.
    #[test]
    fn a_value_found_in_both_views_is_reported_once() {
        let cfg = super::ScanConfig::default();
        let ms = super::scan_text_with_config("primary card 4111-1111-1111-1111", &cfg).unwrap();
        let visas = ms.iter().filter(|m| m.sub_category == "Visa").count();
        assert_eq!(visas, 1, "expected one Visa, got {visas}: {ms:?}");
    }

    // ── context envelope ───────────────────────────────────────────────
    //
    // The failure these cover: context gating is proximity-based within one
    // scanned text, so splitting a document into parts silently disables the
    // 174 context-gated patterns for every part that does not itself carry a
    // keyword. An email body describing the attachment is in a different
    // part from the attachment.
    //
    // "US Bank Account Number" is the clearest case — the regex is bare
    // digits (\b\d{8,17}\b) with specificity 0.20 and context_required,
    // so behaviour is entirely determined by the gate.

    fn cfg_with_envelope(envelope: Option<&str>) -> super::ScanConfig {
        super::ScanConfig {
            context_envelope: envelope.map(str::to_string),
            ..Default::default()
        }
    }

    fn bank_hits(text: &str, cfg: &super::ScanConfig) -> Vec<crate::models::Match> {
        super::scan_text_with_config(text, cfg)
            .unwrap()
            .into_iter()
            .filter(|m| m.sub_category == "US Bank Account Number")
            .collect()
    }

    /// Baseline: bare digits with no keyword anywhere stay gated shut.
    #[test]
    fn envelope_absent_leaves_gated_pattern_closed() {
        let hits = bank_hits(
            "Reference 493028461037 for the batch.",
            &cfg_with_envelope(None),
        );
        assert!(
            hits.is_empty(),
            "a gated pattern must not fire with no context at all"
        );
    }

    /// The design-doc scenario: the describing text lives in another part.
    #[test]
    fn envelope_opens_gate_for_keyword_in_separate_part() {
        let attachment = "Reference 493028461037 for the batch.";
        let body = "Payroll bank account details are in the attached sheet.";

        assert!(
            bank_hits(attachment, &cfg_with_envelope(None)).is_empty(),
            "precondition: without the envelope this is a false negative"
        );

        let hits = bank_hits(attachment, &cfg_with_envelope(Some(body)));
        assert_eq!(
            hits.len(),
            1,
            "the covering body supplies the context the attachment lacks"
        );
    }

    /// An envelope with no relevant keyword must not open the gate — the
    /// envelope is evidence, not a bypass.
    #[test]
    fn irrelevant_envelope_does_not_open_gate() {
        let hits = bank_hits(
            "Reference 493028461037 for the batch.",
            &cfg_with_envelope(Some("Lunch menu and parking arrangements for Friday.")),
        );
        assert!(
            hits.is_empty(),
            "an envelope without a matching keyword must leave the gate shut"
        );
    }

    /// Envelope context is positionally unanchored, so it is weaker evidence
    /// and must score below a keyword sitting beside the match. Without this
    /// one mention of "bank account" in a body would promote every long digit
    /// string in every attachment to full confidence.
    #[test]
    fn envelope_context_scores_below_local_context() {
        let local = bank_hits(
            "Bank account 493028461037 for payroll.",
            &cfg_with_envelope(None),
        );
        assert_eq!(local.len(), 1, "keyword beside the match opens the gate");

        let envelope = bank_hits(
            "Reference 493028461037 for the batch.",
            &cfg_with_envelope(Some("Payroll bank account details attached.")),
        );
        assert_eq!(envelope.len(), 1);

        assert!(
            envelope[0].confidence < local[0].confidence,
            "envelope-only context ({}) must score below local context ({})",
            envelope[0].confidence,
            local[0].confidence
        );
    }

    /// A local keyword must never be downgraded just because an envelope was
    /// also supplied — local is checked first and wins.
    #[test]
    fn local_context_is_not_downgraded_by_presence_of_envelope() {
        let text = "Bank account 493028461037 for payroll.";
        let without = bank_hits(text, &cfg_with_envelope(None));
        let with = bank_hits(
            text,
            &cfg_with_envelope(Some("Payroll bank account details.")),
        );

        assert_eq!(without.len(), 1);
        assert_eq!(with.len(), 1);
        assert_eq!(
            with[0].confidence, without[0].confidence,
            "supplying an envelope must not change the score of a locally \
             contextualised match"
        );
    }

    /// Default config must behave exactly as before this feature existed.
    #[test]
    fn envelope_defaults_to_none() {
        assert!(super::ScanConfig::default().context_envelope.is_none());
    }

    use super::*;

    #[test]
    fn test_scan_empty() {
        assert!(scan_text("").is_err());
    }

    #[test]
    fn test_scan_clean_text() {
        let result = scan_text("Hello world, this is a test.").unwrap();
        // Clean text should have few or no matches
        assert!(result.len() < 5);
    }

    #[test]
    fn test_scan_email() {
        let result = scan_text("Contact us at test@example.com for info.").unwrap();
        assert!(result.iter().any(|m| m.sub_category == "Email Address"));
    }

    /// Regression: the entropy scanner sliced its context/assignment
    /// windows at fixed byte offsets that could land inside a multibyte
    /// UTF-8 sequence, panicking on non-ASCII input. All three entropy
    /// modes must complete without panicking when a high-entropy token
    /// is surrounded by multibyte characters.
    #[test]
    fn entropy_scan_multibyte_no_panic() {
        let high_entropy = "Xq7Zp2Rv9Lm4Nt8Bw3Yh6Jd1Fg5Sc0";
        let cases = [
            // Assignment mode: multibyte chars in the 60-byte prefix window.
            (
                EntropyMode::Assignment,
                format!("{} k={high_entropy}", "é".repeat(45)),
            ),
            // Gated mode: multibyte chars in the ±80-byte context window,
            // including 'İ' whose lowercase form is a different byte length.
            (
                EntropyMode::Gated,
                format!("{} secret {high_entropy}", "İ".repeat(80)),
            ),
            // All mode: multibyte on both sides of the token.
            (
                EntropyMode::All,
                format!("{}{high_entropy}{}", "ü".repeat(30), "ß".repeat(30)),
            ),
        ];
        for (mode, text) in cases {
            let config = ScanConfig {
                entropy_scan: mode,
                ..Default::default()
            };
            let r = scan_text_with_config(&text, &config);
            assert!(r.is_ok(), "{mode:?} panicked/errored on multibyte input");
            // Any emitted span must be a valid char boundary in the original.
            for m in r.unwrap() {
                assert!(
                    text.is_char_boundary(m.span.0) && text.is_char_boundary(m.span.1),
                    "{mode:?} produced a non-char-boundary span {:?}",
                    m.span
                );
            }
        }
    }

    #[test]
    fn specificity_override_lifts_confidence() {
        use crate::overrides::PatternOverride;

        // Baseline: scan without overrides, capture the email
        // finding's confidence value.
        let baseline = scan_text_with_config(
            "Contact us at test@example.com for info.",
            &ScanConfig::default(),
        )
        .unwrap();
        let email_baseline = baseline
            .iter()
            .find(|m| m.sub_category == "Email Address")
            .expect("email pattern should fire on baseline");

        // Bump specificity to 1.0 via override. With context already
        // matched ('Contact'), confidence formula clamps to 1.0 — but
        // it'll do so by hitting the cap from above rather than the
        // baseline boost. Pick a deliberately distinct value to make
        // the assertion meaningful: 0.05 (low). Confidence formula
        // becomes 0.05 + 0.20 = 0.25, which is below the baseline
        // (0.95 + 0.20 -> 1.0). If override is honoured, conf drops.
        let mut overrides = HashMap::new();
        overrides.insert(
            (
                email_baseline.category.clone(),
                email_baseline.sub_category.clone(),
            ),
            PatternOverride {
                specificity: Some(0.05),
                ..Default::default()
            },
        );
        let cfg = ScanConfig {
            pattern_field_overrides: Some(Arc::new(overrides)),
            ..Default::default()
        };
        let overridden =
            scan_text_with_config("Contact us at test@example.com for info.", &cfg).unwrap();
        let email_overridden = overridden
            .iter()
            .find(|m| m.sub_category == "Email Address")
            .expect("email pattern should still fire");
        assert!(
            email_overridden.confidence < email_baseline.confidence,
            "specificity override (0.05) should drop confidence below baseline (was {}, now {})",
            email_baseline.confidence,
            email_overridden.confidence
        );
        assert!(
            email_overridden.confidence < 0.30,
            "expected ~0.25 (0.05 + 0.20 context boost), got {}",
            email_overridden.confidence
        );
    }

    #[test]
    fn context_required_override_drops_match_when_no_keyword() {
        use crate::overrides::PatternOverride;

        // Plain text with NO context keyword nearby — the pattern fires
        // on the baseline because Email Address is not context-gated by
        // default.
        let baseline = scan_text_with_config(
            "Just an address: solo@example.com appears here",
            &ScanConfig::default(),
        )
        .unwrap();
        assert!(
            baseline.iter().any(|m| m.sub_category == "Email Address"),
            "baseline should emit the email"
        );

        // Force context_required=true via override. The text has no
        // typical email context keyword (no 'email', 'contact', 'reach'…)
        // so the gate now drops the candidate.
        let mut overrides = HashMap::new();
        overrides.insert(
            (
                "Contact Information".to_string(),
                "Email Address".to_string(),
            ),
            PatternOverride {
                context_required: Some(true),
                ..Default::default()
            },
        );
        let cfg = ScanConfig {
            pattern_field_overrides: Some(Arc::new(overrides)),
            ..Default::default()
        };
        let gated =
            scan_text_with_config("Just an address: solo@example.com appears here", &cfg).unwrap();
        assert!(
            !gated.iter().any(|m| m.sub_category == "Email Address"),
            "context_required override should suppress emit when no keyword is in range"
        );
    }

    #[test]
    fn pattern_regex_override_swaps_static_regex() {
        use crate::overrides::PatternOverrides;

        // Baseline: scan finds the email candidate via the static
        // Email Address regex.
        let baseline =
            scan_text_with_config("Reach me at j@x.io anytime.", &ScanConfig::default()).unwrap();
        let baseline_email = baseline.iter().find(|m| m.sub_category == "Email Address");
        assert!(baseline_email.is_some(), "static email pattern fires");
        let baseline_cat = baseline_email.unwrap().category.clone();

        // Override the Email Address regex with one that requires
        // ≥3 chars in the local part. 'j@x.io' should no longer match.
        let json = format!(
            r#"{{
                "version":0,
                "pattern_overrides":{{
                    "{cat}/Email Address":{{"regex":"\\b[\\w.+-]{{3,}}@[\\w.-]+\\.[A-Za-z]{{2,}}\\b"}}
                }}
            }}"#,
            cat = baseline_cat
        );
        let overrides = PatternOverrides::from_bytes(json.as_bytes()).unwrap();
        let regex_overrides = Arc::new(overrides.compile_pattern_regex_overrides());
        assert_eq!(regex_overrides.len(), 1);

        let cfg = ScanConfig {
            pattern_regex_overrides: Some(regex_overrides),
            ..Default::default()
        };
        let overridden = scan_text_with_config("Reach me at j@x.io anytime.", &cfg).unwrap();
        let leftovers: Vec<&Match> = overridden
            .iter()
            .filter(|m| m.sub_category == "Email Address")
            .collect();
        assert!(
            leftovers.is_empty(),
            "override regex (≥3-char local) should suppress 'j@x.io', got {} leftover: {:?}",
            leftovers.len(),
            leftovers
                .iter()
                .map(|m| (m.category.clone(), m.text.clone()))
                .collect::<Vec<_>>()
        );

        // The same override against an address with a long enough
        // local part should still fire.
        let still_fires = scan_text_with_config("Reach me at jane@x.io anytime.", &cfg).unwrap();
        assert!(
            still_fires
                .iter()
                .any(|m| m.sub_category == "Email Address"),
            "override regex should still match 'jane@x.io'"
        );
    }

    #[test]
    fn custom_category_pattern_fires_at_runtime() {
        use crate::overrides::PatternOverrides;

        let json = r#"{
            "version":0,
            "custom_categories":[{
                "name":"MYORG_SECRETS",
                "group":"SECRET",
                "patterns":[{
                    "sub_category":"emp.id.v1",
                    "regex":"\\bEMP-\\d{6}\\b",
                    "specificity":0.85,
                    "case_insensitive":true,
                    "context_required":false,
                    "context_keywords":[],
                    "proximity_chars":50
                }]
            }]
        }"#;
        let overrides = PatternOverrides::from_bytes(json.as_bytes()).unwrap();
        let runtime = Arc::new(overrides.compile_runtime_patterns());
        assert_eq!(runtime.len(), 1);

        let cfg = ScanConfig {
            runtime_patterns: Some(runtime),
            ..Default::default()
        };
        let result = scan_text_with_config(
            "Reach out to EMP-123456 for access · plus stale emp-654321 record.",
            &cfg,
        )
        .unwrap();

        let custom: Vec<&Match> = result
            .iter()
            .filter(|m| m.category == "MYORG_SECRETS")
            .collect();
        assert_eq!(
            custom.len(),
            2,
            "both EMP- ids should fire (case-insensitive)"
        );
        assert!(custom.iter().any(|m| m.text == "EMP-123456"));
        assert!(custom.iter().any(|m| m.text == "emp-654321"));
        // Specificity 0.85, no context → confidence is 0.85 unchanged
        assert!((custom[0].confidence - 0.85).abs() < 0.001);
    }

    #[test]
    fn custom_pattern_context_required_drops_without_keyword() {
        use crate::overrides::PatternOverrides;

        let json = r#"{
            "version":0,
            "custom_categories":[{
                "name":"MYORG_SECRETS",
                "group":"SECRET",
                "patterns":[{
                    "sub_category":"emp.id.v1",
                    "regex":"\\bEMP-\\d{6}\\b",
                    "specificity":0.85,
                    "case_insensitive":true,
                    "context_required":true,
                    "context_keywords":["employee","staff"],
                    "proximity_chars":40
                }]
            }]
        }"#;
        let overrides = PatternOverrides::from_bytes(json.as_bytes()).unwrap();
        let runtime = Arc::new(overrides.compile_runtime_patterns());
        let cfg = ScanConfig {
            runtime_patterns: Some(runtime),
            ..Default::default()
        };

        // No keyword in window — drop.
        let plain = scan_text_with_config("Random ID EMP-123456 in the wild", &cfg).unwrap();
        assert!(
            !plain.iter().any(|m| m.category == "MYORG_SECRETS"),
            "context_required should drop the match when no keyword is in range"
        );

        // Keyword in window — emit.
        let with_ctx =
            scan_text_with_config("Employee EMP-123456 last seen Tuesday", &cfg).unwrap();
        let hits: Vec<&Match> = with_ctx
            .iter()
            .filter(|m| m.category == "MYORG_SECRETS")
            .collect();
        assert_eq!(hits.len(), 1);
        assert!(hits[0].has_context);
    }

    #[test]
    fn unique_threshold_tags_breaches_with_block_metadata() {
        // 3 distinct emails for Contact Information / Email Address;
        // threshold = 2 → all 3 matches get unique_count_breach=true
        // + action=block in metadata. None are dropped.
        let mut t: HashMap<(String, String), usize> = HashMap::new();
        t.insert(
            (
                "Contact Information".to_string(),
                "Email Address".to_string(),
            ),
            2,
        );
        let cfg = ScanConfig {
            max_unique_per_subcategory: Some(Arc::new(t)),
            ..Default::default()
        };
        let text = "alice@x.io bob@x.io charlie@x.io — three distinct addresses";
        let res = scan_text_with_config(text, &cfg).unwrap();
        let emails: Vec<&Match> = res
            .iter()
            .filter(|m| m.sub_category == "Email Address")
            .collect();
        assert_eq!(emails.len(), 3, "all three emails survive the scan");
        for m in &emails {
            assert_eq!(m.metadata.get("unique_count"), Some(&"3".to_string()));
            assert_eq!(m.metadata.get("unique_count_limit"), Some(&"2".to_string()));
            assert_eq!(
                m.metadata.get("unique_count_breach"),
                Some(&"true".to_string())
            );
            assert_eq!(m.metadata.get("action"), Some(&"block".to_string()));
        }
    }

    #[test]
    fn unique_threshold_under_limit_leaves_matches_alone() {
        // Two emails under a threshold of 2 → no metadata changes.
        // Strict > comparison means the boundary case (count == limit)
        // is a pass.
        let mut t: HashMap<(String, String), usize> = HashMap::new();
        t.insert(
            (
                "Contact Information".to_string(),
                "Email Address".to_string(),
            ),
            2,
        );
        let cfg = ScanConfig {
            max_unique_per_subcategory: Some(Arc::new(t)),
            ..Default::default()
        };
        let res = scan_text_with_config("alice@x.io bob@x.io", &cfg).unwrap();
        for m in res.iter().filter(|m| m.sub_category == "Email Address") {
            assert!(m.metadata.get("unique_count_breach").is_none());
            assert!(m.metadata.get("action").is_none());
        }
    }

    #[test]
    fn unique_threshold_duplicates_dont_count() {
        // Same email repeated 5 times → distinct count is 1.
        let mut t: HashMap<(String, String), usize> = HashMap::new();
        t.insert(
            (
                "Contact Information".to_string(),
                "Email Address".to_string(),
            ),
            2,
        );
        let cfg = ScanConfig {
            max_unique_per_subcategory: Some(Arc::new(t)),
            deduplicate: false, // keep dupes in output
            ..Default::default()
        };
        let text = "alice@x.io alice@x.io alice@x.io";
        let res = scan_text_with_config(text, &cfg).unwrap();
        for m in res.iter().filter(|m| m.sub_category == "Email Address") {
            assert!(
                m.metadata.get("unique_count_breach").is_none(),
                "duplicates of the same text shouldn't breach a distinct-count threshold"
            );
        }
    }

    #[test]
    fn list_binding_allow_drops_the_finding() {
        use crate::overrides::{CompiledList, ListKind, MatchList};

        let allow_list = MatchList {
            id: "ml_partners".into(),
            name: "Partners".into(),
            kind: ListKind::Domain,
            entries: vec!["example.com".into()],
            ..Default::default()
        };
        let compiled = CompiledList::from_list(&allow_list);
        let bindings = Arc::new(vec![("allow".to_string(), compiled)]);
        let cfg = ScanConfig {
            list_bindings: Some(bindings),
            ..Default::default()
        };
        // Email with a partner domain → scanner emits the candidate,
        // list binding matches on the finding's text (full email),
        // allow verdict → drop.
        let res = scan_text_with_config("Contact test@example.com for info", &cfg).unwrap();
        assert!(
            !res.iter().any(|m| m.sub_category == "Email Address"),
            "allow-listed partner-domain email should be dropped"
        );
    }

    #[test]
    fn list_binding_block_tags_metadata() {
        use crate::overrides::{CompiledList, ListKind, MatchList};

        let block_list = MatchList {
            id: "ml_bad".into(),
            name: "Bad actors".into(),
            kind: ListKind::Email,
            entries: vec!["bad@example.com".into()],
            ..Default::default()
        };
        let compiled = CompiledList::from_list(&block_list);
        let bindings = Arc::new(vec![("block".to_string(), compiled)]);
        let cfg = ScanConfig {
            list_bindings: Some(bindings),
            ..Default::default()
        };
        let res = scan_text_with_config("Email: bad@example.com", &cfg).unwrap();
        let email = res
            .iter()
            .find(|m| m.sub_category == "Email Address")
            .expect("email fires");
        assert_eq!(
            email.metadata.get("list_action"),
            Some(&"block".to_string())
        );
        assert_eq!(
            email.metadata.get("list_matched"),
            Some(&"ml_bad".to_string())
        );
    }

    #[test]
    fn list_binding_precedence_block_beats_allow() {
        use crate::overrides::{CompiledList, ListKind, MatchList};

        let allow_list = CompiledList::from_list(&MatchList {
            id: "ml_partners".into(),
            kind: ListKind::Domain,
            entries: vec!["example.com".into()],
            ..Default::default()
        });
        let block_list = CompiledList::from_list(&MatchList {
            id: "ml_leaked".into(),
            kind: ListKind::Email,
            entries: vec!["known@example.com".into()],
            ..Default::default()
        });
        let bindings = Arc::new(vec![
            ("allow".to_string(), allow_list),
            ("block".to_string(), block_list),
        ]);
        let cfg = ScanConfig {
            list_bindings: Some(bindings),
            ..Default::default()
        };
        // Email matches BOTH lists. Precedence says block wins.
        let res = scan_text_with_config("contact known@example.com", &cfg).unwrap();
        let email = res
            .iter()
            .find(|m| m.sub_category == "Email Address")
            .expect("email survives despite allow match because block wins");
        assert_eq!(
            email.metadata.get("list_action"),
            Some(&"block".to_string())
        );
    }

    #[test]
    fn disabled_pattern_is_filtered_out() {
        // Pick the (category, sub_category) tuple that the email scan
        // emits, then prove a config carrying that tuple in
        // disabled_patterns suppresses it.
        let baseline = scan_text_with_config(
            "Contact us at test@example.com for info.",
            &ScanConfig::default(),
        )
        .unwrap();
        let email = baseline
            .iter()
            .find(|m| m.sub_category == "Email Address")
            .expect("email pattern should fire on baseline");

        let mut disabled = HashSet::new();
        disabled.insert((email.category.clone(), email.sub_category.clone()));
        let cfg = ScanConfig {
            disabled_patterns: Some(Arc::new(disabled)),
            ..Default::default()
        };
        let filtered =
            scan_text_with_config("Contact us at test@example.com for info.", &cfg).unwrap();
        assert!(
            !filtered.iter().any(|m| m.sub_category == "Email Address"),
            "disabled email pattern should not appear in results"
        );
    }

    #[test]
    fn test_offset_map_multibyte_span_is_valid() {
        // Regression: the original code used `offset_map[norm_end - 1] + 1`
        // for the span end, which lands in the middle of a multi-byte UTF-8
        // sequence when the character before the match is multi-byte. When
        // that happened, the char-boundary safety fallback kicked in and the
        // scanner silently returned `matched_text` (from the normalized buffer)
        // instead of a proper slice of the original text. With the fix, every
        // match on an input containing multi-byte chars should still have a
        // span that is a valid UTF-8 substring of the original.
        let inputs = [
            // Emoji immediately before the sensitive value
            "📧 test@example.com please",
            // CJK characters embedded around the match
            "お問い合わせ: test@example.com まで",
            // Zero-width char between words
            "contact\u{200B}test@example.com now",
        ];
        for input in inputs {
            let matches = scan_text(input).unwrap();
            assert!(
                matches.iter().any(|m| m.sub_category == "Email Address"),
                "expected email match in {input:?}"
            );
            for m in &matches {
                let (s, e) = m.span;
                assert!(s <= e && e <= input.len(), "span out of bounds: {s}..{e}");
                assert!(
                    input.is_char_boundary(s) && input.is_char_boundary(e),
                    "span [{s}, {e}) not on char boundaries in {input:?}"
                );
                // The slice at the span must be valid UTF-8 (guaranteed by
                // the char-boundary check above) and must equal m.text for
                // the non-evasion case.
                let _ = &input[s..e];
            }
        }
    }

    #[test]
    fn test_scan_credit_card() {
        // Valid Visa number (passes Luhn)
        let result = scan_text("Card: 4532015112830366").unwrap();
        assert!(result.iter().any(|m| m.sub_category == "Visa"));
    }

    #[test]
    fn test_scan_jcb_bare() {
        // JCB number without context — was previously corrupted by the hex
        // decoder treating the 16-digit string as hex bytes (fix: validate_decoded
        // now requires strictly > 50% printable output to reject control-char results).
        let result = scan_text("3530111333300000").unwrap();
        assert!(
            result.iter().any(|m| m.sub_category == "JCB"),
            "Expected JCB detection"
        );
    }

    #[test]
    fn test_scan_with_categories() {
        let config = ScanConfig {
            categories: Some(["Contact Information".to_string()].into_iter().collect()),
            ..Default::default()
        };
        let result =
            scan_text_with_config("Email: test@example.com SSN: 123-45-6789", &config).unwrap();
        assert!(result.iter().all(|m| m.category == "Contact Information"));
    }

    #[test]
    fn test_char_entropy_uniform() {
        // "aaaa" has zero entropy
        assert!(char_entropy("aaaaaaaaaaaaaaaa") < 0.01);
    }

    #[test]
    fn test_char_entropy_high() {
        // Random-looking hex string should have high entropy
        assert!(char_entropy("a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6") > 3.5);
    }

    #[test]
    fn test_entropy_to_confidence_range() {
        assert!(entropy_to_confidence(4.5) >= 0.39);
        assert!(entropy_to_confidence(6.0) >= 0.89);
        assert!(entropy_to_confidence(3.0) >= 0.39); // clamped
    }

    #[test]
    fn test_entropy_all_detects_random_secret() {
        let config = ScanConfig {
            entropy_scan: EntropyMode::All,
            min_confidence: 0.0,
            ..Default::default()
        };
        // This random string doesn't match any regex pattern
        let text = "value is xK9mPqR3vL7nW2jF8hYcT5bA0dGiEuOs here";
        let result = scan_text_with_config(text, &config).unwrap();
        assert!(
            result.iter().any(|m| m.category == "High Entropy"),
            "Entropy All mode should detect random-looking token: {:?}",
            result
                .iter()
                .map(|m| (&m.category, &m.sub_category))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_entropy_gated_requires_keyword() {
        // With keyword "secret" nearby — should fire
        let config = ScanConfig {
            entropy_scan: EntropyMode::Gated,
            min_confidence: 0.0,
            ..Default::default()
        };
        let text = "my secret key is xK9mPqR3vL7nW2jF8hYcT5bA0dGiEuOs here";
        let result = scan_text_with_config(text, &config).unwrap();
        assert!(
            result.iter().any(|m| m.category == "High Entropy"),
            "Gated entropy should fire when 'secret' keyword is nearby"
        );

        // Without keyword — should NOT fire
        let text_no_ctx = "the value is xK9mPqR3vL7nW2jF8hYcT5bA0dGiEuOs stored here";
        let result2 = scan_text_with_config(text_no_ctx, &config).unwrap();
        assert!(
            !result2.iter().any(|m| m.category == "High Entropy"),
            "Gated entropy should NOT fire without context keyword"
        );
    }

    #[test]
    fn test_entropy_assignment_requires_pattern() {
        let config = ScanConfig {
            entropy_scan: EntropyMode::Assignment,
            min_confidence: 0.0,
            ..Default::default()
        };
        // With assignment pattern — should fire (token after = is high entropy)
        let text = "CUSTOM_KEY=xK9mPqR3vL7nW2jF8hYcT5bA0dGiEuOs end";
        let result = scan_text_with_config(text, &config).unwrap();
        assert!(
            result
                .iter()
                .any(|m| m.category == "High Entropy" && m.sub_category.contains("Assignment")),
            "Assignment mode should fire on KEY=VALUE pattern: {:?}",
            result
                .iter()
                .map(|m| (&m.category, &m.sub_category))
                .collect::<Vec<_>>()
        );

        // Without assignment — should NOT fire
        let text_no_assign = "random text xK9mPqR3vL7nW2jF8hYcT5bA0dGiEuOs embedded";
        let result2 = scan_text_with_config(text_no_assign, &config).unwrap();
        assert!(
            !result2.iter().any(|m| m.category == "High Entropy"),
            "Assignment mode should NOT fire without assignment pattern"
        );
    }

    #[test]
    fn test_entropy_ignores_normal_text() {
        let config = ScanConfig {
            entropy_scan: EntropyMode::All,
            min_confidence: 0.0,
            ..Default::default()
        };
        let text = "The quick brown fox jumps over the lazy dog near the river";
        let result = scan_text_with_config(text, &config).unwrap();
        assert!(
            !result.iter().any(|m| m.category == "High Entropy"),
            "Normal English text should NOT trigger entropy detection"
        );
    }

    #[test]
    fn test_entropy_off_by_default() {
        let config = ScanConfig::default();
        assert_eq!(config.entropy_scan, EntropyMode::Off);
        let text = "secret=xK9mPqR3vL7nW2jF8hYcT5bA0dGiEuOs";
        let result = scan_text_with_config(text, &config).unwrap();
        assert!(
            !result.iter().any(|m| m.category == "High Entropy"),
            "Entropy should not fire when disabled"
        );
    }

    /// `US Phone Number` must report the number, not the separator in
    /// front of it.
    ///
    /// The pattern asserts "not glued to a preceding digit" by
    /// *consuming* a non-digit, because the `regex` crate has no
    /// lookbehind. That character used to land inside the reported span
    /// and inside `Match::text`, so `Phone: 613-859-6932` came back as
    /// `": 613-859-6932"` — and `redacted_text()`/`masked_text()`, which
    /// both work off that text, covered a character that was never part
    /// of the value. Capture group 1 is now what gets reported.
    ///
    /// Measured on 3,000 samples of the Canadian public-contact corpus,
    /// this was 2,310 findings out of 2,310 with an over-wide span.
    #[test]
    fn test_us_phone_span_excludes_leading_separator() {
        // Avoid the 555 exchange throughout: `is_plausible_phone`
        // rejects it as the reserved fictional range, so a 555 number
        // would never reach the span assertion at all.
        let cases = [
            ("Phone: 613-859-6932", "613-859-6932"),
            ("Tel 416-237-0199 x2", "416-237-0199"),
            ("call 604.681.0148 now", "604.681.0148"),
            ("613-859-6932 leads the line", "613-859-6932"),
            ("Direct +1-514-398-6400 ext 2", "+1-514-398-6400"),
        ];

        for (text, want) in cases {
            let result = scan_text(text).unwrap();
            let m = result
                .iter()
                .find(|m| m.sub_category == "US Phone Number")
                .unwrap_or_else(|| panic!("no US Phone Number match in {text:?}"));

            assert_eq!(m.text, want, "reported text for {text:?}");
            assert_eq!(
                &text[m.span.0..m.span.1],
                want,
                "span {:?} must slice exactly the number in {text:?}",
                m.span
            );
        }
    }

    /// A country-specific phone pattern outranks the generic E.164
    /// shape when both cover the same span.
    ///
    /// Both patterns match `+14155551234` identically once the phone
    /// span no longer over-captures, so every dedup tiebreaker ties and
    /// the winner is decided by base specificity alone. E.164 sits at
    /// 0.35 for exactly this reason; see the note beside it in
    /// `models.rs`. Before the span fix this was held up by dedup's
    /// "prefer the longer match" rule acting on an over-wide span.
    #[test]
    fn test_country_phone_beats_generic_e164_on_same_span() {
        let result = scan_text("Phone: +14155551234").unwrap();
        let subs: Vec<&str> = result.iter().map(|m| m.sub_category.as_str()).collect();

        assert!(
            subs.contains(&"US Phone Number"),
            "expected US Phone Number to survive dedup, got {subs:?}"
        );
        assert!(
            !subs.contains(&"E.164 Phone Number"),
            "generic E.164 should be deduped away, got {subs:?}"
        );
    }
}
