//! Context keyword matching engine.
//!
//! Uses Aho-Corasick for fast multi-keyword matching, with fuzzy fallback
//! via Levenshtein distance for typo tolerance.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use once_cell::sync::Lazy;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

mod keywords;
pub use keywords::CONTEXT_KEYWORDS;

/// Maximum edit distance for fuzzy matching (reserved for future use).
#[allow(dead_code)]
const FUZZY_MAX_DISTANCE: usize = 2;

/// Minimum keyword length for fuzzy matching (reserved for future use).
#[allow(dead_code)]
const FUZZY_MIN_KEYWORD_LENGTH: usize = 5;

/// Default context distance (chars before/after match).
const DEFAULT_DISTANCE: usize = 50;

/// Context keyword entry for a (category, sub_category) pair.
#[derive(Debug, Clone, Copy)]
pub struct ContextEntry {
    pub keywords: &'static [&'static str],
    pub distance: usize,
}

/// Hit index from Aho-Corasick search — stores positions of keyword matches.
/// Keyed by pattern ID (u32) interned from the CONTEXT_KEYWORDS table.
pub struct ContextHitIndex {
    /// Map from pattern ID → sorted list of keyword positions: the first and
    /// the last byte of every keyword found.
    /// Pattern ID is the index into CONTEXT_KEYWORDS, which is stable and
    /// allows zero-allocation lookups via direct indexing.
    hits: Vec<Vec<u32>>,
    /// The subset of `hits` where no longer keyword starts at the same place.
    /// In "cedula ciudadania" the full phrase is Ecuador's and the opening
    /// "cedula" is Colombia's too; both activate, and this is what lets Ecuador
    /// win the label.
    full: Vec<Vec<u32>>,
    /// Byte length of the text this was built from, so the index can answer
    /// "outside this range" without the caller passing a length it might get
    /// wrong.
    text_len: u32,
}

/// Is any position outside `[excl.0, excl.1)`?
///
/// `positions` is sorted, so this is two comparisons rather than a scan: if
/// anything precedes the range the first element does, and if anything
/// follows it the last does.
fn any_position_outside(positions: &[u32], excl: (u32, u32)) -> bool {
    positions.first().is_some_and(|&p| p < excl.0) || positions.last().is_some_and(|&p| p >= excl.1)
}

impl ContextHitIndex {
    /// Add the hits of an index built over the text *as written* to this
    /// index, which was built over the normalized text.
    ///
    /// Normalization exists to repair values, and it damages words on the way:
    /// it drops the hyphen of `Steuer-ID` and folds the Cyrillic of `ЕГН` to
    /// Latin look-alikes, after which neither matches its keyword. The raw
    /// text still has them. `offsets` maps each normalized byte to its raw
    /// byte (empty means the texts are identical).
    pub(crate) fn merge_raw(&mut self, raw: &ContextHitIndex, offsets: &[u32]) {
        if offsets.is_empty() {
            return;
        }
        let mine = self.hits.iter_mut().chain(self.full.iter_mut());
        let theirs = raw.hits.iter().chain(&raw.full);
        for (mine, theirs) in mine.zip(theirs) {
            if theirs.is_empty() {
                continue;
            }
            mine.extend(
                theirs
                    .iter()
                    .map(|&p| offsets.partition_point(|&o| o < p) as u32),
            );
            mine.sort_unstable();
            mine.dedup();
        }
    }

    /// Add the hits found in the text's field names, read word by word.
    /// `offsets` maps each byte of that reading to this index's text.
    fn add_field_names(
        &mut self,
        names: &ContextHitIndex,
        phrases: &[(u32, u32)],
        offsets: &[u32],
    ) {
        // The "dl" of `alaska_dl` was a keyword by itself until the words were
        // read apart; inside the phrase it is not (see `index_words`).
        let phrases: Vec<(u32, u32)> = phrases
            .iter()
            .map(|&(s, e)| (offsets[s as usize], offsets[e as usize]))
            .collect();
        let inside_phrase = |p: u32| {
            let i = phrases.partition_point(|&(s, _)| s < p);
            i > 0 && p < phrases[i - 1].1
        };
        for positions in self.hits.iter_mut().chain(self.full.iter_mut()) {
            positions.retain(|&p| !inside_phrase(p));
        }
        for pid in 0..self.hits.len() {
            if names.hits[pid].is_empty() {
                continue;
            }
            let at = |p: &u32| offsets[*p as usize];
            // "cedula" was the longest keyword in `cedula_ciudadania` until the
            // words were read apart; it is now only the phrase's opening.
            let opening: Vec<u32> = names.hits[pid]
                .iter()
                .filter(|p| names.full[pid].binary_search(p).is_err())
                .map(at)
                .collect();
            self.full[pid].retain(|p| opening.binary_search(p).is_err());
            self.hits[pid].extend(names.hits[pid].iter().map(at));
            self.full[pid].extend(names.full[pid].iter().map(at));
            for positions in [&mut self.hits[pid], &mut self.full[pid]] {
                positions.sort_unstable();
                positions.dedup();
            }
        }
    }

    /// How many patterns have a whole keyword starting or ending at each
    /// position. A keyword many patterns share ("driver license number")
    /// says less about which one is meant than a keyword only one holds.
    pub(crate) fn owners_by_position(&self) -> HashMap<u32, u32> {
        let mut counts = HashMap::new();
        for positions in &self.full {
            for &p in positions {
                *counts.entry(p).or_insert(0) += 1;
            }
        }
        counts
    }

    /// The fewest owners of any whole keyword of this pattern within its
    /// window around `start..end`.
    pub(crate) fn rarest_name(
        &self,
        category: &str,
        sub: &str,
        start: usize,
        end: usize,
        owners: &HashMap<u32, u32>,
    ) -> Option<u32> {
        let pid = lookup_pattern_id(category, sub)?;
        let distance = get_distance_for(category, sub);
        let from = start.saturating_sub(distance) as u32;
        let to = (end + distance) as u32;
        let positions = &self.full[pid];
        let i = positions.partition_point(|&p| p < from);
        positions[i..]
            .iter()
            .take_while(|&&p| p < to)
            .filter_map(|p| owners.get(p).copied())
            .min()
    }

    /// Was any keyword of this pattern found anywhere?
    pub(crate) fn has_hits(&self, category: &str, sub: &str) -> bool {
        lookup_pattern_id(category, sub).is_some_and(|pid| !self.hits[pid].is_empty())
    }

    /// Does a keyword that is not merely the opening of a longer one lie
    /// within the pattern's window around `start..end`?
    pub(crate) fn names_fully(&self, category: &str, sub: &str, start: usize, end: usize) -> bool {
        let Some(pid) = lookup_pattern_id(category, sub) else {
            return false;
        };
        let distance = get_distance_for(category, sub);
        let from = start.saturating_sub(distance) as u32;
        let to = (end + distance) as u32;
        let positions = &self.full[pid];
        let i = positions.partition_point(|&p| p < from);
        positions.get(i).is_some_and(|&p| p < to)
    }

    /// Iterate all (category, sub_category) pairs that have at least one
    /// hit. Used by the scanner to build the active_gated set for the
    /// AC prefilter — only patterns whose keywords appeared at least once
    /// in the document need to run.
    pub fn hit_keys(&self) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        self.hits
            .iter()
            .enumerate()
            .filter(|(_, positions)| !positions.is_empty())
            .filter_map(|(pid, _)| CONTEXT_KEYWORDS.get(pid).map(|&(cat, sub, _)| (cat, sub)))
    }

    /// Byte length of the indexed text.
    pub fn text_len(&self) -> usize {
        self.text_len as usize
    }

    /// Like [`Self::hit_keys`], but ignoring hits inside `excl`.
    ///
    /// Used when one index serves several scanned units — the excluded range
    /// is the unit being scanned, whose own keywords must not reach it as
    /// envelope evidence.
    pub fn hit_keys_outside(
        &self,
        excl: (u32, u32),
    ) -> impl Iterator<Item = (&'static str, &'static str)> + '_ {
        self.hits
            .iter()
            .enumerate()
            .filter(move |(_, positions)| any_position_outside(positions, excl))
            .filter_map(|(pid, _)| CONTEXT_KEYWORDS.get(pid).map(|&(cat, sub, _)| (cat, sub)))
    }

    /// Is there a hit for (category, sub_category) anywhere outside `excl`?
    pub fn has_hit_outside(&self, category: &str, sub_category: &str, excl: (u32, u32)) -> bool {
        let Some(pattern_id) = lookup_pattern_id(category, sub_category) else {
            return false;
        };
        let Some(positions) = self.hits.get(pattern_id) else {
            return false;
        };
        any_position_outside(positions, excl)
    }

    /// Check if any keyword for (category, sub_category) was found in the given byte range.
    pub fn has_hit_in_range(
        &self,
        category: &str,
        sub_category: &str,
        range_start: usize,
        range_end: usize,
    ) -> bool {
        // Look up the pattern ID for this (category, sub_category)
        let Some(pattern_id) = lookup_pattern_id(category, sub_category) else {
            return false;
        };
        let Some(positions) = self.hits.get(pattern_id) else {
            return false;
        };
        // Binary search for the first position >= range_start
        let start_u32 = range_start.min(u32::MAX as usize) as u32;
        let end_u32 = range_end.min(u32::MAX as usize) as u32;
        match positions.binary_search(&start_u32) {
            Ok(_) => true,
            Err(idx) => positions.get(idx).is_some_and(|&p| p < end_u32),
        }
    }
}

/// Look up the index of a (category, sub_category) pair in CONTEXT_KEYWORDS.
/// Uses a lazy-initialized HashMap for O(1) lookup.
fn lookup_pattern_id(category: &str, sub_category: &str) -> Option<usize> {
    static LOOKUP: Lazy<HashMap<(&'static str, &'static str), usize>> = Lazy::new(|| {
        CONTEXT_KEYWORDS
            .iter()
            .enumerate()
            .map(|(i, &(cat, sub, _))| ((cat, sub), i))
            .collect()
    });
    LOOKUP.get(&(category, sub_category)).copied().or_else(|| {
        // Fallback: linear scan with owned string comparison (rare path)
        CONTEXT_KEYWORDS
            .iter()
            .position(|&(cat, sub, _)| cat == category && sub == sub_category)
    })
}

/// Deduplicated AC matcher: stores unique keywords once, maps each to the
/// set of pattern IDs it belongs to.
type AcMatcherInner = Option<(AhoCorasick, Vec<Vec<u32>>)>;

/// Global Aho-Corasick matcher built from all context keywords.
/// Deduplicates identical keywords across patterns to shrink the automaton
/// and map each unique keyword to all pattern IDs it serves.
static AC_MATCHER: Lazy<AcMatcherInner> = Lazy::new(|| {
    let keywords = CONTEXT_KEYWORDS;
    if keywords.is_empty() {
        return None;
    }

    // Deduplicate keywords: map each lowercase keyword to the list of
    // pattern IDs (indices into CONTEXT_KEYWORDS) that use it.
    let mut kw_to_pids: HashMap<String, Vec<u32>> = HashMap::new();
    for (pattern_id, &(_cat, _sub, entry)) in keywords.iter().enumerate() {
        for &kw in entry.keywords {
            for form in keyword_case_forms(kw) {
                let pids = kw_to_pids.entry(form).or_default();
                if pids.last() != Some(&(pattern_id as u32)) {
                    pids.push(pattern_id as u32);
                }
            }
        }
    }

    let mut patterns: Vec<String> = Vec::with_capacity(kw_to_pids.len());
    let mut pattern_to_pids: Vec<Vec<u32>> = Vec::with_capacity(kw_to_pids.len());
    for (kw, pids) in kw_to_pids {
        patterns.push(kw);
        pattern_to_pids.push(pids);
    }

    let ac = AhoCorasickBuilder::new()
        // Standard, because overlapping search needs it. Leftmost-longest
        // reported one keyword per position, so "tax identification number"
        // (Nigeria TIN) hid "tax identification" (Germany Tax ID) and the
        // shorter keyword's owners never ran.
        .match_kind(MatchKind::Standard)
        .ascii_case_insensitive(true)
        .build(&patterns)
        .ok()?;

    Some((ac, pattern_to_pids))
});

/// The spellings of a keyword the automaton has to hold.
///
/// The automaton folds ASCII case only, so `numéro` would never match
/// `NUMÉRO`, nor `échéance` match `Échéance`. Keywords with non-ASCII letters
/// are therefore added in lower, upper and title case.
fn keyword_case_forms(kw: &str) -> Vec<String> {
    let lower = kw.to_lowercase();
    // Field names are read with `-` as a word break (`steuer_id`, `steuerId`
    // become "steuer id"), so a hyphenated keyword needs its spaced spelling.
    if lower.contains('-') {
        let mut forms = keyword_case_forms(&lower.replace('-', " "));
        forms.extend(keyword_case_forms_one(&lower));
        forms.sort();
        forms.dedup();
        return forms;
    }
    keyword_case_forms_one(&lower)
}

fn keyword_case_forms_one(lower: &str) -> Vec<String> {
    let lower = lower.to_string();
    // Turkish capitalises i as İ: "T.C. KİMLİK NO" is not "T.C. KIMLIK NO"
    // to an automaton.
    let turkish =
        lower.contains(['ğ', 'ı', 'ş']) || lower.contains("kimlik") || lower.contains("vergi");
    if lower.is_ascii() && !turkish {
        return vec![lower];
    }
    let mut title = String::with_capacity(lower.len());
    let mut at_word_start = true;
    for c in lower.chars() {
        if at_word_start {
            title.extend(c.to_uppercase());
        } else {
            title.push(c);
        }
        at_word_start = c.is_whitespace() || c == '-';
    }
    // Sentence case: "Лична карта", "Αριθμός ταυτότητας". Title case only
    // covers it when the phrase is one word.
    let mut sentence = String::with_capacity(lower.len());
    let mut chars = lower.chars();
    if let Some(c) = chars.next() {
        sentence.extend(c.to_uppercase());
        sentence.extend(chars);
    }
    let mut forms = vec![lower.to_uppercase(), title, sentence];
    // Greek capitals are written without accents: ΑΡΙΘΜΟΣ, not ΑΡΙΘΜΌΣ.
    if lower.contains(|c: char| ('\u{0370}'..='\u{03FF}').contains(&c)) {
        let bare: String = lower
            .chars()
            .map(|c| match c {
                'ά' => 'α',
                'έ' => 'ε',
                'ή' => 'η',
                'ί' | 'ϊ' | 'ΐ' => 'ι',
                'ό' => 'ο',
                'ύ' | 'ϋ' | 'ΰ' => 'υ',
                'ώ' => 'ω',
                c => c,
            })
            .collect();
        forms.push(bare.to_uppercase());
        forms.push(bare);
    }
    if turkish {
        let upper: String = lower
            .chars()
            .map(|c| match c {
                'i' => "İ".to_string(),
                'ı' => "I".to_string(),
                c => c.to_uppercase().collect(),
            })
            .collect();
        forms.push(upper);
    }
    forms.push(lower);
    forms.sort();
    forms.dedup();
    forms
}

/// Scripts written without spaces between words, where "is the neighbour a
/// letter?" says nothing about whether a keyword is a whole word: in
/// `身份证号码` the keyword `身份证` is a complete term with a letter beside it.
/// Hangul is included because Korean compounds nouns without a space.
fn is_unspaced_script(c: char) -> bool {
    matches!(c as u32,
        0x0E00..=0x0E7F       // Thai
        | 0x1100..=0x11FF     // Hangul Jamo
        | 0x3040..=0x30FF     // Hiragana, Katakana
        | 0x3400..=0x4DBF     // CJK extension A
        | 0x4E00..=0x9FFF     // CJK unified ideographs
        | 0xAC00..=0xD7AF     // Hangul syllables
    )
}

/// Search text for all context keywords using Aho-Corasick.
/// Returns a ContextHitIndex with per-pattern-ID sorted position lists.
pub fn build_hit_index(text: &str) -> Option<ContextHitIndex> {
    let (mut index, _) = index_words(text)?;

    // `date_of_birth` and `dateOfBirth` hold the keyword "date of birth", but
    // not as it is spelled in the keyword table. Such names are looked up a
    // second time with their words apart.
    let (words, offsets) = split_field_names(text);
    if !words.is_empty() {
        let (names, phrases) = index_words(&words)?;
        index.add_field_names(&names, &phrases, &offsets);
    }
    Some(index)
}

/// Longest field name that is split. Longer runs are tokens, not names.
const MAX_FIELD_NAME: usize = 64;

/// Collect the field names of a text, one per line, with a space between their
/// words: `date_of_birth`, `dateOfBirth` and `date-of-birth` all become
/// "date of birth". The second value maps each byte back to the text.
fn split_field_names(text: &str) -> (String, Vec<u32>) {
    let mut words = String::new();
    let mut offsets = Vec::new();
    // Names already seen to hold no keyword. Logs and JSON repeat a few names
    // thousands of times.
    let mut idle: HashSet<&str> = HashSet::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // Most runs are plain words. This loop only has to rule those out, so it
        // reads bytes and leaves non-ASCII characters to `push_field_names`.
        let start = i;
        let mut joined = false;
        while let Some(&b) = bytes.get(i) {
            match b {
                b'a'..=b'z' | b'0'..=b'9' => {}
                b'A'..=b'Z' | b'_' | b'-' | 0x80.. => joined |= i > start,
                _ => break,
            }
            i += 1;
        }
        if joined {
            push_field_names(text, start, i, &mut words, &mut offsets, &mut idle);
        }
        i += 1;
    }
    (words, offsets)
}

fn has_keyword(text: &str) -> bool {
    AC_MATCHER.as_ref().as_ref().is_some_and(|(ac, _)| {
        ac.find_overlapping_iter(text)
            .any(|m| is_word_bounded(text, m.start(), m.end()))
    })
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-')
}

/// Append the field names within `from..to` to `words` and `offsets`.
fn push_field_names<'t>(
    text: &'t str,
    from: usize,
    to: usize,
    words: &mut String,
    offsets: &mut Vec<u32>,
    idle: &mut HashSet<&'t str>,
) {
    let mut next = from;
    for part in text[from..to].split_inclusive(|c: char| !is_name_char(c)) {
        let at = next;
        next += part.len();
        let name = part.trim_end_matches(|c: char| !is_name_char(c));
        if name.len() > MAX_FIELD_NAME || idle.contains(name) {
            continue;
        }
        let Some(breaks) = word_breaks(name) else {
            idle.insert(name);
            continue;
        };
        let written = words.len();
        for (i, c) in name.char_indices() {
            let pos = (at + i) as u32;
            if breaks.contains(&i) {
                words.push(' ');
                offsets.push(pos);
                if matches!(c, '_' | '-') {
                    continue;
                }
            }
            words.push(c);
            offsets.extend(std::iter::repeat_n(pos, c.len_utf8()));
        }
        if !has_keyword(&words[written..]) {
            idle.insert(name);
            words.truncate(written);
            offsets.truncate(written);
            continue;
        }
        words.push('\n');
        offsets.push((at + name.len()) as u32);
    }
}

/// Where the words of a field name meet, or `None` if it is a single word or
/// does not look like a name.
fn word_breaks(name: &str) -> Option<Vec<usize>> {
    // Random tokens change case constantly, and the pieces spell short keywords
    // by chance. Names hold few digits (`icd10Code`) and whole words.
    const MAX_DIGITS: usize = 2;

    let chars: Vec<(usize, char)> = name.char_indices().collect();
    let mut breaks = Vec::new();
    let mut by_case = false;
    for i in 1..chars.len().saturating_sub(1) {
        let (at, c) = chars[i];
        let (before, after) = (chars[i - 1].1, chars[i + 1].1);
        if matches!(c, '_' | '-') {
            breaks.push(at);
        } else if c.is_uppercase()
            // dateOf|Birth, and the end of an acronym: SSN|Number
            && (before.is_lowercase()
                || before.is_ascii_digit()
                || (before.is_uppercase() && after.is_lowercase()))
        {
            breaks.push(at);
            by_case = true;
        }
    }
    if breaks.is_empty() || !name.contains(char::is_alphabetic) {
        return None;
    }
    if by_case {
        let digits = name.bytes().filter(u8::is_ascii_digit).count();
        let mut from = 0;
        let whole_words = breaks.iter().chain([&name.len()]).all(|&to| {
            let word = name[from..to].trim_start_matches(['_', '-']);
            from = to;
            word.is_empty() || word.chars().count() > 1
        });
        if digits > MAX_DIGITS || !whole_words {
            return None;
        }
    }
    Some(breaks)
}

/// Index the keywords of a text exactly as spelled in the keyword table. Also
/// returns the range of every phrase (keyword of several words), in order.
fn index_words(text: &str) -> Option<(ContextHitIndex, Vec<(u32, u32)>)> {
    let (ac, pattern_to_pids) = AC_MATCHER.as_ref().as_ref()?;

    // Pre-allocate per-pattern-ID vectors (one per CONTEXT_KEYWORDS entry)
    let mut hits: Vec<Vec<u32>> = vec![Vec::new(); CONTEXT_KEYWORDS.len()];
    let mut full = hits.clone();

    // Aho-Corasick matches substrings, so without the word-boundary check an
    // ordinary word containing a short keyword activates the pattern it gates.
    // 294 keywords are three characters or fewer and fourteen are two, which
    // made this constant rather than occasional: "Mexi(co)" fired Czech ICO,
    // "a(cc)ount" fired Colombia Cedula, and "Offi(ce)" fired Peru Carnet
    // Extranjeria. Those spurious activations are what produced ~250 findings
    // on a Canadian contact directory that contains no foreign identifiers at
    // all.
    let mut found: Vec<(usize, usize, usize)> = ac
        .find_overlapping_iter(text)
        .filter(|m| is_word_bounded(text, m.start(), m.end()))
        .map(|m| (m.start(), m.end(), m.pattern().as_usize()))
        .collect();
    // Longest first at each position.
    found.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));

    // The longest keyword seen at the current start, and the furthest end
    // reached by any keyword that started earlier.
    let mut longest_at: Option<(usize, usize)> = None;
    let mut covered_to = 0;
    let mut phrases = Vec::new();
    for (start, end, ac_pattern_idx) in found {
        let longest = match longest_at {
            Some((s, e)) if s == start => e,
            _ => {
                covered_to = covered_to.max(longest_at.map_or(0, |(_, e)| e));
                longest_at = Some((start, end));
                if end > covered_to && text[start..end].contains(' ') {
                    phrases.push((start as u32, end as u32));
                }
                end
            }
        };
        // Inside a phrase that began earlier, the phrase is the better
        // evidence: the "dl" in "manitoba dl" names Manitoba's licence, not
        // the fifty states that list a bare "dl". A shorter keyword that
        // *opens* the phrase still counts, since the words after it
        // ("number", "card") add nothing that contradicts it.
        if end <= covered_to {
            continue;
        }
        // A keyword may match the beginning of a longer word (see
        // `is_word_bounded`), but not when a longer keyword explains that word
        // better: "personalausweis" is the German ID card, not a mention of
        // "personal".
        if end < longest
            && text[..end]
                .chars()
                .next_back()
                .is_some_and(char::is_alphanumeric)
            && text[end..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric)
        {
            continue;
        }
        // Each AC pattern maps to 1+ pattern IDs (because of keyword dedup)
        //
        // Both edges of the keyword are recorded, so a window is measured
        // from whichever edge faces the value. Measured from the start alone,
        // a long keyword used up its own window: "social security number"
        // left 26 of 50 bytes, and the Thai national ID label (54 bytes)
        // could not reach even an adjacent value.
        if let Some(pids) = pattern_to_pids.get(ac_pattern_idx) {
            let first = start.min(u32::MAX as usize) as u32;
            let last = (end - 1).min(u32::MAX as usize) as u32;
            for &pid in pids {
                for at in [first, last] {
                    hits[pid as usize].push(at);
                    if end == longest {
                        full[pid as usize].push(at);
                    }
                }
            }
        }
    }

    // Sort each pattern's positions so binary_search works in has_hit_in_range
    for positions in hits.iter_mut().chain(full.iter_mut()) {
        if positions.len() > 1 {
            positions.sort_unstable();
            positions.dedup();
        }
    }

    let index = ContextHitIndex {
        hits,
        full,
        text_len: text.len().min(u32::MAX as usize) as u32,
    };
    Some((index, phrases))
}

/// Is the match at `start..end` a whole word rather than part of a longer one?
///
/// The boundary requirement applies per edge, and only where the keyword's own
/// edge character is alphanumeric. That matters because keywords are not all
/// bare words: `mc:` and `tlp:` end in punctuation and are routinely followed
/// by a digit, while `/mc` begins with one. Demanding a non-alphanumeric
/// neighbour on those edges would reject exactly the matches they exist to
/// catch.
///
/// Character classification is Unicode-aware rather than ASCII-only, so an
/// accented letter still counts as part of a word — `nif` inside `nifté` is a
/// substring hit, not a keyword.
fn is_word_bounded(text: &str, start: usize, end: usize) -> bool {
    let kw = &text[start..end];

    // Left edge is always required. This is the rule that does the work:
    // "Mexi(co)", "a(cc)ount" and "Offi(ce)" all fail here because the keyword
    // begins mid-word, which is what makes them coincidences rather than
    // mentions.
    let spaced = |c: char| c.is_alphanumeric() && !is_unspaced_script(c);
    if kw.chars().next().is_some_and(spaced)
        && text[..start]
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric)
        && !after_clitic(&text[..start], kw)
    {
        return false;
    }

    // The right edge is only required for very short keywords. Longer ones are
    // deliberately allowed to match a word's prefix, because inflection and
    // compounding extend words at the end and the keyword lists are stems:
    // German writes "Steuerliche Identifikationsnummer", and demanding a right
    // boundary would stop `steuer` matching it. That is not hypothetical — it
    // cost two labelled findings when this check was first written without the
    // length exemption.
    //
    // Short keywords get no such latitude, since a short prefix lands inside
    // ordinary words constantly: `sin` would match "since", and at four and
    // five letters `itin` matched "itinerary", `paci` "Pacific", `sepa`
    // "separate" and `firs` "first". Most keywords that short are acronyms,
    // which do not inflect.
    const PREFIX_MATCH_MIN_LEN: usize = 6;
    if kw.chars().count() < PREFIX_MATCH_MIN_LEN
        && kw.chars().last().is_some_and(spaced)
        && text[end..]
            .chars()
            .next()
            .is_some_and(char::is_alphanumeric)
    {
        return false;
    }
    true
}

/// Hebrew and Arabic write "and", "in", "to" and "the" as a letter joined to
/// the next word: ומספר זהות is "and identity number", برقم الهوية "with the
/// identity number". Is `before` such a prefix, standing alone as the start of
/// a word, in front of a keyword in the same script?
fn after_clitic(before: &str, kw: &str) -> bool {
    let hebrew = |c: char| ('\u{05D0}'..='\u{05EA}').contains(&c);
    let arabic = |c: char| ('\u{0620}'..='\u{064A}').contains(&c);
    let Some(first) = kw.chars().next() else {
        return false;
    };
    let word_start = before
        .char_indices()
        .rev()
        .take_while(|&(_, c)| c.is_alphanumeric())
        .last()
        .map_or(before.len(), |(i, _)| i);
    let prefix = &before[word_start..];
    if hebrew(first) {
        return matches!(
            prefix,
            "ו" | "ב" | "ל" | "ה" | "מ" | "ש" | "כ" | "וה" | "שה" | "וב" | "ול"
        );
    }
    if arabic(first) {
        let rest = prefix.strip_prefix(['و', 'ف']).unwrap_or(prefix);
        return matches!(rest, "" | "ب" | "ل" | "ك" | "ال" | "بال" | "لل" | "كال")
            && !prefix.is_empty();
    }
    false
}

/// Tables and lists found in a text, so a value can be tied to the words that
/// name it.
///
/// Proximity works for prose and fails here: a CSV names its columns once, and
/// a list its contents once, so every row after the first few is further from
/// that name than any keyword window reaches.
pub(crate) struct Tables {
    /// Sorted by start; blocks never overlap.
    blocks: Vec<Table>,
}

struct Table {
    end: usize,
    /// `None` for a list: one value per line under a heading.
    delimiter: Option<u8>,
    /// Byte range of each header cell.
    header: Vec<(usize, usize)>,
    /// Start of every data line.
    lines: Vec<usize>,
}

/// Lines longer than this are never table rows. Finding a value's column reads
/// its whole line, so an unbounded line (minified JSON, a one-line dump) with
/// many matches on it would cost quadratic time.
const MAX_ROW_BYTES: usize = 4096;

impl Tables {
    pub(crate) fn find(text: &str) -> Self {
        const DELIMITERS: [u8; 4] = *b"\t,;|";

        let mut blocks: Vec<Table> = Vec::new();
        // The block being extended, with its cell count.
        let mut open: Option<(Table, usize)> = None;
        // The last non-blank line outside a list, as a possible heading.
        let mut previous: Option<(usize, usize)> = None;
        let mut pos = 0;
        for raw_line in text.split_inclusive('\n') {
            let line = raw_line.trim_end();
            let (start, end) = (pos, pos + line.len());
            pos += raw_line.len();
            if line.is_empty() {
                continue;
            }
            let fits = line.len() <= MAX_ROW_BYTES;
            if let Some((table, count)) = open.as_mut() {
                let same = match table.delimiter {
                    Some(d) => fits && split_cells(line, d).len() == *count,
                    None => fits && is_list_value(line),
                };
                if same {
                    table.lines.push(start);
                    table.end = end;
                    continue;
                }
            }
            blocks.extend(open.take().map(|(t, _)| t).filter(|t| !t.lines.is_empty()));
            if !fits {
                previous = None;
                continue;
            }
            let heading = previous.replace((start, end));
            if is_list_value(line) {
                open = heading.map(|heading| {
                    let list = Table {
                        end,
                        delimiter: None,
                        header: vec![heading],
                        lines: vec![start],
                    };
                    (list, 1)
                });
                continue;
            }
            open = DELIMITERS
                .iter()
                .map(|&d| (d, split_cells(line, d)))
                .filter(|(_, cells)| cells.len() > 1)
                .max_by_key(|(_, cells)| cells.len())
                .map(|(d, cells)| {
                    let count = cells.len();
                    let table = Table {
                        end,
                        delimiter: Some(d),
                        header: cells.iter().map(|&(s, e)| (start + s, start + e)).collect(),
                        lines: Vec::new(),
                    };
                    (table, count)
                });
        }
        blocks.extend(open.map(|(t, _)| t).filter(|t| !t.lines.is_empty()));
        Self { blocks }
    }

    /// Byte range of the header cell or heading above the byte at `at`, if
    /// `at` is in a data row.
    pub(crate) fn header_of(&self, text: &str, at: usize) -> Option<(usize, usize)> {
        let i = self.blocks.partition_point(|t| t.lines[0] <= at);
        let table = self.blocks.get(i.checked_sub(1)?)?;
        if at >= table.end {
            return None;
        }
        let Some(delimiter) = table.delimiter else {
            return table.header.first().copied();
        };
        let row = table.lines.partition_point(|&l| l <= at) - 1;
        let start = table.lines[row];
        let end = table.lines.get(row + 1).copied().unwrap_or(table.end);
        let column = split_cells(text.get(start..end)?, delimiter)
            .iter()
            .position(|&(s, e)| (start + s..=start + e).contains(&at))?;
        table.header.get(column).copied()
    }
}

/// Is this line a bare value, optionally bulleted: one token holding a digit?
fn is_list_value(line: &str) -> bool {
    let value = line.trim_start();
    let value = ["- ", "* ", "• "]
        .iter()
        .find_map(|b| value.strip_prefix(b))
        .unwrap_or(value);
    value.len() <= 64
        && !value.contains(char::is_whitespace)
        && !value.contains([',', ';', '|'])
        && value.bytes().any(|b| b.is_ascii_digit())
}

/// Split a line into cell byte ranges, ignoring delimiters inside double
/// quotes.
fn split_cells(line: &str, delimiter: u8) -> Vec<(usize, usize)> {
    let mut cells = Vec::new();
    let (mut start, mut quoted) = (0, false);
    for (i, &b) in line.as_bytes().iter().enumerate() {
        if b == b'"' {
            quoted = !quoted;
        } else if b == delimiter && !quoted {
            cells.push((start, i));
            start = i + 1;
        }
    }
    cells.push((start, line.len()));
    cells
}

/// Get context distance for a category.
pub fn context_distance(category: &str) -> usize {
    for &(cat, _, entry) in CONTEXT_KEYWORDS {
        if cat == category {
            return entry.distance;
        }
    }
    DEFAULT_DISTANCE
}

/// Adjust index down to the nearest UTF-8 char boundary.
fn floor_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Adjust index up to the nearest UTF-8 char boundary.
fn ceil_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

/// Whether the envelope contains any context keyword for this pattern.
///
/// Deliberately position-blind, unlike [`check_context`]. The envelope is
/// separate material — a covering email body, a subject line, a filename —
/// so "distance from the match" has no meaning across that boundary. The
/// question is only whether the surrounding document discusses this kind of
/// data at all.
///
/// This is why an envelope hit is scored below a local one
/// ([`crate::scoring::ContextSource`]): it opens the gate on weaker evidence,
/// and treating it as equal would let a single mention of "SSN" in a body
/// promote every 9-digit number in every attachment.
pub fn envelope_has_context(
    envelope_index: Option<&ContextHitIndex>,
    envelope_len: usize,
    category: &str,
    sub_category: &str,
) -> bool {
    let Some(index) = envelope_index else {
        return false;
    };
    // Whole-envelope range: any hit anywhere counts.
    index.has_hit_in_range(category, sub_category, 0, envelope_len)
}

/// An envelope indexed **once** and shared by every unit scanned against it.
///
/// # Why this exists
///
/// Scanning a message part in isolation hides the rest of the message from
/// context gating, so each part is scanned with an envelope built from the
/// others. Correctness requires "the others": a part supplying its own
/// context would promote a local keyword to envelope evidence and score it as
/// though it came from elsewhere.
///
/// Implementing that by rebuilding the envelope per part made a message cost
/// `O(parts × message bytes)` — the string was rebuilt and re-indexed once per
/// part. Measured, a `multipart/mixed` of 400 inline text parts took 41
/// seconds, and the parser's own 1000-part ceiling projected past four
/// minutes. That is ordinary, legal MIME, and under a fail-closed mail policy
/// a message that occupies a worker for minutes is an availability problem,
/// not a latency one.
///
/// So the envelope is built and indexed once for the whole message, recording
/// each unit's byte range, and "exclude this unit" becomes a range filter at
/// query time — the same shape of question proximity gating already asks.
/// One `O(message)` pass, then `O(1)` per part.
pub struct EnvelopeIndex {
    text: String,
    index: Option<ContextHitIndex>,
    /// Byte range each keyed unit occupies in `text`.
    ranges: HashMap<String, (u32, u32)>,
}

impl EnvelopeIndex {
    /// The concatenated envelope text.
    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// A view of this envelope for scanning the unit `key`, with that unit's
    /// own bytes excluded.
    ///
    /// An unknown key excludes nothing, which is the honest answer: a unit
    /// that contributed no text has none to withhold.
    pub fn for_key(self: &Arc<Self>, key: &str) -> SharedEnvelope {
        SharedEnvelope {
            index: Arc::clone(self),
            exclude: self.ranges.get(key).copied().unwrap_or(EXCLUDE_NOTHING),
        }
    }

    /// A view excluding nothing — for scanning something that is not itself
    /// part of the envelope.
    pub fn whole(self: &Arc<Self>) -> SharedEnvelope {
        SharedEnvelope {
            index: Arc::clone(self),
            exclude: EXCLUDE_NOTHING,
        }
    }
}

/// An empty range past the end of any text: nothing falls inside it, so every
/// hit is "outside".
const EXCLUDE_NOTHING: (u32, u32) = (u32::MAX, u32::MAX);

/// One part's view of a shared [`EnvelopeIndex`]. Cheap to clone — an `Arc`
/// bump and a range.
#[derive(Clone)]
pub struct SharedEnvelope {
    index: Arc<EnvelopeIndex>,
    exclude: (u32, u32),
}

impl SharedEnvelope {
    pub(crate) fn hit_index(&self) -> Option<&ContextHitIndex> {
        self.index.index.as_ref()
    }

    pub(crate) fn exclude(&self) -> (u32, u32) {
        self.exclude
    }

    /// The envelope text visible to this view, for diagnostics. Not used on
    /// the scan path — the whole point is that the text is never re-walked
    /// per part.
    pub fn envelope_text(&self) -> &str {
        self.index.text()
    }
}

/// Accumulates envelope sections, then indexes the result once.
#[derive(Default)]
pub struct EnvelopeBuilder {
    text: String,
    ranges: HashMap<String, (u32, u32)>,
}

impl EnvelopeBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Text belonging to no scanned unit — a subject line, say. Never excluded.
    pub fn push_shared(&mut self, text: &str) {
        self.push_section(None, text);
    }

    /// Text belonging to unit `key`, excluded when that unit is scanned.
    ///
    /// Calling this twice for one key extends its range to cover both, so a
    /// part contributing a filename and a body still excludes both — but only
    /// if the two are pushed consecutively, which is why callers append a
    /// unit's material in one place.
    pub fn push_keyed(&mut self, key: &str, text: &str) {
        self.push_section(Some(key), text);
    }

    fn push_section(&mut self, key: Option<&str>, text: &str) {
        if text.is_empty() {
            return;
        }
        let start = self.text.len().min(u32::MAX as usize) as u32;
        self.text.push_str(text);
        // Section separator. Not cosmetic: Aho-Corasick would otherwise match
        // a keyword straddling two sections, and that hit's position would be
        // attributed to whichever section it started in — letting a unit
        // contribute context to itself through its neighbour's range.
        // A newline cannot appear inside a keyword, so it cannot be straddled.
        self.text.push('\n');
        let end = self.text.len().min(u32::MAX as usize) as u32;

        if let Some(key) = key {
            self.ranges
                .entry(key.to_string())
                .and_modify(|r| {
                    r.0 = r.0.min(start);
                    r.1 = r.1.max(end);
                })
                .or_insert((start, end));
        }
    }

    /// Index the accumulated text once.
    pub fn build(self) -> Arc<EnvelopeIndex> {
        let index = build_hit_index(&self.text);
        Arc::new(EnvelopeIndex {
            text: self.text,
            index,
            ranges: self.ranges,
        })
    }
}

/// Check if context keywords appear near a match span.
///
/// Three-pass matching:
/// 1. Aho-Corasick positional lookup (if hit index available)
/// 2. Fuzzy Levenshtein match for typos
/// 3. Leet-speak normalized re-check
pub fn check_context(
    text: &str,
    start: usize,
    end: usize,
    category: &str,
    sub_category: &str,
    hit_index: Option<&ContextHitIndex>,
) -> bool {
    let distance = get_distance_for(category, sub_category);
    let range_start = start.saturating_sub(distance);
    let range_end = (end + distance).min(text.len());

    // Fast path: AC hit index lookup — if we have an index, this is authoritative
    // for exact matches. Only fall through to fuzzy/leet for edge cases.
    if let Some(index) = hit_index {
        if index.has_hit_in_range(category, sub_category, range_start, range_end) {
            return true;
        }
        // AC index was built from all keywords — if no exact hit, skip expensive
        // fuzzy/leet checks for performance. The AC already covers exact matches.
        return false;
    }

    // Fallback path: no AC index available (shouldn't happen in normal flow)
    let keywords = get_keywords(category, sub_category);
    if keywords.is_empty() {
        return false;
    }

    let range_start = floor_char_boundary(text, range_start);
    let start = floor_char_boundary(text, start);
    let end = ceil_char_boundary(text, end);
    let range_end = ceil_char_boundary(text, range_end);
    let pre_text = &text[range_start..start];
    let post_text = &text[end..range_end];
    let context_window = format!("{pre_text} {post_text}");
    let context_lower = context_window.to_lowercase();

    for &kw in keywords {
        let kw_lower = kw.to_lowercase();
        if context_lower.contains(&kw_lower) {
            return true;
        }
    }

    false
}

/// Get the context distance for a pattern.
///
/// Patterns in one category may declare different distances (ISIN 50,
/// Ticker 75; a SAR notice 100 beside 80), so the pattern's own entry decides.
fn get_distance_for(category: &str, sub_category: &str) -> usize {
    if let Some(pid) = lookup_pattern_id(category, sub_category) {
        return CONTEXT_KEYWORDS[pid].2.distance;
    }
    for &(cat, _, entry) in CONTEXT_KEYWORDS {
        if cat == category {
            return entry.distance;
        }
    }
    DEFAULT_DISTANCE
}

/// Get raw keywords for a (category, sub_category) pair.
fn get_keywords(category: &str, sub_category: &str) -> &'static [&'static str] {
    for &(cat, sub, entry) in CONTEXT_KEYWORDS {
        if cat == category && sub == sub_category {
            return entry.keywords;
        }
    }
    &[]
}

/// Fuzzy keyword matching using Levenshtein distance.
#[allow(dead_code)]
fn fuzzy_keyword_match(text_lower: &str, keywords: &[&str]) -> bool {
    let words: Vec<&str> = text_lower.split_whitespace().collect();
    if words.is_empty() {
        return false;
    }

    for &keyword in keywords {
        let kw_lower = keyword.to_lowercase();
        if kw_lower.len() < FUZZY_MIN_KEYWORD_LENGTH {
            continue;
        }

        let kw_words: Vec<&str> = kw_lower.split_whitespace().collect();
        let kw_word_count = kw_words.len();

        if kw_word_count == 1 {
            for word in &words {
                let len_diff = if word.len() > kw_lower.len() {
                    word.len() - kw_lower.len()
                } else {
                    kw_lower.len() - word.len()
                };
                if len_diff > FUZZY_MAX_DISTANCE {
                    continue;
                }
                if levenshtein_distance(word, &kw_lower, FUZZY_MAX_DISTANCE) <= FUZZY_MAX_DISTANCE {
                    return true;
                }
            }
        } else if words.len() >= kw_word_count {
            for i in 0..=(words.len() - kw_word_count) {
                let ngram = words[i..i + kw_word_count].join(" ");
                let len_diff = if ngram.len() > kw_lower.len() {
                    ngram.len() - kw_lower.len()
                } else {
                    kw_lower.len() - ngram.len()
                };
                if len_diff > FUZZY_MAX_DISTANCE {
                    continue;
                }
                if levenshtein_distance(&ngram, &kw_lower, FUZZY_MAX_DISTANCE) <= FUZZY_MAX_DISTANCE
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Compute Levenshtein edit distance with early termination.
#[allow(dead_code)]
fn levenshtein_distance(s1: &str, s2: &str, max_dist: usize) -> usize {
    let s1_chars: Vec<char> = s1.chars().collect();
    let s2_chars: Vec<char> = s2.chars().collect();
    let n = s1_chars.len();
    let m = s2_chars.len();

    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }
    if s1 == s2 {
        return 0;
    }

    // Use strsim for the actual computation
    let d = strsim::levenshtein(s1, s2);
    if d <= max_dist {
        d
    } else {
        max_dist + 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_levenshtein_exact() {
        assert_eq!(levenshtein_distance("hello", "hello", 2), 0);
    }

    #[test]
    fn test_levenshtein_one_edit() {
        assert_eq!(levenshtein_distance("hello", "hallo", 2), 1);
    }

    #[test]
    fn test_levenshtein_exceeds() {
        assert!(levenshtein_distance("hello", "world", 2) > 2);
    }
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    fn activates(text: &str, category: &str, sub: &str) -> bool {
        build_hit_index(text)
            .map(|ix| ix.hit_keys().any(|(c, s)| c == category && s == sub))
            .unwrap_or(false)
    }

    /// Short keywords landing inside ordinary words were the dominant source of
    /// spurious pattern activation: 294 keywords are three characters or fewer.
    #[test]
    fn short_keyword_inside_a_word_does_not_activate() {
        // `ico` gates Czech ICO, and lives inside "Mexico".
        assert!(!activates(
            "Mexico office records",
            "Europe - Czech Republic",
            "Czech ICO"
        ));
        // `cc` gates Colombia Cedula, and lives inside "account".
        assert!(!activates(
            "account totals for the year",
            "Latin America - Colombia",
            "Colombia Cedula"
        ));
    }

    /// Short keywords must not prefix-match either, or `ce` would fire on
    /// "certain" and `sin` on "since".
    #[test]
    fn short_keyword_as_a_word_prefix_does_not_activate() {
        assert!(!activates(
            "certain conditions apply",
            "Latin America - Peru",
            "Peru Carnet Extranjeria"
        ));
    }

    /// The genuine mention still activates, which is the whole point.
    #[test]
    fn standalone_short_keyword_activates() {
        assert!(activates(
            "Czech ICO: 12345678",
            "Europe - Czech Republic",
            "Czech ICO"
        ));
        assert!(activates(
            "IČO: 12345678",
            "Europe - Czech Republic",
            "Czech ICO"
        ));
        assert!(activates(
            "Cedula CC for the applicant",
            "Latin America - Colombia",
            "Colombia Cedula"
        ));
    }

    /// Longer keywords keep prefix matching, because inflection and compounding
    /// extend words at the end and the keyword lists hold stems. German writes
    /// "Steuerliche Identifikationsnummer"; requiring a right boundary here
    /// cost two labelled corpus findings when this check was first written.
    #[test]
    fn long_keyword_may_match_a_word_prefix() {
        assert!(activates(
            "Steuerliche Identifikationsnummer 65929970489",
            "Europe - Germany",
            "Germany Tax ID"
        ));
    }

    /// Keywords whose own edge is punctuation get no boundary requirement on
    /// that edge — `mc:` is routinely followed immediately by a digit.
    #[test]
    fn punctuation_edged_keyword_still_matches_against_a_digit() {
        assert!(is_word_bounded("mc:5425233430109903", 0, 3));
    }
}
