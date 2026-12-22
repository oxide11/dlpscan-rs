//! Gaps found while the pattern reference library was researched: values that
//! were missed, mislabelled, or matched only in part.

use siphon::guard::{Action, InputGuard};
use siphon::scanner::scan_text;
use siphon::Match;

fn scan(text: &str) -> Vec<Match> {
    scan_text(text).expect("scan")
}

/// The text of every match of `label`, read back from the original by span.
fn spans<'t>(text: &'t str, label: &str) -> Vec<&'t str> {
    let mut found: Vec<_> = scan(text)
        .into_iter()
        .filter(|m| m.sub_category == label)
        .map(|m| m.span)
        .collect();
    found.sort_unstable();
    found.into_iter().map(|(s, e)| &text[s..e]).collect()
}

#[track_caller]
fn assert_labelled(text: &str, want: &str) {
    let got: Vec<String> = scan(text).into_iter().map(|m| m.sub_category).collect();
    assert!(
        got.iter().any(|l| l == want),
        "want {want} in {text:?}, got {got:?}"
    );
}

// ── Private keys ────────────────────────────────────────────────────────

/// A made-up key body: base64-shaped lines, joined by `eol`.
fn key_body(lines: usize, eol: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut x: u32 = 12345;
    (0..lines)
        .map(|n| {
            let len = if n + 1 == lines { 24 } else { 64 };
            let line: String = (0..len)
                .map(|_| {
                    x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                    ALPHABET[(x >> 16) as usize % 64] as char
                })
                .collect();
            line + eol
        })
        .collect()
}

fn marker(edge: &str, kind: &str) -> String {
    format!("-----{edge} {kind}PRIVATE KEY-----")
}

/// No run of eight characters from the body may survive redaction.
#[track_caller]
fn assert_key_gone(text: &str, body: &str) {
    let guard = InputGuard::new().with_action(Action::Redact);
    let clean = guard.sanitize(text).expect("sanitize");
    for line in body.split(['\n', '\r', '\\', '"', ' ']) {
        for w in line.as_bytes().windows(8) {
            let w = std::str::from_utf8(w).unwrap();
            assert!(!clean.contains(w), "{w:?} survived in:\n{clean}");
        }
    }
    assert!(
        clean.starts_with("config follows"),
        "text before was lost: {clean}"
    );
}

#[test]
fn redaction_removes_the_whole_private_key() {
    for kind in ["", "RSA ", "EC ", "OPENSSH "] {
        for eol in ["\n", "\r\n", "\\n"] {
            for lines in [2, 14, 50] {
                let body = key_body(lines, eol);
                let text = format!(
                    "config follows\n{}{eol}{body}{}\nend of file\n",
                    marker("BEGIN", kind),
                    marker("END", kind)
                );
                assert_key_gone(&text, &body);
            }
        }
    }
}

#[test]
fn a_key_with_headers_or_no_end_line_is_covered_too() {
    let body = key_body(10, "\n");
    let headed = format!(
        "config follows\n{}\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0A1B2C3D\n\n{body}{}\n",
        marker("BEGIN", "RSA "),
        marker("END", "RSA ")
    );
    assert_key_gone(&headed, &body);
    let cut = format!("config follows\n{}\n{body}", marker("BEGIN", ""));
    assert_key_gone(&cut, &body);
}

#[test]
fn a_private_key_match_stops_at_its_own_end() {
    let (a, b) = (key_body(6, "\n"), key_body(9, "\n"));
    let one = format!("{}\n{a}{}", marker("BEGIN", ""), marker("END", ""));
    let two = format!("{}\n{b}{}", marker("BEGIN", "EC "), marker("END", "EC "));
    let text = format!("{one}\nThe next key belongs to another service.\n{two}\nThanks");
    assert_eq!(spans(&text, "Private Key"), [one.as_str(), two.as_str()]);
    // A bare header in prose is still reported, and nothing after it is.
    let prose = format!("Files start with {} as a rule.", marker("BEGIN", ""));
    assert_eq!(spans(&prose, "Private Key"), [marker("BEGIN", "")]);
}

// ── IBAN ────────────────────────────────────────────────────────────────

#[test]
fn an_iban_ends_at_its_countrys_length() {
    // Spain, Belgium and Austria: lengths that are multiples of four.
    for iban in [
        "ES91 2100 0418 4502 0005 1332",
        "BE68 5390 0754 7034",
        "AT61 1904 3002 3457 3201",
        "PL61 1090 1014 0000 0712 1981 2874",
        "DE89 3704 0044 0532 0130 00",
    ] {
        for tail in [
            " EUR 500",
            " BIC KREDBEBB",
            " EUR",
            " 2026",
            "\nBIC KREDBEBB",
            ".",
        ] {
            let text = format!("Pay to {iban}{tail}");
            assert_eq!(spans(&text, "IBAN Generic"), [iban], "{text:?}");
            let joined = iban.replace(' ', "");
            let text = format!("Pay to {joined}{tail}");
            assert_eq!(spans(&text, "IBAN Generic"), [joined.as_str()], "{text:?}");
        }
    }
}

#[test]
fn ibans_side_by_side_are_both_reported() {
    let text = "BE68 5390 0754 7034 ES91 2100 0418 4502 0005 1332 EUR";
    assert_eq!(
        spans(text, "IBAN Generic"),
        ["BE68 5390 0754 7034", "ES91 2100 0418 4502 0005 1332"]
    );
    // A wrong check digit is still not an IBAN, whatever follows it.
    assert!(spans("Pay to BE69 5390 0754 7034 EUR", "IBAN Generic").is_empty());
}

// ── Identifiers with the wrong alphabet ─────────────────────────────────

#[test]
fn medicare_numbers_with_d_or_f_are_reported() {
    for mbi in [
        "1EG4-TE5-MK73",
        "1DF4-TF5-MK73",
        "2FD9DD7FF05",
        "9A00A00AA00",
    ] {
        assert_labelled(&format!("Medicare number: {mbi}"), "US MBI");
    }
    // CMS never uses S, L, O, I, B or Z.
    for bad in ["1BG4-TE5-MK73", "1EG4-LE5-MK73", "1EG4-TE5-SK73"] {
        let text = format!("Medicare number: {bad}");
        assert!(spans(&text, "US MBI").is_empty(), "{text}");
    }
}

#[test]
fn german_passports_may_start_with_any_permitted_letter() {
    for first in "CFGHJKLMNPRTVWXYZ".chars() {
        let text = format!("Reisepass: {first}1X2Y3Z4K");
        assert_labelled(&text, "Germany Passport");
        assert!(spans(&text, "Iraq Passport").is_empty(), "{text}");
    }
    assert_labelled("Reisepass C01X00T47", "Germany Passport");
}

// ── Markings the default guard blocks ───────────────────────────────────

#[test]
fn privileged_and_supervisory_documents_are_blocked_by_default() {
    for text in [
        "ATTORNEY-CLIENT PRIVILEGED",
        "Attorney-Client Privileged Communication",
        "Privileged and Confidential - Attorney Work Product",
        "ATTORNEY WORK PRODUCT",
        "Protected by the attorney-client privilege and the work product doctrine",
        "CONFIDENTIAL SUPERVISORY INFORMATION",
        "This report contains Confidential Supervisory Information of the Federal Reserve",
        "Contains non-public supervisory information from the bank examination",
    ] {
        assert!(
            InputGuard::new().scan(text).is_err(),
            "not blocked: {text:?}, got {:?}",
            scan(text)
                .iter()
                .map(|m| &m.sub_category)
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn ordinary_phrases_do_not_block_a_document() {
    for text in [
        "All work product created under this agreement belongs to the client.",
        "The attorney reviewed the contractor's work product before signing.",
        "Our privacy policy explains how we protect privileged information.",
        "Our CSI score for customer satisfaction rose to 87.",
        "This email may contain legally privileged information. If you are not the \
         intended recipient, delete it.",
        "Please note the litigation hold on these emails",
    ] {
        assert!(InputGuard::new().scan(text).is_ok(), "blocked: {text:?}");
    }
}
