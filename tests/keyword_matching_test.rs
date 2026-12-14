//! Keyword matching, end to end: which words in a document let a pattern run,
//! and which of several same-shaped patterns gets the label.

use siphon::scanner::scan_text;
use siphon::Match;

fn scan(text: &str) -> Vec<Match> {
    scan_text(text).expect("scan")
}

fn labels(text: &str) -> Vec<String> {
    scan(text).into_iter().map(|m| m.sub_category).collect()
}

#[track_caller]
fn assert_found(text: &str, want: &str) {
    let got = labels(text);
    assert!(
        got.iter().any(|l| l == want),
        "want {want} in {text:?}, got {got:?}"
    );
}

#[track_caller]
fn assert_absent(text: &str, unwanted: &str) {
    let got = labels(text);
    assert!(
        got.iter().all(|l| l != unwanted),
        "{unwanted} in {text:?}, got {got:?}"
    );
}

// ── Overlapping keywords ────────────────────────────────────────────────

/// "tax identification number" is Nigeria's keyword and "tax identification"
/// is Germany's. Reporting only the longest kept Germany from running.
#[test]
fn a_longer_keyword_does_not_hide_a_shorter_one() {
    assert_found("Tax identification number: 86095742719", "Germany Tax ID");
    assert!(!scan("DL number: 123456789").is_empty());
}

#[test]
fn the_fuller_phrase_wins_the_label() {
    assert_found("Cedula Ciudadania: 1710034065", "Ecuador Cedula");
    assert_found("Manitoba DL LI***JMAB1CD2", "Manitoba DL");
}

/// "personal" opens "Personalausweis" but is a different word, so its owner
/// ("Eyes Only") must not be activated by the German ID card.
#[test]
fn a_keyword_inside_a_longer_word_does_not_count() {
    let text = "Personalausweis: L01X00T47";
    assert_found(text, "Germany ID");
    let index = siphon::context::build_hit_index(text).expect("index");
    assert!(index.hit_keys().all(|(_, sub)| sub != "Eyes Only"));
}

// ── Keywords that normalization damages ─────────────────────────────────

#[test]
fn hyphenated_keywords_match_as_written() {
    for text in [
        "Steuer-ID: 86095742719",
        "STEUER-ID: 86095742719",
        "Steuer-ID 86095742719",
    ] {
        assert_found(text, "Germany Tax ID");
    }
    assert_found("AHV-Nummer: 756.9217.0769.85", "Switzerland AHV");
}

#[test]
fn accented_keywords_match_in_any_case() {
    for text in [
        "henkilötunnus: 131052-308T",
        "Henkilötunnus: 131052-308T",
        "HENKILÖTUNNUS: 131052-308T",
    ] {
        assert_found(text, "Finland HETU");
    }
}

#[test]
fn native_script_keywords_match() {
    for (text, want) in [
        ("身份证号码: 11010519491231002X", "China Resident ID"),
        ("マイナンバー: 123456789018", "Japan My Number"),
        ("주민등록번호: 900101-1234568", "South Korea RRN"),
        ("ΑΦΜ: 094259216", "Greece AFM"),
        ("ЕГН: 7523169263", "Bulgaria EGN"),
        ("ת.ז. 123456782", "Israel Teudat Zehut"),
        ("رقم الهوية: 1010000003", "Saudi Arabia National ID"),
    ] {
        let found = scan(text);
        assert!(
            found
                .iter()
                .any(|m| m.sub_category == want && m.has_context),
            "want {want} with context in {text:?}, got {found:?}"
        );
    }
}

// ── The keyword has to be near the value ────────────────────────────────

/// One mention of a passport must not turn every passport-shaped part number
/// in the document into a finding.
#[test]
fn a_distant_keyword_does_not_open_the_gate() {
    let filler = "The team reviews each shipment before the next invoice. ".repeat(6);
    let text = format!("Bring your passport. {filler}Replace part HV8259791 today.");
    assert!(labels(&text).iter().all(|l| !l.ends_with("Passport")));
    assert!(labels("Passport HV8259791")
        .iter()
        .any(|l| l.ends_with("Passport")));
}

/// Passport-shaped values, distinct per row.
fn values() -> Vec<String> {
    (0..200)
        .map(|i| format!("HV{}", 8_259_791 + i * 37))
        .collect()
}

#[track_caller]
fn assert_all_passports(text: &str) {
    let found = scan(text);
    for value in values() {
        assert!(
            found
                .iter()
                .any(|m| m.text.trim() == value && m.sub_category.ends_with("Passport")),
            "{value} not reported as a passport"
        );
    }
}

#[test]
fn every_row_under_a_column_header_is_found() {
    for (delimiter, title) in [(",", ""), (";", ""), ("\t", ""), (",", "Staff export\n\n")] {
        let mut text = format!("{title}name{delimiter}passport number{delimiter}city\n");
        for v in values() {
            text += &format!("Ada Example{delimiter}{v}{delimiter}Oslo\n");
        }
        assert_all_passports(&text);
    }
}

#[test]
fn every_item_of_a_list_is_found() {
    let values = values();
    for (heading, bullet, separator) in [
        ("Passport numbers of travellers:\n", "", "\n"),
        ("Passport numbers of travellers:\n\n", "- ", "\n"),
        ("Passport numbers: ", "", ", "),
    ] {
        let items: Vec<String> = values.iter().map(|v| format!("{bullet}{v}")).collect();
        assert_all_passports(&format!("{heading}{}", items.join(separator)));
    }
}

/// The header names its own column only.
#[test]
fn a_header_does_not_vouch_for_other_columns() {
    let mut text = String::from("passport number,notes about the shipment and its handling,part\n");
    for i in 0..60 {
        text += &format!(
            "pending,{},HV{}\n",
            "left at the front desk ".repeat(3),
            8_259_791 + i
        );
    }
    let late = scan(&text)
        .into_iter()
        .filter(|m| m.span.0 > 400 && m.sub_category.ends_with("Passport"))
        .count();
    assert_eq!(late, 0);
}

// ── Values that normalization damages ───────────────────────────────────

#[test]
fn tokens_containing_separators_are_found() {
    // Split so GitHub push protection does not read them as live keys.
    for key in [
        concat!("AIza", "SyD-9tSrke72PouQ", "MnMX_a7eZSW0jkFMBWY"),
        concat!("AIza", "SyA1b2C3d4E5f6G7", "h8I9j0K-l_M2n3O4p5Q"),
    ] {
        for text in [format!("token {key} end"), format!("KEY={key}")] {
            assert_found(&text, "Google API Key");
        }
    }
    assert_found("Physical Address: 00-1B-63-84-45-E6", "MAC Address");
}

#[test]
fn aws_secrets_are_found_in_assignments() {
    let secret = ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY"].join("/");
    for (form, text) in [
        format!("AWS_SECRET_ACCESS_KEY={secret}"),
        format!("aws_secret_access_key = {secret}"),
        format!("\"SecretAccessKey\": \"{secret}\""),
        format!("secretAccessKey: '{secret}'"),
        format!("AWS key: {secret}"),
        format!("secret_key = \"{secret}\""),
        format!("accessKeyId: \"(see vault)\", key: \"{secret}\""),
        format!("User name,Secret access key\nci-deploy,{secret}\n"),
    ]
    .into_iter()
    .enumerate()
    {
        let found = scan(&text)
            .iter()
            .any(|m| m.sub_category == "AWS Secret Key" && m.text == secret);
        // The message names the form only, never the key.
        assert!(found, "form {form}");
    }
}

#[test]
fn forty_characters_are_not_enough_to_be_an_aws_secret() {
    for text in [
        "commit 7122cf2a4be5f2d29c8e51b7a6d3f0e94c1b8a75",
        "object 7122CF2A4BE5F2D29C8E51B7A6D3F0E94C1B8A75",
        "see src/components/forms/inputs/TextField2Test",
    ] {
        assert_absent(text, "AWS Secret Key");
    }
}

/// Any 30 bytes in base64 have the shape of an AWS secret, so the shape counts
/// only beside a keyword.
#[test]
fn base64_is_not_an_aws_secret_without_a_keyword() {
    let blob = ["q7Rz+Lk2Vw9XbT", "4mNc8Yp/Hs3Jd", "6FgA1uEoK5iSx"].concat();
    assert_eq!(blob.len(), 40);
    assert_absent(&format!("data {blob} end"), "AWS Secret Key");
    assert_absent(&format!("\"digest\": \"{blob}\""), "AWS Secret Key");
    assert_found(&format!("aws secret {blob} end"), "AWS Secret Key");
}
