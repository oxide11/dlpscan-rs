//! Keyword fixes from the context-keyword review: labels that were missing,
//! words that activated the wrong pattern, and the rules that decide which
//! keyword is near enough and which pattern it names.

use siphon::scanner::scan_text;

fn labels(text: &str) -> Vec<String> {
    scan_text(text)
        .expect("scan")
        .into_iter()
        .map(|m| m.sub_category)
        .collect()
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
fn assert_only(text: &str, want: &str) {
    let got = labels(text);
    assert!(
        !got.is_empty() && got.iter().all(|l| l == want),
        "want only {want} in {text:?}, got {got:?}"
    );
}

#[track_caller]
fn assert_nothing(text: &str) {
    let got = labels(text);
    assert!(got.is_empty(), "want nothing in {text:?}, got {got:?}");
}

#[test]
fn native_labels() {
    assert_found("IČO: 50587824", "Czech ICO");
    assert_found("EMŠO: 0810047004625", "Slovenia EMSO");
    assert_found("Řidičský průkaz: PV043418", "Czech DL");
    assert_found("Vezetői engedély száma: FB770242", "Hungary DL");
    assert_found(
        "Seria i numer dowodu osobistego: WNX064073",
        "Poland ID Card",
    );
    assert_found("Broj vozačke dozvole: 42410437", "Croatia DL");
    assert_found("Paspoortnummer: PGQW06844", "Netherlands Passport");
    assert_found("Útlevélszám: ZF1197015", "Hungary Passport");
    assert_found("No. K/P: 730931405264", "Malaysia MyKad");
    assert_found("Identiteitsnommer: 5712220706126", "South Africa ID");
    assert_found("رقم السجل المدني: 2926763266", "Saudi Arabia National ID");
    assert_found("Số định danh cá nhân: 589111826605", "Vietnam CCCD");
    assert_found("Geboortedatum: 08-07/1961", "Date of Birth");
}

#[test]
fn case_forms_beyond_lower_upper_and_title() {
    // Sentence case, and Greek capitals written without accents.
    assert_found("Αριθμός ταυτότητας: ΑΒ123456", "Greece ID Card");
    assert_found("ΑΡΙΘΜΟΣ ΤΑΥΤΟΤΗΤΑΣ: AB123456", "Greece ID Card");
    assert_found("Лична карта №: 879244041", "Bulgaria ID Card");
    // Turkish capital dotted I.
    assert_found("T.C. KİMLİK NO: 10000000146", "Turkey TC Kimlik");
}

#[test]
fn hebrew_and_arabic_prefixes() {
    // "and identity number": the conjunction is written joined to the word.
    assert_found("ומספר זהות: 705760353", "Israel Teudat Zehut");
}

#[test]
fn hyphenated_keywords_in_field_names() {
    assert_found(r#"{"steuer_id": "74310835927"}"#, "Germany Tax ID");
    assert_found(r#"{"id_kood": "55205029801"}"#, "Estonia Isikukood");
}

#[test]
fn window_measured_from_the_keyword_edge_facing_the_value() {
    // A long label used up a window measured from its first byte.
    assert_found(
        "social security number ---------------------------- 633828174",
        "USA SSN",
    );
    assert_found(
        "Steueridentifikationsnummer Nationality           Date of issue\n\
         74310835927                 FRENCH                01 JAN 2020",
        "Germany Tax ID",
    );
}

#[test]
fn words_that_are_not_labels() {
    // German "never", English "itinerary" and "separate".
    assert_nothing("Ich war nie dort, Ticket 4421 X1234567L");
    assert_nothing("Your itinerary 9xx: 912-70-1234");
    assert_nothing("See the separate SIPHON_CORS_ORIGINS list");
}

#[test]
fn translations_belong_to_their_own_country() {
    // A German Steuernummer is not a Thai tax ID.
    assert_nothing("Steuernummer: 1234567890123");
}

#[test]
fn the_rarer_keyword_decides_between_patterns() {
    assert_only("Ohio driver license number: QT919632", "Ohio DL");
    assert_only("Texas drivers license number: 65948054", "Texas DL");
    // Date of Birth, not the generic date with the same keywords.
    assert_only("date of birth: 04/12/1985", "Date of Birth");
}

#[test]
fn mc_at_the_start_of_a_line() {
    assert_found("MC: 5555555555554444", "MasterCard");
}
