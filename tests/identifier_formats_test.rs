//! Genuine values and labels that used to be missed: identifiers outside the
//! common form, keywords written as field names, and passwords in data files.

use siphon::scanner::scan_text;
use siphon::Match;

fn scan(text: &str) -> Vec<Match> {
    scan_text(text).expect("scan")
}

#[track_caller]
fn assert_found(text: &str, want: &str) {
    let got: Vec<String> = scan(text).into_iter().map(|m| m.sub_category).collect();
    assert!(
        got.iter().any(|l| l == want),
        "want {want} in {text:?}, got {got:?}"
    );
}

#[track_caller]
fn assert_absent(text: &str, unwanted: &str) {
    let got: Vec<String> = scan(text).into_iter().map(|m| m.sub_category).collect();
    assert!(
        got.iter().all(|l| l != unwanted),
        "{unwanted} in {text:?}, got {got:?}"
    );
}

// ── Identifiers ─────────────────────────────────────────────────────────

#[test]
fn identifiers_issued_to_non_residents_and_businesses() {
    // BIS number: 1985-07-30 with the month raised by 40 and by 20.
    assert_found("rijksregisternummer 854730-033 17", "Belgium NRN");
    assert_found("rijksregisternummer 852730-033 71", "Belgium NRN");
    // Coordination number: Skatteverket's example date, 3 October 1970.
    assert_found("personnummer 701063-2391", "Sweden PIN");
    assert_found("DEA number F91234563", "DEA Number");
}

#[test]
fn hong_kong_id_is_reported_whole() {
    let found = scan("HKID: A123456(3), issued 2019");
    assert!(
        found
            .iter()
            .any(|m| m.sub_category == "Hong Kong ID" && m.text == "A123456(3)"),
        "{found:?}"
    );
}

/// The letter O in the country code sits beside digits, where normalization
/// reads it as a zero.
#[test]
fn ibans_whose_country_code_ends_in_o() {
    assert_found("IBAN: NO9386011117947", "IBAN Generic");
    assert_found("IBAN: NO93 8601 1117 947", "IBAN Generic");
    assert_found("IBAN: JO94CBJO0010000000000131000302", "IBAN Generic");
    assert_absent("IBAN: NO9386011117948", "IBAN Generic");
}

#[test]
fn a_vin_without_a_check_digit_needs_a_keyword() {
    assert_found("Fahrgestellnummer: WVWZZZ1JZXW000001", "VIN");
    assert_absent("Ref WVWZZZ1JZXW000001 shipped", "VIN");
    // North American numbers always carry one, so a wrong digit is an error.
    assert_absent("VIN: 1HGCM82643A004352", "VIN");
}

#[test]
fn a_korean_number_with_random_digits_needs_a_keyword() {
    assert_found("주민등록번호: 201105-3847261", "South Korea RRN");
    assert_absent("batch 201105-3847261 done", "South Korea RRN");
    assert_absent("주민등록번호: 201305-3847261", "South Korea RRN");
    // Born before October 2020: the check digit still applies.
    assert_absent("주민등록번호: 900101-1234569", "South Korea RRN");
    assert_absent("주민등록번호: 200905-3847261", "South Korea RRN");
}

/// The keyword stands in for the check digit, so the score stays below that of
/// a value whose check digit matches.
#[test]
fn an_unproven_value_scores_below_a_proven_one() {
    let score = |text: &str| {
        scan(text)
            .iter()
            .find(|m| m.sub_category == "VIN")
            .map(|m| m.confidence)
            .expect("VIN")
    };
    assert!(score("VIN: WVWZZZ1JZXW000001") < score("VIN: 1HGCM82633A004352"));
}

// ── Field names ─────────────────────────────────────────────────────────

#[test]
fn keywords_match_however_a_field_name_joins_them() {
    for name in [
        "passport_number",
        "PASSPORT_NUMBER",
        "passport-number",
        "passportNumber",
        "PassportNumber",
        "employee_passport_number",
        "employeePassportNumber",
    ] {
        for text in [
            format!("{name}: HV8259791"),
            format!("\"{name}\": \"HV8259791\""),
            format!("{name},name\nHV8259791,Ada\n"),
        ] {
            let got = scan(&text);
            assert!(
                got.iter().any(|m| m.sub_category.ends_with("Passport")),
                "{text:?} → {got:?}"
            );
        }
    }
}

/// Inside `alaska_dl` the "dl" is part of the phrase, as it is in "Alaska DL",
/// not the bare "dl" that every state lists.
#[test]
fn a_field_name_keeps_the_meaning_of_its_phrase() {
    for name in ["alaska dl", "alaska_dl", "alaskaDl", "ALASKA_DL"] {
        let got: Vec<String> = scan(&format!("{name}: 1234567"))
            .into_iter()
            .map(|m| m.sub_category)
            .collect();
        assert_eq!(got, ["Alaska DL"], "{name}");
    }
}

/// A random token changes case all the time. Its pieces are not words.
#[test]
fn a_random_token_is_not_a_field_name() {
    for token in ["q7RzPassportNumber4mNc81", "aPassportNumberB"] {
        let got = scan(&format!("{token}: HV8259791"));
        assert!(
            got.iter().all(|m| !m.sub_category.ends_with("Passport")),
            "{token} → {got:?}"
        );
    }
}

// ── Passwords ───────────────────────────────────────────────────────────

#[test]
fn passwords_in_data_files_and_other_languages() {
    let value = ["Blue7", "Kettle!x"].concat();
    for (form, text) in [
        format!("\"password\": \"{value}\""),
        format!("'password': '{value}'"),
        format!("<password>{value}</password>"),
        format!("<db:dbPassword>{value}</db:dbPassword>"),
        format!("DB_PASS={value}"),
        format!("dbPass: {value}"),
        format!("Passwort: {value}"),
        format!("mot de passe : {value}"),
        format!("mot_de_passe={value}"),
        format!("contraseña: {value}"),
        format!("senha: {value}"),
    ]
    .into_iter()
    .enumerate()
    {
        let found = scan(&text).iter().any(|m| {
            m.sub_category == "Generic Secret Assignment" && m.text.contains(value.as_str())
        });
        // The message names the form only, never the value.
        assert!(found, "form {form}");
    }
}

#[test]
fn words_that_only_contain_a_password_label() {
    for text in [
        "compass: north-east-by-9",
        "bypass: valve-4711-open",
        "resenha: filme-brasileiro-2024",
        "raw_pass: requires_separator(pattern),",
        "<password>${DB}</password>",
    ] {
        assert_absent(text, "Generic Secret Assignment");
    }
}

// ── Values the decoder used to rewrite ──────────────────────────────────

#[test]
fn card_numbers_that_look_like_hex_are_found() {
    // These hex-decode to printable text, and the decoder replaced them.
    assert_found("Card number: 4163566066576021", "Visa");
    assert_found("Card on file 4230237221315254 thanks", "Visa");
}

// ── Validator review ────────────────────────────────────────────────────

#[test]
fn identifiers_the_validators_rejected() {
    // Argentina: a check value of 10 is written 9; type 34 exists.
    assert_found("cuil: 20-80461987-9 end", "Argentina CUIL/CUIT");
    assert_found("cuil: 34-83736848-2 end", "Argentina CUIL/CUIT");
    // Belgium: birth date not known (month or day 00).
    assert_found("rijksregisternummer: 71.00.00-429.92 end", "Belgium NRN");
    assert_found("rijksregisternummer: 73.20.00-834.63 end", "Belgium NRN");
    // Brazil: the alphanumeric CNPJ, issued since July 2026.
    assert_found("cnpj: 37.6HS.CU7/PM9Q-89 end", "Brazil CNPJ");
    // DEA registrant letters S, T and U.
    assert_found("dea: SP7434498 end", "DEA Number");
    // South Africa: citizenship digit 2 (refugee).
    assert_found("south african id: 2909112830286 end", "South Africa ID");
    // IBAN registry countries that were missing (Burundi).
    assert_found("IBAN BI54 SMRJ 9528 3699 1146 8266 755", "IBAN Generic");
}

#[test]
fn identifiers_the_regexes_could_not_match() {
    // Fedwire IMAD is 22 characters.
    assert_found("imad: 20220504B1QGC250364498 end", "Fedwire IMAD");
    // France NIR: sex digit 3-8 forms and months outside 01-12.
    assert_found("insee: 865116989595894 end", "France NIR");
    assert_found("insee: 254622487270230 end", "France NIR");
    // Italy: omocodia, letters standing in for digits.
    assert_found(
        "codice fiscale: RIHXOSULC26DQ31Q end",
        "Italy Codice Fiscale",
    );
    // Sweden: the 12-digit form with the century.
    assert_found("personnummer: 19280167-7721 end", "Sweden PIN");
    assert_found("personnummer: 192801677721 end", "Sweden PIN");
    // MICR: the transit and dash symbols.
    assert_found("micr: ⑈306455812⑈ 9577123682⑉ 8120 end", "MICR Line");
    assert_found("⑆021000021⑆ 123456789⑈ 0123", "MICR Line");
    // UK postcode GIR 0AA, email on a newer TLD.
    assert_found("postcode: GIR 0AA end", "UK Postcode");
    assert_found("email: jane.doe@example-corp.london end", "Email Address");
    // Passwords of 8-11 characters that mix kinds of character.
    assert_found("password = \"Summer287!\"", "Generic Secret Assignment");
}

#[test]
fn checks_that_were_too_loose() {
    // An uppercase hash is not a loan identifier: a ULI opens with an LEI.
    assert_absent(
        "hash 5FECEB66FFC86F38D952786C6D696C79 ok",
        "Universal Loan Identifier",
    );
    // An IMAD-shaped reference with no keyword is not reported.
    assert_absent("Ref 20250311QX7Z1KPA123456 ok", "Fedwire IMAD");
}
