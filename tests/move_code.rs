//! The move code grammar against `tests/fixtures/move-code-vectors.json`, which Grove copies with
//! `src/move_code.rs` and runs against its copy, so both readers parse a typed code the same way.

use std::path::Path;

use radicle_backup::move_code::{self, MOVE_CODE_WORK_FACTOR, MoveCode, Parsed, RANDOM_LETTERS};
use serde_json::Value;
use zeroize::Zeroizing;

fn vectors() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/move-code-vectors.json");
    let text = std::fs::read_to_string(&path).expect("the vectors are in the checkout");
    serde_json::from_str(&text).expect("the vectors are JSON")
}

fn text_of<'a>(vector: &'a Value, field: &str) -> &'a str {
    vector[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} is a string in {vector}"))
}

#[test]
fn every_vector_parses_to_what_it_expects() {
    let vectors = vectors();
    assert_eq!(
        vectors["workFactor"].as_u64(),
        Some(u64::from(MOVE_CODE_WORK_FACTOR))
    );
    let cases = vectors["parse"].as_array().expect("parse is a list");
    assert!(!cases.is_empty(), "no parse vector was read");
    for vector in cases {
        let input = text_of(vector, "input");
        match (text_of(vector, "expect"), move_code::parse(input)) {
            ("code", Parsed::Code(code)) => {
                assert_eq!(code.as_str(), text_of(vector, "code"), "{vector}");
            }
            ("typo", Parsed::Typo { groups }) => {
                let expected: Vec<u8> = serde_json::from_value(vector["groups"].clone())
                    .expect("groups is a list of numbers");
                assert_eq!(groups, expected, "{vector}");
            }
            ("not-a-code", Parsed::NotACode) => {}
            (expected, parsed) => panic!("{vector} expected {expected}, parsed {parsed:?}"),
        }
    }
}

#[test]
fn random_letters_become_the_code_with_its_check_letters() {
    let vectors = vectors();
    let codes = vectors["codes"].as_array().expect("codes is a list");
    assert!(!codes.is_empty(), "no code vector was read");
    for vector in codes {
        let letters: Zeroizing<[u8; RANDOM_LETTERS]> = Zeroizing::new(
            serde_json::from_value(vector["letters"].clone())
                .expect("letters is a list of 28 numbers"),
        );
        let code = MoveCode::from_letters(&letters).expect("every letter is in range");
        assert_eq!(code.as_str(), text_of(vector, "code"), "{vector}");
        assert!(
            matches!(move_code::parse(code.as_str()), Parsed::Code(_)),
            "{vector}"
        );
    }
    let mut out_of_range = Zeroizing::new([0; RANDOM_LETTERS]);
    out_of_range[RANDOM_LETTERS - 1] = 26;
    assert!(MoveCode::from_letters(&out_of_range).is_none());
}
