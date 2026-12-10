//! Move codes: the random secret `rad backup move --code` seals an archive with, so the device
//! the identity moves to reads 35 letters off the terminal (or scans them) rather than typing a
//! passphrase somebody invented on the other machine.
//!
//! A code is 7 groups of 5 capital letters joined by `-`, such as
//! `JYYWD-LNRXA-IUUTS-YKVZI-AYHXT-GXGHV-HFIFF`. The first four letters of a group are random and
//! the fifth is that group's check letter, so a typo names its group. That canonical form,
//! exactly, is the age passphrase, so `age -d` opens the archive given the code as printed.
//!
//! An archive sealed with a code asks for scrypt work factor [`MOVE_CODE_WORK_FACTOR`], which no
//! archive age timed itself sits at, because age's timing starts at 10. A reader parses what was
//! typed only at that factor, and passes it on as typed at any other. The code's 131 random bits
//! carry the security, so the low factor costs nothing.
//!
//! This file depends on nothing in this crate, because Grove builds a verbatim copy of it until
//! it pins a release that carries it, and checks the copy's bytes against this file.

use std::fmt;

use zeroize::Zeroizing;

/// The scrypt work factor that marks an archive as sealed with a move code. Factors 1 to 7 and 9
/// are reserved for later code grammars, and a reader treats them as passphrase archives.
pub const MOVE_CODE_WORK_FACTOR: u8 = 8;

/// The random letters a code is made of, before the check letters are added.
pub const RANDOM_LETTERS: usize = GROUPS * RANDOM_PER_GROUP;

const GROUPS: usize = 7;
const RANDOM_PER_GROUP: usize = 4;
const GROUP_LETTERS: usize = RANDOM_PER_GROUP + 1;
const LETTERS: usize = GROUPS * GROUP_LETTERS;
const CANONICAL_LENGTH: usize = LETTERS + GROUPS - 1;
const ALPHABET: u32 = 26;

/// A move code in its canonical form, the exact age passphrase. Its `Debug` hides the letters.
pub struct MoveCode {
    canonical: Zeroizing<String>,
}

impl MoveCode {
    /// Builds a code from 28 random letter values, each 0 (`A`) to 25 (`Z`), and adds the check
    /// letters. `None` when a value is 26 or above, because folding it into range would make some
    /// letters likelier than others. The values arrive in the caller's `Zeroizing` buffer, so no
    /// copy of them is made here.
    pub fn from_letters(letters: &Zeroizing<[u8; RANDOM_LETTERS]>) -> Option<Self> {
        if letters.iter().any(|value| u32::from(*value) >= ALPHABET) {
            return None;
        }
        let mut canonical = Zeroizing::new(String::with_capacity(CANONICAL_LENGTH));
        let (groups, _) = letters.as_chunks::<RANDOM_PER_GROUP>();
        for (index, random) in groups.iter().enumerate() {
            if index > 0 {
                canonical.push('-');
            }
            for value in random {
                canonical.push(char::from(b'A' + value));
            }
            canonical.push(char::from(b'A' + check_letter(index, random)));
        }
        Some(Self { canonical })
    }

    /// The canonical form: seven groups in capitals joined by `-`, 41 characters.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

impl fmt::Debug for MoveCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("MoveCode(..)")
    }
}

/// What a typed or scanned text turned out to be.
#[derive(Debug)]
pub enum Parsed {
    /// A code whose every group passes its check.
    Code(MoveCode),
    /// The shape of a code with at least one group failing its check, numbered from 1 in the
    /// order they appear.
    Typo { groups: Vec<u8> },
    /// Not the shape of a code, so the text is a passphrase and goes to scrypt as typed.
    NotACode,
}

/// Reads a code the way a person types one: in any case, with or without dashes, spaces or line
/// breaks, and with `0` for `O` or `1` for `I`. Everything but ASCII letters and digits is
/// dropped. When 35 remain, each group is checked, a group holding any other digit failing.
pub fn parse(input: &str) -> Parsed {
    // Never regrown, so no copy of the letters is left behind unwiped
    let mut letters = Zeroizing::new(Vec::with_capacity(LETTERS));
    for byte in input.bytes() {
        let byte = match byte.to_ascii_uppercase() {
            b'0' => b'O',
            b'1' => b'I',
            other => other,
        };
        if !byte.is_ascii_alphanumeric() {
            continue;
        }
        if letters.len() == LETTERS {
            return Parsed::NotACode;
        }
        letters.push(byte);
    }
    if letters.len() != LETTERS {
        return Parsed::NotACode;
    }
    let (groups, _) = letters.as_chunks::<GROUP_LETTERS>();
    let mut typos = Vec::new();
    for (index, group) in groups.iter().enumerate() {
        if !is_sound(index, group) {
            typos.push(u8::try_from(index + 1).expect("a code has seven groups"));
        }
    }
    if !typos.is_empty() {
        return Parsed::Typo { groups: typos };
    }
    let mut canonical = Zeroizing::new(String::with_capacity(CANONICAL_LENGTH));
    for (index, group) in groups.iter().enumerate() {
        if index > 0 {
            canonical.push('-');
        }
        canonical.extend(group.iter().copied().map(char::from));
    }
    Parsed::Code(MoveCode { canonical })
}

/// Whether a group of five capitals ends in the check letter of its first four.
fn is_sound(index: usize, group: &[u8; GROUP_LETTERS]) -> bool {
    if !group.iter().all(u8::is_ascii_uppercase) {
        return false;
    }
    let values: [u8; RANDOM_PER_GROUP] = std::array::from_fn(|at| group[at] - b'A');
    group[RANDOM_PER_GROUP] == b'A' + check_letter(index, &values)
}

/// Luhn mod 26 over the group's index (0 for group 1) and its four random values. Walking from
/// the rightmost value leftwards, every other value is doubled starting with the rightmost, and
/// a doubled value `v` counts as `v / 26 + v % 26`. The index in the sum makes a swap of two
/// whole groups fail both.
fn check_letter(index: usize, random: &[u8; RANDOM_PER_GROUP]) -> u8 {
    let index = u8::try_from(index).expect("a code has seven groups");
    let sum: u32 = std::iter::once(index)
        .chain(random.iter().copied())
        .rev()
        .enumerate()
        .map(|(from_the_right, value)| {
            let value = u32::from(value);
            if from_the_right % 2 == 0 {
                let doubled = value * 2;
                doubled / ALPHABET + doubled % ALPHABET
            } else {
                value
            }
        })
        .sum();
    u8::try_from((ALPHABET - sum % ALPHABET) % ALPHABET).expect("a value mod 26 fits in a byte")
}
