//! The move code on the machine an identity moved from: making one, keeping it in
//! `keys/move-code.json`, showing it, and `rad backup move-code`, which shows it again.
//!
//! The file sits at mode 0600 beside the retired key, which opens the identity on its own, so
//! keeping the code there adds nothing an attacker on this machine did not already have. A
//! backup copies `keys/radicle` and `keys/radicle.pub` by name, so the file never rides into a
//! later archive.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cmd::{Ctx, rad_backup_command};
use crate::error::{Error, Result};
use crate::home::Home;
use crate::key::SecretKey;
use crate::move_code::{self, MoveCode, Parsed, RANDOM_LETTERS};
use crate::perms::MODE_SECRET;

/// The file the code is kept in, inside the keys directory.
pub const FILE_NAME: &str = "move-code.json";

/// The version of `keys/move-code.json` this tool writes and reads. A later version keeps
/// `code`, `archive` and `nid` as they are, so a reader of an older version still finds them.
const VERSION: u32 = 1;

/// Rejection sampling keeps every letter equally likely. 234 is the largest multiple of 26
/// a byte can hold, so a byte below it folds onto the alphabet evenly.
const FAIR_BYTE_LIMIT: u8 = 234;
const ALPHABET: u8 = 26;

pub fn file_path(home: &Home) -> PathBuf {
    home.keys_dir().join(FILE_NAME)
}

/// Draws a new code from the operating system's random source.
pub fn draw() -> Result<MoveCode> {
    use ssh_key::getrandom::SysRng;
    use ssh_key::rand_core::TryRng as _;

    let mut letters = Zeroizing::new([0u8; RANDOM_LETTERS]);
    // Twice what is needed, so one draw almost always suffices. A byte at or above the limit
    // is dropped, about one in ten.
    let mut pool = Zeroizing::new([0u8; RANDOM_LETTERS * 2]);
    let mut filled = 0;
    while filled < RANDOM_LETTERS {
        SysRng.try_fill_bytes(&mut *pool).map_err(|e| {
            Error::refused(
                format!("could not draw a random code from this system: {e}"),
                "run the move again. If it fails again, move without --code",
            )
        })?;
        for byte in pool.iter().filter(|byte| **byte < FAIR_BYTE_LIMIT) {
            if filled == RANDOM_LETTERS {
                break;
            }
            letters[filled] = byte % ALPHABET;
            filled += 1;
        }
    }
    Ok(MoveCode::from_letters(&letters)
        .expect("every value is a byte below 234 taken mod 26, so below 26 as from_letters asks"))
}

/// What `keys/move-code.json` says.
pub struct Kept {
    pub code: MoveCode,
    pub archive: PathBuf,
    /// The node id of the identity that move moved.
    pub nid: String,
    pub written_at: String,
    /// Whether that move retired the key here, which is false for `--keep-source`.
    pub retires_key: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Written<'a> {
    version: u32,
    code: &'a str,
    archive: &'a str,
    nid: &'a str,
    written_at: &'a str,
    #[serde(rename = "retiredKey")]
    retires_key: bool,
}

#[derive(Deserialize)]
struct Versioned {
    version: u32,
}

/// The fields read back. The code is borrowed from the buffer the file was read into, so no
/// copy of it is made, and a code written with JSON escapes (which this tool never writes)
/// fails to parse rather than being copied out to unescape it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored<'a> {
    #[serde(borrow)]
    code: &'a str,
    archive: String,
    nid: String,
    written_at: String,
    #[serde(rename = "retiredKey")]
    retires_key: bool,
}

/// Keeps `code` at `path`, at mode 0600, replacing whatever was there.
pub fn write(
    path: &Path,
    code: &MoveCode,
    archive: &Path,
    nid: &str,
    retires_key: bool,
) -> Result<()> {
    // Absolute, because `move-code` may run from another directory
    let archive = std::path::absolute(archive).map_err(|e| Error::io(archive, e))?;
    let archive = archive.to_string_lossy();
    let written_at = crate::cmd::rfc3339_stamp(jiff::Timestamp::now());
    let written = Written {
        version: VERSION,
        code: code.as_str(),
        archive: &archive,
        nid,
        written_at: &written_at,
        retires_key,
    };
    // Sized for the longest escaping JSON allows (six bytes a character) and never regrown,
    // so no copy of the code is left behind unwiped
    let mut text = Zeroizing::new(Vec::with_capacity(
        256 + 6 * (code.as_str().len() + archive.len() + nid.len() + written_at.len()),
    ));
    serde_json::to_writer_pretty(&mut *text, &written)?;
    text.push(b'\n');
    crate::perms::write_atomically(path, &text, MODE_SECRET)
}

/// Reads `keys/move-code.json`. A file written by a newer version is refused, because
/// misreading it could show the wrong code. `None` when there is no file.
pub fn read(path: &Path) -> Result<Option<Kept>> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => Zeroizing::new(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io(path, e)),
    };
    // Where it failed and not serde's own message, which can quote the code
    let malformed = |e: serde_json::Error| Error::Malformed {
        path: path.to_path_buf(),
        reason: format!(
            "not a move code file this version can read (line {}, column {})",
            e.line(),
            e.column()
        ),
    };
    // The version is read alone first, so a newer file is named as newer and not as damaged
    let versioned: Versioned = serde_json::from_slice(&bytes).map_err(malformed)?;
    if versioned.version > VERSION {
        return Err(Error::refused(
            format!("{} was written by a newer radicle-backup", path.display()),
            "update radicle-backup",
        ));
    }
    let stored: Stored<'_> = serde_json::from_slice(&bytes).map_err(malformed)?;
    let Parsed::Code(code) = move_code::parse(stored.code) else {
        return Err(Error::Malformed {
            path: path.to_path_buf(),
            reason: "it holds no valid move code".to_string(),
        });
    };
    Ok(Some(Kept {
        code,
        archive: PathBuf::from(stored.archive),
        nid: stored.nid,
        written_at: stored.written_at,
        retires_key: stored.retires_key,
    }))
}

/// Deletes a kept code of the identity `nid`, so `move-code` never shows the code of an
/// archive an earlier move wrote. A code another identity's move left is kept.
pub fn clear_for(path: &Path, nid: &str) -> Result<()> {
    match read(path)? {
        None => Ok(()),
        Some(kept) if kept.nid != nid => Ok(()),
        Some(_) => std::fs::remove_file(path).map_err(|e| Error::io(path, e)),
    }
}

/// When a kept code was written, as a reader wants to see it, if the file says so readably.
pub fn when(written_at: &str) -> Option<String> {
    let at = written_at.parse::<jiff::Timestamp>().ok()?;
    Some(at.strftime("%Y-%m-%d %H:%M UTC").to_string())
}

/// Shows `code` as a QR code, then as text on stdout.
///
/// The QR code is drawn only for a terminal and never under `--quiet`, so a script gets the
/// code alone on stdout. A QR code that cannot be drawn is reported and the text still prints,
/// because by now the key may already be retired.
pub fn show(ctx: &Ctx, code: &MoveCode) -> Result<()> {
    if ctx.term.shows_pictures() {
        match draw_qr(code, ctx.term.uses_colour()) {
            Ok(drawn) => ctx.term.picture(&drawn),
            Err(e) => ctx.term.warn(&format!("could not draw the QR code: {e}")),
        }
        ctx.term.blank();
    }
    ctx.term.print(code.as_str())
}

/// The bare code as a QR code at error correction level Q, which survives the gaps a terminal
/// font leaves between lines. The bare code is version 3, so the drawing is 37 columns by 19
/// lines with its quiet zone, which fits any terminal.
///
/// With colour on, dark modules are drawn on a forced light ground, so the code reads the same
/// in a dark terminal. Without it, a dark terminal shows the code inverted, which a scanner
/// that also tries inverted frames (as Grove's does) still reads.
fn draw_qr(code: &MoveCode, uses_colour: bool) -> Result<Zeroizing<String>> {
    use qrcode::render::unicode::Dense1x2;
    use qrcode::{EcLevel, QrCode};

    // Black on bright white, then reset
    const PAINT: &str = "\x1b[30;107m";
    const RESET: &str = "\x1b[0m";

    let qr = QrCode::with_error_correction_level(code.as_str().as_bytes(), EcLevel::Q)
        .map_err(|e| Error::Age(e.to_string()))?;
    // `qrcode` keeps unwiped copies of the drawing in its own buffers, as SECURITY.md says of
    // the recovery sheet. The drawing this code holds is wiped.
    let drawn = Zeroizing::new(qr.render::<Dense1x2>().build());
    if !uses_colour {
        return Ok(drawn);
    }
    let lines = drawn.lines().count();
    let mut painted = Zeroizing::new(String::with_capacity(
        drawn.len() + lines * (PAINT.len() + RESET.len() + 1),
    ));
    for (at, line) in drawn.lines().enumerate() {
        if at > 0 {
            painted.push('\n');
        }
        painted.push_str(PAINT);
        painted.push_str(line);
        painted.push_str(RESET);
    }
    Ok(painted)
}

/// `rad backup move-code`: the last move's code again, with the archive it opens.
pub fn run(ctx: &Ctx) -> Result<()> {
    if ctx.global.json {
        return Err(Error::refused(
            "move-code shows a code for a person to scan",
            "run it without --json",
        ));
    }
    let path = file_path(&ctx.home);
    let Some(kept) = read(&path)? else {
        return Err(Error::refused(
            "this machine has no move code",
            format!("`{}` makes one", rad_backup_command(ctx, "move --code")),
        ));
    };
    if kept.retires_key {
        refuse_while_the_moved_key_is_back(ctx, &kept)?;
    }

    ctx.term
        .headline(&format!("move code for {}", kept.archive.display()));
    ctx.term.hint(&match when(&kept.written_at) {
        Some(when) => format!("made by `rad backup move --code` on {when}"),
        None => "made by `rad backup move --code`".to_string(),
    });
    if !matches!(kept.archive.try_exists(), Ok(true)) {
        ctx.term.warn(&format!(
            "the archive is no longer at {}",
            kept.archive.display()
        ));
        ctx.term
            .detail("if you moved or copied it, this code still opens it");
    }
    ctx.term.blank();
    show(ctx, &kept.code)
}

/// Refuses while `keys/radicle` holds the key the move retired. Then the move did not finish,
/// or it was undone, and an import of its archive elsewhere would make the identity diverge.
///
/// The node id comes from the public half an OpenSSH private key file carries in clear, so no
/// passphrase is asked. `keys/radicle.pub` plays no part, because a finished move leaves it in
/// place and a user who puts the key back manually may copy only the secret file.
fn refuse_while_the_moved_key_is_back(ctx: &Ctx, kept: &Kept) -> Result<()> {
    let key = ctx.home.secret_key();
    match std::fs::symlink_metadata(&key) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        // Anything else at that name may be the moved key, so it is read below
        _ => {}
    }
    let nid = SecretKey::read(&key)
        .and_then(|secret| secret.identity())
        .map(|identity| identity.node_id());
    match nid {
        Ok(nid) if nid != kept.nid => Ok(()),
        Ok(_) => {
            let alias = ctx
                .home
                .read_alias()
                .ok()
                .flatten()
                .unwrap_or_else(|| "your identity".to_string());
            let alias = crate::term::visible(&alias);
            Err(Error::refused(
                format!(
                    "the key that move retires is still at {}, so the move did not finish or \
                     was undone",
                    key.display()
                ),
                format!(
                    "run the move again. Importing that archive elsewhere would make {alias} diverge"
                ),
            ))
        }
        Err(e) => Err(Error::refused(
            format!(
                "{} is there, but which identity it holds could not be read: {}",
                key.display(),
                e.one_line()
            ),
            "if it is the key that move retired, the move did not finish. Otherwise move it \
             aside and run this again",
        )),
    }
}
