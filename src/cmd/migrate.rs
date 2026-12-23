//! Moving an identity to another machine.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::cli::{Create, Migrate, TierArg, Verify};
use crate::cmd::{Ctx, backup, move_code, rad_backup_command, rad_command, verify};
use crate::crypt::{ARCHIVE_PASSPHRASE_ENV, MOVE_WORK_FACTOR};
use crate::error::{Error, Result};
use crate::move_code::MoveCode;
use crate::perms::MODE_DOC;
use crate::term::{self, Mark};

/// The file name the retired key is renamed to.
///
/// The key stays on disk, so a move that goes wrong halfway has a way back.
pub(crate) const RETIRED_KEY: &str = "radicle.retired";
const RETIRED_NOTE: &str = "RETIRED.txt";

pub fn run(ctx: &Ctx, args: &Migrate) -> Result<()> {
    // Before anything is read or written, so a refused combination changes nothing
    if args.code {
        refuse_what_a_code_cannot_take(ctx)?;
    }
    require_an_identity_this_move_can_take(ctx)?;
    refuse_an_output_that_exists(&args.output)?;

    // The node must be proven stopped before its key is retired, because a socket that could
    // not be reached is no evidence the node is down
    let state = ctx.home.probe_node_state();
    if !state.is_stopped() {
        return Err(match state.doubt() {
            Some(doubt) => Error::refused(
                format!("could not tell whether your node is running\n{doubt}"),
                "make sure your node is stopped, then run the move again",
            ),
            None => match ctx.home.borrowed_socket() {
                Some(socket) => Error::refused(
                    format!(
                        "a node is running on {}, the socket RAD_SOCKET points to",
                        socket.display()
                    ),
                    "stop that node, or unset RAD_SOCKET if that node uses other Radicle data. \
                     Then run the move again",
                ),
                None => Error::refused(
                    "your node is running",
                    format!(
                        "run `{}`, then run the move again",
                        rad_command(ctx, "node stop")
                    ),
                ),
            },
        });
    }

    let nid = crate::key::Identity::read(ctx.home.public_key())?.node_id();
    let code = match args.code {
        true => {
            if read_passphrase_in_env() {
                ctx.term.detail(&format!(
                    "{ARCHIVE_PASSPHRASE_ENV} is not used. --code encrypts the archive with a new \
                     code"
                ));
            }
            Some(move_code::draw()?)
        }
        false => None,
    };
    let seal = match &code {
        Some(code) => backup::Seal::MoveCode(code),
        // The archive's whole journey is to another machine, so it is encrypted at a factor every
        // Grove opens, rather than at what age times this machine at
        None => backup::Seal::AskedAt(MOVE_WORK_FACTOR),
    };

    let create = Create {
        output: Some(args.output.clone()),
        tier: TierArg::Full,
        repos: None,
        stdout: false,
        plaintext: false,
        recipient: Vec::new(),
        stop_node: false,
        with_node_db: true,
        keep: None,
        dry_run: false,
    };
    let purpose = match args.keep_source {
        true => backup::Purpose::MoveKeepingSource,
        false => backup::Purpose::Move,
    };
    let outcome = backup::run(ctx, &create, purpose, seal)?;
    let archive = outcome.path.ok_or_else(|| {
        Error::refused(
            "a move needs an archive on disk",
            "give a path to write it to",
        )
    })?;

    // An archive the move did not commit to is deleted: it says the key here was retired, and
    // a code archive opens with nothing once its code is gone
    if let Err(e) = commit(
        ctx,
        args,
        &archive,
        outcome.is_incomplete,
        code.as_ref(),
        &nid,
    ) {
        discard(ctx, &archive);
        return Err(e);
    }
    // Only now, so `diff`, `doctor` and the archive directory never name an archive a move
    // that stopped has deleted
    if let Some(record) = &outcome.record {
        backup::remember(ctx, record);
    }

    // The archive includes no timer, so without these lines the new machine takes no backups
    // and nothing says so
    let scheduled = crate::cmd::schedule::backs_up_from_env(ctx.home.path());
    if scheduled && !args.keep_source {
        ctx.term.warn(
            "the backup timer on this machine has no key to back up now. To turn it off, run:",
        );
        ctx.term.command(&rad_backup_command(ctx, "schedule --off"));
    }

    ctx.term.blank();
    ctx.term.closing(Mark::Ok, "your identity is ready to move");
    let file_name = archive.file_name().unwrap_or_default().to_string_lossy();
    let restore = format!("rad backup restore {}", term::shell_word(&file_name));
    match &code {
        Some(_) => {
            ctx.term
                .next_step(&format!("copy {file_name} to the other machine"));
            ctx.term.next_step(match ctx.term.shows_pictures() {
                true => {
                    "to open it there in Grove, pick the file, then scan the QR code below or \
                     type the code"
                }
                false => "to open it there in Grove, pick the file, then type the code below",
            });
            ctx.term
                .next_step("to open it there with rad, run this and type the code when it asks:");
        }
        None => {
            ctx.term.next_step(&format!(
                "copy {file_name} to the other machine. Then run this there:"
            ));
        }
    }
    ctx.term.passing_command(&restore);
    ctx.term
        .hint("the restore brings back your identity, policies and repositories");
    ctx.term.hint(
        "it compares them with the network first and warns about any repository you should not \
         write to yet",
    );
    if scheduled {
        ctx.term.hint(
            "your backup timer is not in it. Run `rad backup schedule` there with the flags you used \
             here",
        );
    }

    if let Some(code) = &code {
        ctx.term.blank();
        ctx.term.headline("the move code");
        ctx.term.hint(&format!(
            "only this code opens the archive. `{}` shows it again on this machine",
            rad_backup_command(ctx, "move-code")
        ));
        ctx.term.blank();
        // The key is retired and the code is kept, so a failed print fails nothing: the move
        // is done, and the line below says where the code is
        if let Err(e) = move_code::show(ctx, code) {
            ctx.term.warn(&format!("could not print the code: {e}"));
            ctx.term.detail(&format!(
                "run `{}` to see it. The move itself finished",
                rad_backup_command(ctx, "move-code")
            ));
        }
    }
    Ok(())
}

/// The steps from the written archive to the retired key, in an order that never retires the
/// key before its code is kept, and never keeps a code the user did not commit to.
///
/// A run killed before the retire confirm leaves no kept code, so a code archive is one nobody
/// can open, which is inert. A run killed between keeping the code and the rename leaves the
/// code beside a live key, which `rad backup move-code` refuses to show.
fn commit(
    ctx: &Ctx,
    args: &Migrate,
    archive: &Path,
    is_incomplete: bool,
    code: Option<&MoveCode>,
    nid: &str,
) -> Result<()> {
    // `backup` carries on past a repository it cannot bundle. A move retires the key here, so
    // an archive missing repositories must not be the one the key is retired against.
    if is_incomplete {
        return Err(Error::refused(
            "the move stopped because the archive may be missing repositories",
            "fix what the backup reported above, then run the move again",
        ));
    }

    ctx.term
        .step("checking the archive before retiring the key on this machine");
    let secret = code.map(|code| Zeroizing::new(code.as_str().to_string()));
    let report = verify::check(
        ctx,
        &Verify {
            target: crate::cli::ArchiveArg {
                archive: Some(archive.to_path_buf()),
            },
            deep: true,
        },
        secret.as_ref(),
    )?;
    if !report.passed() {
        for problem in &report.problems {
            ctx.term.fail(problem);
        }
        return Err(Error::refused(
            "the archive failed its check. The key on this machine was not changed",
            "fix the problems above, then run the move again",
        ));
    }
    ctx.term.ok("the archive can restore your identity");

    if args.keep_source {
        ctx.term
            .warn("--keep-source: this machine still has a usable key for your identity");
        ctx.term.detail(
            "never run a node on both machines, or the network will see your identity diverge",
        );
    } else {
        confirm_retire(ctx, archive, code.is_some())?;
    }

    // Kept only now that the user said yes, and before the rename, so no kill leaves a retired
    // key with no code. Every retiring move clears an older code of this identity, so
    // `move-code` never shows the code of an archive an earlier move wrote.
    let kept_at = move_code::file_path(&ctx.home);
    match code {
        Some(code) => {
            move_code::write(&kept_at, code, archive, nid, !args.keep_source).map_err(|e| {
                Error::refused(
                    format!(
                        "could not keep the code in {}: {}",
                        kept_at.display(),
                        cause(&e, &kept_at)
                    ),
                    match is_out_of_space(&e) {
                        true => "free some space, then run the move again",
                        false => "fix what stopped the write, then run the move again",
                    },
                )
            })?
        }
        // A `--keep-source` move leaves the key live, so a code kept beside it stays usable
        None if args.keep_source => {}
        None => move_code::clear_for(&kept_at, nid).map_err(|e| {
            Error::refused(
                format!(
                    "could not clear {}: {}",
                    kept_at.display(),
                    cause(&e, &kept_at)
                ),
                "move that file aside, then run the move again",
            )
        })?,
    }

    if !args.keep_source
        && let Err(e) = retire(ctx, archive, code.is_some())
    {
        // The code would open an archive this move is deleting
        if code.is_some()
            && let Err(e) = std::fs::remove_file(&kept_at)
        {
            ctx.term
                .warn(&format!("could not delete {}: {e}", kept_at.display()));
            ctx.term
                .detail("it holds the code of an archive this move deleted. Delete it yourself");
        }
        return Err(e);
    }
    Ok(())
}

/// Deletes an archive the move did not commit to, and the note beside it.
fn discard(ctx: &Ctx, archive: &Path) {
    let mut is_archive_gone = true;
    for path in [
        archive.to_path_buf(),
        crate::archives::sidecar_path(archive),
    ] {
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                is_archive_gone &= path != archive;
                ctx.term
                    .warn(&format!("could not delete {}: {e}", path.display()));
                ctx.term.detail(
                    "the move did not finish, so this file is of no use. Delete it yourself",
                );
            }
        }
    }
    if is_archive_gone {
        ctx.term.step(&format!(
            "deleted {}, because the move did not finish",
            archive.display()
        ));
    }
}

/// Refuses an archive path that already names a file. A move that stops deletes the archive
/// it wrote, and over an existing file that would delete the user's older archive with it.
/// A directory is fine, because the archive gets a new name inside it.
fn refuse_an_output_that_exists(output: &Path) -> Result<()> {
    match std::fs::symlink_metadata(output) {
        Ok(meta) if meta.is_dir() || (meta.is_symlink() && output.is_dir()) => Ok(()),
        Ok(_) => Err(Error::refused(
            format!("{} already exists", output.display()),
            "give a path that does not exist yet, or move that file aside",
        )),
        Err(_) => Ok(()),
    }
}

/// Refuses the flags a code move cannot honour, before anything is written.
fn refuse_what_a_code_cannot_take(ctx: &Ctx) -> Result<()> {
    // The report `--json` prints comes from inside the backup, before the code is kept or
    // shown, so it could not carry the code. A script gets the code alone from `--quiet`.
    if ctx.global.json {
        return Err(Error::refused(
            "--code shows a code for a person to scan",
            "run it without --json",
        ));
    }
    if ctx.global.passphrase_file.is_some() {
        return Err(Error::refused(
            "--code makes its own code, so there is no passphrase to read",
            "leave out --passphrase-file, and unset RAD_BACKUP_PASSPHRASE_FILE if it is set",
        ));
    }
    Ok(())
}

/// Whether the archive passphrase is set in the environment, which a code move does not use.
/// Its own function, because the name of a function that reads the environment must say so.
fn read_passphrase_in_env() -> bool {
    std::env::var_os(ARCHIVE_PASSPHRASE_ENV).is_some()
}

/// Refuses a home with no identity, and says what happened when a move retired its key.
fn require_an_identity_this_move_can_take(ctx: &Ctx) -> Result<()> {
    if ctx.home.holds_identity()? || !holds_a_retired_key(&ctx.home.keys_dir()) {
        return ctx.home.require_identity();
    }
    let kept_at = move_code::file_path(&ctx.home);
    // Only a code of this identity's retiring move, since another identity's may be kept here
    let nid = crate::key::Identity::read(ctx.home.public_key())
        .map(|identity| identity.node_id())
        .ok();
    let kept = match move_code::read(&kept_at) {
        Ok(Some(kept)) if kept.retires_key && nid.as_deref() == Some(kept.nid.as_str()) => {
            Some(kept)
        }
        _ => None,
    };
    let when = match &kept {
        Some(kept) => move_code::when(&kept.written_at),
        None => retired_on(&ctx.home.keys_dir()),
    };
    let what = match when {
        Some(when) => format!("the key on this machine was retired by a move on {when}"),
        None => "the key on this machine was retired by a move".to_string(),
    };
    let remedy = match kept {
        Some(_) => format!(
            "`{}` shows the code that opens its archive",
            rad_backup_command(ctx, "move-code")
        ),
        None => format!(
            "{RETIRED_NOTE} in {} says how to put it back",
            ctx.home.keys_dir().display()
        ),
    };
    Err(Error::refused(what, remedy))
}

/// When the note beside a retired key was last written, which is when the last move ran.
fn retired_on(keys_dir: &Path) -> Option<String> {
    let modified = std::fs::metadata(keys_dir.join(RETIRED_NOTE))
        .and_then(|meta| meta.modified())
        .ok()?;
    let at = jiff::Timestamp::try_from(modified).ok()?;
    Some(at.strftime("%Y-%m-%d %H:%M UTC").to_string())
}

/// The io error alone when it is about `about`, which the line carrying it already names.
/// Otherwise the file it is about, such as the staging file a write goes through.
fn cause(error: &Error, about: &Path) -> String {
    match error {
        Error::Io { path, source } if path == about => source.to_string(),
        Error::Io { path, source } => format!("{}: {source}", path.display()),
        other => other.one_line(),
    }
}

fn is_out_of_space(error: &Error) -> bool {
    matches!(error, Error::Io { source, .. } if source.kind() == std::io::ErrorKind::StorageFull)
}

/// Asks before the key is retired, and refuses when the answer is no.
fn confirm_retire(ctx: &Ctx, archive: &Path, is_encrypted_with_a_code: bool) -> Result<()> {
    let mut question = format!(
        "Retire the key on this machine? The archive at {} will hold the only usable copy.",
        archive.display()
    );
    if is_encrypted_with_a_code {
        question.push_str(" The code that opens it is shown next.");
    }
    if ctx.term.confirm(&question)? {
        return Ok(());
    }
    let remedy = match ctx.term.is_interactive() {
        true => {
            "run the move again when you are ready\n\
             answer yes, or add --keep-source to keep the key on this machine"
        }
        false => {
            "run the move again when you are ready\n\
             add --yes to retire the key, or --keep-source to keep it on this machine"
        }
    };
    Err(Error::refused(
        "the key on this machine was not retired",
        remedy,
    ))
}

/// Renames the key so this node cannot start with it, and leaves a note saying why.
///
/// Two nodes running one key sign conflicting histories for the same peer, and the network
/// sees a divergence that nothing resolves.
fn retire(ctx: &Ctx, archive: &Path, has_a_code: bool) -> Result<()> {
    let from = ctx.home.secret_key();
    let to = retired_path(&ctx.home.keys_dir());
    // The error names the source, because the key still in place is the one a user can act on
    std::fs::rename(&from, &to).map_err(|e| Error::io(&from, e))?;

    // The note names the file the rename produced. A second move puts its key at
    // `radicle.retired.2`, and a note naming `radicle.retired` sends its reader to the key of
    // the move before.
    let retired_as = to
        .file_name()
        .unwrap_or(RETIRED_KEY.as_ref())
        .to_string_lossy();
    let note_path = ctx.home.keys_dir().join(RETIRED_NOTE);
    // Every failure from here on is reported and none propagates. The key is already renamed,
    // so an error here would report a failed move and withhold the line naming where it went.
    match read_former_note(&note_path) {
        // The note stays as it is, because writing over it drops the record of an earlier
        // retirement
        FormerNote::Unreadable(e) => {
            ctx.term.warn(&format!(
                "could not read {}: {e}. The note was left unchanged",
                note_path.display()
            ));
        }
        former => {
            let note = retirement_note(
                former.said(),
                &retired_as,
                &crate::cmd::rfc3339_stamp(jiff::Timestamp::now()),
                archive,
                has_a_code,
            );
            if let Err(e) = crate::perms::write_atomically(&note_path, note.as_bytes(), MODE_DOC) {
                ctx.term.warn(&format!(
                    "could not write the note {}: {e}",
                    note_path.display()
                ));
                ctx.term.detail(
                    "the key was still retired. No note in the keys directory explains why",
                );
            }
        }
    }

    ctx.term.ok(&format!(
        "retired the key on this machine. It is now at {}",
        to.display()
    ));
    Ok(())
}

/// What `RETIRED.txt` held before this retirement.
enum FormerNote {
    Absent,
    /// The text, carried into the note this move writes.
    Said(String),
    Unreadable(std::io::Error),
}

impl FormerNote {
    fn said(&self) -> Option<&str> {
        match self {
            Self::Said(said) => Some(said.as_str()),
            _ => None,
        }
    }
}

fn read_former_note(path: &Path) -> FormerNote {
    match std::fs::read_to_string(path) {
        Ok(said) => FormerNote::Said(said),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => FormerNote::Absent,
        Err(e) => FormerNote::Unreadable(e),
    }
}

/// The text of `RETIRED.txt` after this retirement, appended to what it `already` said.
fn retirement_note(
    already: Option<&str>,
    retired_as: &str,
    when: &str,
    archive: &Path,
    has_a_code: bool,
) -> String {
    let mut addition = format!(
        "This identity was moved to another machine on {when}.\n\
         \n\
         The key that used to be at keys/radicle is now beside this note as {retired_as}.\n\
         It still works, which is exactly the problem: if you put it back and start a node\n\
         here while the other machine is also running one, both will sign refs under the same\n\
         peer id and the network will see your identity diverge.\n\
         \n\
         Put it back only if the move failed and the other machine never started its node.\n\
         \n\
         The archive it was moved with: {}\n",
        archive.display()
    );
    if has_a_code {
        addition.push_str(
            "keys/move-code.json holds the code that opens that archive. Delete both once the\n\
             other machine runs your node.\n",
        );
    }
    match already {
        Some(already) => format!("{already}\n{addition}"),
        None => addition,
    }
}

/// The path a first retirement moves the key to.
///
/// `retired_path` always returns a name nothing is at, so asking it whether a home holds a
/// retired key always answers no.
pub(crate) fn first_retired_path(keys_dir: &Path) -> PathBuf {
    keys_dir.join(RETIRED_KEY)
}

/// Whether `keys_dir` holds a key some earlier retirement displaced, under any of its names.
///
/// Returns `true` when the directory cannot be listed, because a wrong yes costs one `--force`
/// and a wrong no lets a restore write over the user's only key.
pub(crate) fn holds_a_retired_key(keys_dir: &Path) -> bool {
    let entries = match std::fs::read_dir(keys_dir) {
        Ok(entries) => entries,
        Err(e) => return e.kind() != std::io::ErrorKind::NotFound,
    };
    // `retired_path` never reuses a freed name, so `radicle.retired.2` can stand alone
    entries.into_iter().any(|entry| match entry {
        Ok(entry) => entry.file_name().to_string_lossy().starts_with(RETIRED_KEY),
        // An entry that will not read may be a retired key, so it counts as one
        Err(_) => true,
    })
}

/// The first free path for the next retired key, so no retirement writes over an earlier one.
pub(crate) fn retired_path(keys_dir: &Path) -> PathBuf {
    let first = first_retired_path(keys_dir);
    if !first.exists() {
        return first;
    }
    (2..)
        .map(|n| keys_dir.join(format!("{RETIRED_KEY}.{n}")))
        .find(|path| !path.exists())
        // The search range has no end, so this fallback is unreachable
        .unwrap_or(first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_move_names_its_own_key_and_keeps_the_first_note() {
        let first = retirement_note(
            None,
            RETIRED_KEY,
            "2026-01-02T03:04:05Z",
            Path::new("/backups/first.tar.zst"),
            false,
        );
        assert!(first.contains("as radicle.retired.\n"), "{first}");
        assert!(first.contains("/backups/first.tar.zst"), "{first}");

        let second = retirement_note(
            Some(&first),
            "radicle.retired.2",
            "2026-03-04T05:06:07Z",
            Path::new("/backups/second.tar.zst"),
            false,
        );
        assert!(second.contains("as radicle.retired.2.\n"), "{second}");
        assert!(second.contains("/backups/first.tar.zst"), "{second}");
        assert!(second.contains("/backups/second.tar.zst"), "{second}");
        assert!(second.starts_with(&first), "{second}");
    }

    #[test]
    fn a_retired_key_sits_beside_the_one_it_replaced() {
        let path = retired_path(Path::new("/home/me/.radicle/keys"));
        assert_eq!(
            path,
            PathBuf::from("/home/me/.radicle/keys/radicle.retired")
        );
        assert_ne!(path.file_name(), Some(std::ffi::OsStr::new("radicle")));
    }

    #[test]
    fn a_second_move_retires_beside_the_first_rather_than_over_it() {
        let dir = std::env::temp_dir().join(format!("rad-backup-retire-{}", std::process::id()));
        // Leftovers from a previous run would change the answer
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is creatable");
        let first = retired_path(&dir);
        std::fs::write(&first, b"the first retired key").expect("the first key is writable");

        let second = retired_path(&dir);
        assert_ne!(second, first);
        assert_eq!(second, dir.join("radicle.retired.2"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
