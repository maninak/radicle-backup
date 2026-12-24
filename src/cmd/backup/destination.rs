//! Where an archive goes, written under a `.partial` name until it is complete.

use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs::{File, TryLockError};
use std::hash::{BuildHasher as _, Hasher as _};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::archives::{Completeness, archive_name, file_stamp, noted_completeness, sidecar_path};
use crate::cli::Create;
use crate::cmd::Commands;
use crate::crypt::Encryption;
use crate::error::{Error, Result};
use crate::key::Identity;
use crate::perms::create_private_file;
use crate::term::Term;

/// Where the archive goes.
///
/// A file is written under a `.partial` name and renamed once complete, so an interrupted run
/// never leaves something that looks like a usable backup.
pub(super) enum Destination {
    Stdout,
    File {
        final_path: PathBuf,
        partial_path: PathBuf,
        /// Where an incomplete archive goes when the one at `final_path` may lack nothing. One
        /// name for all of them, so a repository that stays damaged fills no disk
        aside: PathBuf,
        /// The open partial. Its lock is how another run tells that this one still writes it
        writing: RefCell<Option<File>>,
        committed: std::cell::Cell<bool>,
    },
}

/// Removes the `.partial` of an uncommitted archive, because nothing lists or prunes those.
///
/// A signal kills the process without running this, so Ctrl-C mid-write leaves the `.partial`
/// until the next run to the same file name deletes it. A dated name never repeats, so its
/// `.partial` stays until the user deletes it. Revisit if this tool ever grows a
/// signal handler.
impl Drop for Destination {
    fn drop(&mut self) {
        if let Self::File {
            partial_path,
            committed,
            ..
        } = self
            && !committed.get()
        {
            let _ = std::fs::remove_file(partial_path);
        }
    }
}

impl Destination {
    pub(super) fn open(&self, term: &Term) -> Result<Box<dyn Write>> {
        match self {
            Self::Stdout => Ok(Box::new(std::io::stdout())),
            Self::File {
                final_path,
                partial_path,
                writing,
                ..
            } => {
                delete_dead_partials(term, final_path);
                // The file is locked before it gets the name that other runs look for, or one
                // of them could take it for a dead run's and delete it
                let unlocked_path = partial_path.with_extension("new");
                let file = create_private_file(&unlocked_path)?;
                // A disk without locks loses only the cleanup, and the run that finds a
                // leftover there says so
                let _ = file.try_lock();
                std::fs::rename(&unlocked_path, partial_path).map_err(|e| {
                    let _ = std::fs::remove_file(&unlocked_path);
                    Error::io(partial_path, e)
                })?;
                let handle = file.try_clone().map_err(|e| Error::io(partial_path, e))?;
                writing.replace(Some(handle));
                Ok(Box::new(file))
            }
        }
    }

    pub(super) fn commit(&self, term: &Term, is_incomplete: bool) -> Result<Option<PathBuf>> {
        match self {
            Self::Stdout => Ok(None),
            Self::File {
                final_path,
                partial_path,
                aside,
                writing,
                committed,
            } => {
                // Held to the end, so no other run takes the partial for a dead one's
                let file = writing.take().expect("an archive is written before this");
                // The file already there may be the only one with every repository
                let may_be_whole = final_path.symlink_metadata().is_ok()
                    && !matches!(
                        noted_completeness(final_path),
                        Ok(Completeness::Incomplete(_))
                    );
                let final_path = match is_incomplete && may_be_whole {
                    true => {
                        term.warn(&format!(
                            "{} was not replaced, because this archive lacks repositories",
                            final_path.display()
                        ));
                        aside
                    }
                    false => final_path,
                };
                // `Write::flush` on a `File` is a no-op, so without `sync_all` the rename
                // can reach the disk before the bytes and a crash leaves an empty finished file
                file.sync_all().map_err(|e| Error::io(partial_path, e))?;
                // The note there describes the archive being replaced. A run killed before it writes
                // its own would leave a good archive marked incomplete, which the next incomplete
                // one replaces. A note that stays is reported once the archive is written.
                let _ = std::fs::remove_file(sidecar_path(final_path));
                std::fs::rename(partial_path, final_path).map_err(|e| Error::io(final_path, e))?;
                sync_directory(term, Some(folder_of(final_path)));
                committed.set(true);
                Ok(Some(final_path.clone()))
            }
        }
    }
}

/// The folder that holds `path`. A bare file name has an empty parent, which opens nothing, so
/// it is the current directory.
fn folder_of(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// A partial's name, different on every call, because two runs sharing one would put the
/// unfinished archive of the other in place.
fn partial_path_of(final_path: &Path) -> PathBuf {
    let tag = std::hash::RandomState::new().build_hasher().finish() as u32;
    let mut name = final_path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{tag:08x}.partial"));
    final_path.with_file_name(name)
}

/// Whether [`partial_path_of`] makes the name `name` for an archive named `archive`.
fn is_partial_of(name: &OsStr, archive: &OsStr) -> bool {
    name.as_encoded_bytes()
        .strip_prefix(archive.as_encoded_bytes())
        .and_then(|rest| rest.strip_prefix(b"."))
        .and_then(|rest| rest.strip_suffix(b".partial"))
        .is_some_and(|tag| tag.len() == 8 && tag.iter().all(u8::is_ascii_hexdigit))
}

/// Deletes the partials that killed runs to `final_path` left. One that a live run writes is
/// locked and stays.
fn delete_dead_partials(term: &Term, final_path: &Path) {
    let archive = final_path.file_name().unwrap_or_default();
    // Version 0.7.0 and older gave every run this one name
    let old_partial = final_path.with_extension("partial");
    let old_name = old_partial.file_name().unwrap_or_default();
    let entries = std::fs::read_dir(folder_of(final_path));
    for entry in entries.into_iter().flatten().flatten() {
        let name = entry.file_name();
        // Opening a fifo would block
        if !(is_partial_of(&name, archive) || name == old_name)
            || !entry.file_type().is_ok_and(|kind| kind.is_file())
        {
            continue;
        }
        let path = entry.path();
        // Writable, because NFS gives an exclusive lock on no other handle
        let opened = std::fs::OpenOptions::new().write(true).open(&path);
        let deleted = match opened.map(|file| file.try_lock()) {
            Ok(Ok(())) => std::fs::remove_file(&path),
            Ok(Err(TryLockError::WouldBlock)) => continue,
            Ok(Err(TryLockError::Error(e))) | Err(e) => Err(e),
        };
        // One that is gone was renamed or deleted by another run in the meantime
        if let Err(e) = deleted
            && e.kind() != std::io::ErrorKind::NotFound
        {
            term.warn(&format!(
                "{} is the unfinished archive of another backup, and it could not be deleted: {e}",
                path.display()
            ));
            term.detail("delete the file yourself if no backup is running");
        }
    }
}

/// Fsyncs the directory, so the rename survives a crash.
///
/// Unix only, because no portable call opens a directory as a file and NTFS orders the rename
/// after the file's flushed data. A failure prints a warning, because durability is the point.
fn sync_directory(term: &Term, directory: Option<&Path>) {
    #[cfg(unix)]
    {
        if let Some(directory) = directory
            && let Err(error) = std::fs::File::open(directory).and_then(|dir| dir.sync_all())
        {
            term.warn(&format!(
                "{}: the directory entry could not be flushed, so a crash now could lose the \
                 archive that was just written ({error})",
                directory.display()
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (term, directory);
    }
}

pub(super) fn prepare(
    args: &Create,
    identity: &Identity,
    alias: Option<&str>,
    now: &jiff::Timestamp,
    encryption: &Encryption,
    stdout_is_terminal: bool,
    commands: &Commands,
) -> Result<Destination> {
    if args.stdout {
        // A terminal keeps what it shows in scrollback that no zeroized buffer reaches, and a
        // `--plaintext` archive holds the key. `stdout_is_terminal` is a parameter so a test
        // reaches both answers.
        if stdout_is_terminal {
            return Err(Error::refused(
                "an archive is binary, and stdout is a terminal",
                "redirect it to a file or pipe it into something, or drop --stdout",
            ));
        }
        return Ok(Destination::Stdout);
    }
    let name = archive_name(
        alias,
        &identity.node_id(),
        &file_stamp(*now),
        encryption.is_encrypted(),
    );
    let requested = args.output.clone().unwrap_or_else(|| PathBuf::from("."));
    let mount = crate::cmd::schedule::mount_from_env(&requested);
    refuse_an_unmounted_disk(mount.as_deref(), commands)?;

    let final_path = if names_an_archive(&requested) {
        if let Some(parent) = requested.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| Error::io(parent, e))?;
        }
        requested
    } else {
        std::fs::create_dir_all(&requested).map_err(|e| Error::io(&requested, e))?;
        requested.join(&name)
    };
    let mut aside = std::ffi::OsString::from("incomplete-");
    aside.push(final_path.file_name().unwrap_or(name.as_ref()));
    Ok(Destination::File {
        aside: final_path.with_file_name(aside),
        partial_path: partial_path_of(&final_path),
        final_path,
        writing: RefCell::new(None),
        committed: std::cell::Cell::new(false),
    })
}

/// Refuses when no disk is mounted at `mount`, because the archive would go to a plain folder on
/// the disk it is meant to outlive.
fn refuse_an_unmounted_disk(mount: Option<&Path>, commands: &Commands) -> Result<()> {
    match mount {
        Some(mount) if !crate::perms::is_a_mount(mount) => Err(Error::refused(
            format!("the backup disk is not mounted at {}", mount.display()),
            format!(
                "mount it and run this again. If archives should go somewhere else, run `{}` with a \
                 new --output",
                commands.rad_backup("schedule")
            ),
        )),
        _ => Ok(()),
    }
}

/// Whether `path` names the archive itself, judged by its extension unless it is an existing
/// directory.
///
/// A bare name counts as a directory, because one archive written where the user expects a
/// folder gets silently replaced by the next run.
pub(crate) fn names_an_archive(path: &Path) -> bool {
    const ARCHIVE_SUFFIXES: [&str; 3] = [".age", ".zst", ".tar"];

    if path.is_dir() {
        return false;
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    ARCHIVE_SUFFIXES.iter().any(|suffix| name.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_output_gets_a_generated_name() {
        let identity = Identity::parse(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOlfJT4YlvXMI9h98D4SSswNV5S0voNrQaUZMCq0s0zK",
        )
        .expect("the vector parses");
        let now = jiff::Timestamp::from_second(1_786_000_000).expect("a valid instant");

        let into_directory = Create {
            output: Some(PathBuf::from("/tmp")),
            ..blank_create()
        };
        let destination = prepare(
            &into_directory,
            &identity,
            Some("maninak"),
            &now,
            &Encryption::Plaintext,
            false,
            &Commands::default(),
        )
        .expect("a directory is a destination");
        match destination {
            Destination::File { ref final_path, .. } => {
                assert!(final_path.starts_with("/tmp"));
                assert!(
                    final_path
                        .file_name()
                        .expect("it has a name")
                        .to_string_lossy()
                        .starts_with("maninak-z6MkvAFBkdph-")
                );
            }
            Destination::Stdout => panic!("a path is not stdout"),
        }
    }

    /// A run killed after the rename writes no note, and the old one would let the next incomplete
    /// archive replace the good one.
    #[test]
    fn a_new_archive_is_never_left_beside_the_note_of_the_one_it_replaced() {
        let scratch = crate::key::tests::TestScratch::create("stale-note");
        let final_path = scratch.path_of("mine.tar.zst");
        for path in [&final_path, &sidecar_path(&final_path)] {
            std::fs::write(path, b"").expect("the scratch directory is writable");
        }
        let destination = to_file(&final_path);
        let term = Term::new(true, crate::term::Verbosity::Quiet, true);
        let _file = destination.open(&term).expect("it opens");
        destination.commit(&term, false).expect("it commits");
        assert!(final_path.is_file() && !sidecar_path(&final_path).exists());
    }

    #[test]
    fn two_runs_to_one_name_each_put_a_whole_archive_there() {
        let scratch = crate::key::tests::TestScratch::create("two-runs");
        let path = scratch.path_of("mine.tar.zst");
        let term = Term::new(true, crate::term::Verbosity::Quiet, true);
        let (first, second) = (to_file(&path), to_file(&path));
        let mut first_file = first.open(&term).expect("it opens");
        first_file.write_all(b"the first").expect("it is writable");
        let mut second_file = second.open(&term).expect("it opens");
        second_file.write_all(b"the sec").expect("it is writable");

        // Windows lets nobody read a locked file
        drop(first_file);
        first.commit(&term, false).expect("it commits");
        assert_eq!(std::fs::read(&path).expect("it is there"), b"the first");

        second_file.write_all(b"ond").expect("it is writable");
        drop(second_file);
        second.commit(&term, false).expect("it commits");
        assert_eq!(std::fs::read(&path).expect("it is there"), b"the second");
    }

    #[test]
    fn what_a_killed_run_left_goes_with_the_next_run_to_the_same_name() {
        let scratch = crate::key::tests::TestScratch::create("killed-run");
        let path = scratch.path_of("mine.tar.zst");
        let killed = to_file(&path);
        let Destination::File { partial_path, .. } = &killed else {
            panic!("a path is not stdout");
        };
        let left = partial_path.clone();
        drop(killed);
        let other = scratch.path_of("other.tar.zst.01234567.partial");
        let old = scratch.path_of("mine.tar.partial");
        for path in [&left, &old, &other] {
            std::fs::write(path, b"half").expect("the scratch directory is writable");
        }

        let next = to_file(&path);
        let term = Term::new(true, crate::term::Verbosity::Quiet, true);
        let _file = next.open(&term).expect("it opens");
        next.commit(&term, false).expect("it commits");

        assert!(!left.exists(), "the leftover is still there");
        assert!(!old.exists(), "the leftover of 0.7.0 is still there");
        assert!(other.exists(), "the partial of another archive is gone");
    }

    fn to_file(path: &Path) -> Destination {
        let identity = Identity::parse(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOlfJT4YlvXMI9h98D4SSswNV5S0voNrQaUZMCq0s0zK",
        )
        .expect("the vector parses");
        prepare(
            &Create {
                output: Some(path.to_path_buf()),
                ..blank_create()
            },
            &identity,
            None,
            &jiff::Timestamp::from_second(1_786_000_000).expect("a valid instant"),
            &Encryption::Plaintext,
            false,
            &Commands::default(),
        )
        .expect("a file is a destination")
    }

    #[test]
    fn a_path_is_a_directory_unless_it_is_named_like_an_archive() {
        assert!(names_an_archive(Path::new("/backups/mine.tar.zst")));
        assert!(names_an_archive(Path::new("/backups/mine.tar.zst.age")));
        assert!(names_an_archive(Path::new("mine.age")));
        // Directories that do not exist yet, named like directories
        assert!(!names_an_archive(Path::new("/backups")));
        assert!(!names_an_archive(Path::new("backups/radicle")));
        assert!(!names_an_archive(Path::new("/tmp")));
    }

    #[test]
    fn an_archive_is_refused_to_a_terminal_and_allowed_to_a_pipe() {
        let identity = Identity::parse(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOlfJT4YlvXMI9h98D4SSswNV5S0voNrQaUZMCq0s0zK",
        )
        .expect("the vector parses");
        let now = jiff::Timestamp::from_second(1_786_000_000).expect("a valid instant");
        let args = Create {
            stdout: true,
            ..blank_create()
        };

        // A terminal keeps the bytes in scrollback, so the archive never goes there.
        // `matches!` avoids needing Debug on Destination.
        let refused = prepare(
            &args,
            &identity,
            None,
            &now,
            &Encryption::Plaintext,
            true,
            &Commands::default(),
        );
        assert!(
            matches!(refused, Err(Error::Refused { .. })),
            "a terminal should be refused"
        );

        // A pipe or a redirect is the whole point of --stdout and must keep working
        let allowed = prepare(
            &args,
            &identity,
            None,
            &now,
            &Encryption::Plaintext,
            false,
            &Commands::default(),
        )
        .expect("a pipe is a destination");
        assert!(matches!(allowed, Destination::Stdout));
    }

    fn blank_create() -> Create {
        Create {
            output: None,
            tier: crate::cli::TierArg::State,
            repos: None,
            stdout: false,
            plaintext: false,
            recipient: Vec::new(),
            stop_node: false,
            with_node_db: false,
            keep: None,
            dry_run: false,
        }
    }
}
