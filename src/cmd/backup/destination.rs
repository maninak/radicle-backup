//! Where an archive goes, written under a `.partial` name until it is complete.

use std::cell::RefCell;
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::archives::{
    Completeness, archive_name, file_stamp, is_dated_name, noted_completeness, sidecar_path,
};
use crate::cli::Create;
use crate::cmd::Commands;
use crate::crypt::Encryption;
use crate::error::{Error, Result};
use crate::key::Identity;
use crate::perms::{
    create_partial, delete_dead_partials, folder_of, once_closed, partial_path_of, target_of,
};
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
        /// Whose archive it is, so a run deletes no other identity's leftovers
        node_id: String,
    },
}

/// Removes the `.partial` of an uncommitted archive, because nothing lists or prunes those.
///
/// A signal kills the process without running this, so Ctrl-C mid-write leaves the `.partial`
/// until the next run to the same file name deletes it, or for a dated name, a run of the same
/// identity to the same folder [`QUIET`] later. Revisit if this tool ever grows a signal handler.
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
                node_id,
                ..
            } => {
                delete_dead_archives(term, final_path, node_id);
                let file = create_partial(partial_path)?;
                let handle = file.try_clone().map_err(|e| Error::io(partial_path, e))?;
                writing.replace(Some(handle));
                Ok(Box::new(Partial(file)))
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
                ..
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
                file.sync_all()
                    .map_err(|e| Error::io(partial_path, when_deleted(e)))?;
                // The archive and the note already there stay when this one is gone
                partial_path
                    .symlink_metadata()
                    .map_err(|e| Error::io(partial_path, when_deleted(e)))?;
                // The note there describes the archive being replaced. A run killed before it writes
                // its own would leave a good archive marked incomplete, which the next incomplete
                // one replaces. A note that stays is reported once the archive is written.
                let _ = std::fs::remove_file(sidecar_path(final_path));
                once_closed(|| std::fs::rename(partial_path, final_path))
                    .map_err(|e| Error::io(final_path, e))?;
                sync_directory(term, Some(folder_of(final_path)));
                committed.set(true);
                Ok(Some(final_path.clone()))
            }
        }
    }
}

/// A partial being written.
struct Partial(File);

impl Write for Partial {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.write(bytes).map_err(when_deleted)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Says what happened when an error means that the partial is gone. A machine that cannot see
/// the lock on it may have deleted it, and NFS then calls the open file stale.
fn when_deleted(error: std::io::Error) -> std::io::Error {
    match error.kind() {
        kind @ (ErrorKind::NotFound | ErrorKind::StaleNetworkFileHandle) => std::io::Error::new(
            kind,
            "the unfinished archive was deleted before it was complete, so no backup was made. \
             Run it again when no other backup writes there",
        ),
        _ => error,
    }
}

/// How long a dated partial goes unwritten before it counts as dead, because a lock may not show
/// a run on another machine that writes to the same folder. Under a day, so a daily backup clears
/// what the one before it left.
const QUIET: Duration = Duration::from_secs(12 * 60 * 60);

/// Deletes the partials that killed runs left, those to `final_path` and those to a dated name
/// of this identity that nothing wrote to for [`QUIET`].
///
/// One to `final_path` goes whatever its age, because on a small disk the retry of a killed run
/// needs its space.
fn delete_dead_archives(term: &Term, final_path: &Path, node_id: &str) {
    let archive = final_path.file_name().unwrap_or_default();
    // Version 0.7.0 and older gave every run to one file this name
    let old_partial = final_path.with_extension("partial");
    let old_name = old_partial.file_name().unwrap_or_default();
    let is_wanted = |entry: &std::fs::DirEntry| {
        let name = entry.file_name();
        name == old_name
            || target_of(&name).is_some_and(|target| {
                target == archive.as_encoded_bytes()
                    || (std::str::from_utf8(target).is_ok_and(|it| is_dated_name(it, node_id))
                        && is_quiet(entry))
            })
    };
    for (path, e) in delete_dead_partials(folder_of(final_path), is_wanted) {
        term.warn(&format!(
            "{} is the unfinished archive of another backup, and it could not be deleted: {e}",
            path.display()
        ));
        term.detail("delete the file yourself if no backup is running");
    }
}

/// Whether nothing wrote to a file for [`QUIET`]. A time in the future says nothing.
fn is_quiet(entry: &std::fs::DirEntry) -> bool {
    let written = entry.metadata().and_then(|it| it.modified());
    written.is_ok_and(|at| at.elapsed().is_ok_and(|age| age >= QUIET))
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
        node_id: identity.node_id(),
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
                 new --output and the other options you gave it before",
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
        // Fresh, because a retry on a nearly full disk needs the space at once
        for path in [&left, &old] {
            std::fs::write(path, b"half").expect("the scratch directory is writable");
        }
        leave_unwritten(&other);

        let next = to_file(&path);
        let term = Term::new(true, crate::term::Verbosity::Quiet, true);
        let _file = next.open(&term).expect("it opens");
        next.commit(&term, false).expect("it commits");

        assert!(!left.exists(), "the leftover is still there");
        assert!(!old.exists(), "the leftover of 0.7.0 is still there");
        assert!(other.exists(), "the partial of another archive is gone");
    }

    #[test]
    fn a_run_whose_partial_is_gone_leaves_the_finished_archive_and_its_note() {
        let scratch = crate::key::tests::TestScratch::create("lost-partial");
        let path = scratch.path_of("mine.tar.zst");
        let note = sidecar_path(&path);
        for path in [&path, &note] {
            std::fs::write(path, b"older").expect("the scratch directory is writable");
        }
        let destination = to_file(&path);
        let Destination::File { partial_path, .. } = &destination else {
            panic!("a path is not stdout");
        };
        let term = Term::new(true, crate::term::Verbosity::Quiet, true);
        let file = destination.open(&term).expect("it opens");
        drop(file);
        std::fs::remove_file(partial_path).expect("it is removable");

        let failed = destination
            .commit(&term, false)
            .expect_err("nothing is left to commit");

        assert!(
            matches!(&failed, Error::Io { path, .. } if path == partial_path),
            "{failed}"
        );
        for path in [&path, &note] {
            assert_eq!(std::fs::read(path).expect("it is there"), b"older");
        }
    }

    #[test]
    fn a_dated_run_deletes_only_what_killed_runs_of_its_own_identity_left() {
        let scratch = crate::key::tests::TestScratch::create("killed-dated-run");
        let folder = scratch.path_of("backups");
        std::fs::create_dir(&folder).expect("the scratch directory is writable");
        let leave = |name: &str| {
            let path = folder.join(name);
            leave_unwritten(&path);
            path
        };
        let dead = leave("old-name-z6MkvAFBkdph-20260101T000000Z.tar.zst.01234567.partial");
        let dead_encrypted = leave("me-z6MkvAFBkdph-20260102T000000Z.tar.zst.age.01234567.partial");
        let live = leave("me-z6MkvAFBkdph-20260103T000000Z.tar.zst.01234567.partial");
        let recent = "me-z6MkvAFBkdph-20260104T000000Z.tar.zst.01234567.partial";
        std::fs::write(folder.join(recent), b"half").expect("the folder is writable");
        let kept = [
            // Another machine may be writing this, and its lock does not show here
            folder.join(recent),
            leave("me-z6MkiTBz1ymu-20260101T000000Z.tar.zst.01234567.partial"),
            leave("me-z6MkvAFBkdph-20260101T000000Z.tar.zst"),
            // Version 0.7.0 locked nothing, so its run may still be writing this
            leave("me-z6MkvAFBkdph-20260101T000000Z.tar.partial"),
            leave("me-z6MkvAFBkdph-20260101T000000Z.tar.zst.mine.partial"),
            leave("me-z6MkvAFBkdph-holiday.tar.zst.01234567.partial"),
        ];
        let writer = File::open(&live).expect("it opens");
        writer.try_lock().expect("nothing else locks it");

        let term = Term::new(true, crate::term::Verbosity::Quiet, true);
        let _file = to_file(&folder).open(&term).expect("it opens");

        assert!(!dead.exists(), "the leftover is still there");
        assert!(!dead_encrypted.exists(), "the leftover is still there");
        assert!(live.exists(), "the partial of a live run is gone");
        for path in kept {
            assert!(path.exists(), "{} is gone", path.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_named_like_a_leftover_stays_and_so_does_its_target() {
        let scratch = crate::key::tests::TestScratch::create("linked-leftover");
        let target = scratch.path_of("precious");
        std::fs::write(&target, b"precious").expect("the scratch directory is writable");
        let link = scratch.path_of("me-z6MkvAFBkdph-20260101T000000Z.tar.zst.01234567.partial");
        std::os::unix::fs::symlink(&target, &link).expect("a symlink is creatable");
        // The link's own time is what a run reads, so it is made old too
        let aged = std::process::Command::new("touch")
            .args(["-h", "-t", "202601010000"])
            .arg(&link)
            .status()
            .expect("touch runs");
        assert!(aged.success(), "the link's time was not set");

        let term = Term::new(true, crate::term::Verbosity::Quiet, true);
        let destination = to_file(target.parent().expect("it has a folder"));
        let _file = destination.open(&term).expect("it opens");

        assert!(link.is_symlink(), "the link is gone");
        assert_eq!(std::fs::read(&target).expect("it is there"), b"precious");
    }

    /// Writes a partial that nothing has written to for [`QUIET`].
    fn leave_unwritten(path: &Path) {
        std::fs::write(path, b"half").expect("the folder is writable");
        let file = File::options().write(true).open(path).expect("it opens");
        file.set_modified(std::time::SystemTime::now() - QUIET)
            .expect("its time can be set");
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
