//! The verbs, one module each, and the pieces they share.

pub mod backup;
pub mod diff;
pub mod doctor;
pub mod ls;
pub mod migrate;
pub mod move_code;
pub mod paper;
pub mod prune;
pub mod restore;
pub mod schedule;
pub mod show;
pub mod verify;
pub mod words;

use std::path::{Path, PathBuf};

use crate::cli::Global;
use crate::crypt::MoveCodeFrom;
use crate::error::{Error, Result};
use crate::home::Home;
use crate::term::Term;

pub use crate::instructions::fill;

/// The terminal, the home and the global flags every verb works with.
pub struct Ctx {
    pub term: Term,
    pub home: Home,
    pub global: Global,
}

impl Ctx {
    /// The private keys offered for an archive encrypted to a recipient, and what unlocks one
    /// that is itself passphrase-protected.
    pub fn identities(&self) -> crate::crypt::Identities {
        crate::crypt::Identities {
            files: self.global.age_identity_files.clone(),
            passphrase_file: self.global.age_identity_passphrase_file.clone(),
            is_interactive: self.term.is_interactive(),
        }
    }

    /// The node id of the identity being worked on, for finding its archives.
    pub fn read_node_id(&self) -> Result<String> {
        self.home.require_identity()?;
        Ok(crate::key::Identity::read(self.home.public_key())?.node_id())
    }
}

/// Reads the passphrase for opening `archive`, if that archive wants one.
///
/// An archive encrypted with a move code asks for the code, shows it as it is typed, and reads
/// it in any case and with any separators. What it hands back is what opens the archive.
pub fn read_archive_passphrase(
    ctx: &Ctx,
    archive: &Path,
) -> Result<Option<zeroize::Zeroizing<String>>> {
    if !crate::crypt::needs_passphrase(archive)? {
        return Ok(None);
    }
    if !is_encrypted_with_a_move_code(archive)? {
        return Ok(Some(crate::crypt::read_passphrase(
            crate::crypt::Protects::Archive,
            ctx.global.passphrase_file.as_deref(),
            "Passphrase for the archive: ",
            crate::crypt::Purpose::Opening,
            ctx.term.is_interactive(),
        )?));
    }
    let (typed, from) = crate::crypt::read_move_code(
        ctx.global.passphrase_file.as_deref(),
        &format!("Move code for {}: ", file_name(archive)),
        ctx.term.is_interactive(),
    )?;
    open_with_move_code(archive, typed, &from).map(Some)
}

/// Whether the archive asks for exactly the work factor that marks a move code. Factors 1 to 7
/// and 9 are kept for later code grammars, and until then they are passphrase archives.
fn is_encrypted_with_a_move_code(archive: &Path) -> Result<bool> {
    let mut file = std::fs::File::open(archive).map_err(|e| Error::io(archive, e))?;
    let work = crate::crypt::scrypt_work(&mut file).map_err(|e| match e {
        Error::PathlessIo(e) => Error::io(archive, e),
        other => other,
    })?;
    Ok(work.is_some_and(|work| work.required == crate::move_code::MOVE_CODE_WORK_FACTOR))
}

/// What opens a move code archive, from what was given: the code it reads as, else the text
/// exactly as given. At this work factor a try takes milliseconds, so each is tried here and a
/// failure is named before the archive is opened.
///
/// The text as given is tried once on a typo, so a passphrase archive at this factor whose
/// passphrase happens to have 35 letters still opens.
fn open_with_move_code(
    archive: &Path,
    typed: zeroize::Zeroizing<String>,
    from: &MoveCodeFrom,
) -> Result<zeroize::Zeroizing<String>> {
    use crate::move_code::Parsed;

    match crate::move_code::parse(&typed) {
        Parsed::Code(code) => {
            let canonical = zeroize::Zeroizing::new(code.as_str().to_string());
            match opens(archive, &canonical)? {
                true => Ok(canonical),
                false => Err(wrong_move_code(archive, from)),
            }
        }
        Parsed::Typo { groups } => match opens(archive, &typed)? {
            true => Ok(typed),
            false => Err(move_code_typo(&groups, from)),
        },
        Parsed::NotACode => match opens(archive, &typed)? {
            true => Ok(typed),
            false => Err(not_a_move_code(archive, &typed, from)),
        },
    }
}

/// Whether `text` opens the archive, judged from its header alone.
fn opens(archive: &Path, text: &zeroize::Zeroizing<String>) -> Result<bool> {
    let file = std::fs::File::open(archive).map_err(|e| Error::io(archive, e))?;
    match crate::crypt::unwrap_file_key(file, text, crate::move_code::MOVE_CODE_WORK_FACTOR) {
        Ok(_) => Ok(true),
        Err(Error::WrongPassphrase) => Ok(false),
        Err(Error::PathlessIo(e)) => Err(Error::io(archive, e)),
        Err(other) => Err(other),
    }
}

/// "the move code", and where it came from when it was not typed.
fn the_code(from: &MoveCodeFrom) -> String {
    match from {
        MoveCodeFrom::Typed => "the move code".to_string(),
        MoveCodeFrom::Variable => {
            format!("the move code in {}", crate::crypt::ARCHIVE_PASSPHRASE_ENV)
        }
        MoveCodeFrom::File(path) => format!("the move code in {}", path.display()),
    }
}

/// How to fix a code that came from `from`. A typed one is compared with the original, and a
/// given one is replaced, or dropped so the code is asked for.
fn fix_the_code(from: &MoveCodeFrom, typed: &str) -> String {
    let variable = crate::crypt::ARCHIVE_PASSPHRASE_ENV;
    match from {
        MoveCodeFrom::Typed => typed.to_string(),
        MoveCodeFrom::Variable => format!(
            "unset {variable} to be asked for the code, or set it to the code `rad backup move` \
             showed"
        ),
        MoveCodeFrom::File(path) => format!(
            "put the code `rad backup move --code` showed in {}, or leave out --passphrase-file and \
             unset RAD_BACKUP_PASSPHRASE_FILE to be asked for it",
            path.display()
        ),
    }
}

fn move_code_typo(groups: &[u8], from: &MoveCodeFrom) -> Error {
    const GROUPS: usize = 7;
    let code = the_code(from);
    let (what, typed_remedy) = match groups {
        [group] => (
            format!("group {group} of {code} has a typo"),
            "compare it with the code `rad backup move --code` showed",
        ),
        // Most groups failing reads as a letter left out in one place and added in another,
        // which shifts every group between the two
        many if many.len() > GROUPS / 2 => (
            format!("most groups of {code} have typos"),
            "compare the whole code with the one `rad backup move` showed",
        ),
        [first @ .., last] => (
            format!(
                "groups {} and {last} of {code} have typos",
                first
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "compare them with the code `rad backup move --code` showed",
        ),
        [] => (
            format!("{code} has a typo"),
            "compare it with the code `rad backup move --code` showed",
        ),
    };
    Error::WrongMoveCode {
        what,
        remedy: fix_the_code(from, typed_remedy),
    }
}

/// Text that is not shaped like a code and did not open the archive as given either.
fn not_a_move_code(archive: &Path, typed: &str, from: &MoveCodeFrom) -> Error {
    // A variable or file may hold the user's ordinary passphrase, and its length or alphabet
    // would land in logs, so only what was typed at the prompt is described
    let holder = match from {
        MoveCodeFrom::Typed => "the move code typed",
        MoveCodeFrom::Variable | MoveCodeFrom::File(_) => {
            let source = match from {
                MoveCodeFrom::File(path) => path.display().to_string(),
                _ => crate::crypt::ARCHIVE_PASSPHRASE_ENV.to_string(),
            };
            return Error::WrongMoveCode {
                what: format!(
                    "{source} does not hold a move code, which is 35 letters in 7 groups of 5"
                ),
                remedy: fix_the_code(from, ""),
            };
        }
    };
    // A Greek or Cyrillic keyboard types lookalikes the grammar drops, and counting what is
    // left would name a length the user cannot see
    if typed.chars().any(|c| c.is_alphabetic() && !c.is_ascii()) {
        return Error::WrongMoveCode {
            what: format!("{holder} holds letters from another alphabet"),
            remedy: fix_the_code(from, "type it with the Latin letters A to Z"),
        };
    }
    // Counted as the grammar counts, letters and digits only
    let counted = typed.chars().filter(char::is_ascii_alphanumeric).count();
    // Nothing typed that counts, which only the archive can answer. A value that was given
    // gets its count and how to fix it, as any other wrong length does.
    if counted == 0 && matches!(from, MoveCodeFrom::Typed) {
        return wrong_move_code(archive, from);
    }
    let verb = match from {
        MoveCodeFrom::File(_) => "holds",
        MoveCodeFrom::Typed | MoveCodeFrom::Variable => "has",
    };
    Error::WrongMoveCode {
        what: format!(
            "{holder} {verb} {}, and a move code has 35 (7 groups of 5)",
            crate::term::count(counted, "letter", "letters")
        ),
        remedy: fix_the_code(
            from,
            "compare it with the code `rad backup move --code` showed",
        ),
    }
}

fn wrong_move_code(archive: &Path, from: &MoveCodeFrom) -> Error {
    let what = match from {
        MoveCodeFrom::Typed => format!("that move code does not open {}", file_name(archive)),
        MoveCodeFrom::Variable | MoveCodeFrom::File(_) => {
            format!("{} does not open {}", the_code(from), file_name(archive))
        }
    };
    Error::WrongMoveCode {
        what,
        remedy: "the code and the file must come from the same `rad backup move`. On the \
                 machine the identity moved from, `rad backup move-code` shows the last move's \
                 code and the file that move wrote"
            .to_string(),
    }
}

/// The archive's file name, which is what the user copied across and will recognise.
fn file_name(archive: &Path) -> String {
    archive
        .file_name()
        .unwrap_or(archive.as_os_str())
        .to_string_lossy()
        .into_owned()
}

/// Where this identity's archives are expected to live, from every source but the environment.
///
/// The order is the flag, then `RAD_BACKUP_DIR`, then the directory the last archive went to,
/// then the working directory.
///
/// Takes `RAD_BACKUP_DIR` as an argument, so a test need not set a variable every other test
/// in the process sees. [`archive_dir_from_env`] reads it.
pub fn archive_dir_given(
    flag: Option<&Path>,
    variable: Option<PathBuf>,
    record: Option<&crate::state::Record>,
) -> PathBuf {
    if let Some(dir) = flag {
        return dir.to_path_buf();
    }
    if let Some(dir) = variable {
        return dir;
    }
    if let Some(parent) = record
        .and_then(|record| record.archive.as_ref())
        .map(PathBuf::from)
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        return parent;
    }
    PathBuf::from(".")
}

/// Resolves [`archive_dir_given`] with `RAD_BACKUP_DIR` read from the environment.
pub fn archive_dir_from_env(flag: Option<&Path>, record: Option<&crate::state::Record>) -> PathBuf {
    archive_dir_given(
        flag,
        std::env::var_os("RAD_BACKUP_DIR").map(PathBuf::from),
        record,
    )
}

/// Whether `directory` is certainly not there. A directory that cannot be checked is not
/// called gone.
pub fn is_gone(directory: &Path) -> bool {
    matches!(directory.try_exists(), Ok(false))
}

/// The archive a command was pointed at, or else this identity's newest one.
///
/// Prints the newest archive's path, because a command reading a file the user did not name
/// has to say which file it read.
pub fn resolve_archive(ctx: &Ctx, given: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = given {
        return Ok(path.to_path_buf());
    }
    let node_id = ctx.read_node_id()?;
    let record = crate::state::read(&crate::key::Identity::read(ctx.home.public_key())?.did())?;
    let directory = archive_dir_from_env(None, record.record());
    let found = crate::archives::newest(&directory, &node_id)?;
    let Some(archive) = found else {
        let why = match is_gone(&directory) {
            true => format!("{} does not exist", directory.display()),
            false => format!("no archive of your identity is in {}", directory.display()),
        };
        return Err(Error::refused(
            format!("no archive was given, and {why}"),
            "pass the path to an archive, or set RAD_BACKUP_DIR to the directory that holds them",
        ));
    };
    ctx.term.step(&format!(
        "using the newest archive: {}",
        archive.path.display()
    ));
    Ok(archive.path)
}

const SCRATCH_PREFIX: &str = ".rad-backup-";

/// A directory for working files, removed when it goes out of scope.
///
/// Database snapshots and git bundles become files here first, because tar needs a size before
/// it takes content. They can hold the key or a private repository, so callers create it in
/// [`beside_the_home`].
pub struct Scratch {
    path: PathBuf,
    watch: crate::leftover::Watch,
}

/// Where work that unpacks or bundles the key goes: `--temp-dir` when given, else beside the
/// Radicle home, on a disk that already holds the key.
///
/// Never beside an archive, because an archive's folder may be synced or on a stick, and its
/// client could upload the unencrypted key before the work is removed.
pub fn beside_the_home(temp_dir: Option<&Path>, home: &Path) -> Result<PathBuf> {
    if let Some(dir) = temp_dir {
        return Ok(dir.to_path_buf());
    }
    // A link leads to where the key is, and a home that is a mount has another disk beside it.
    // Windows would answer with a path that git cannot open.
    #[cfg(unix)]
    let home = &home.canonicalize().unwrap_or_else(|_| home.to_path_buf());
    match home.parent() {
        Some(parent) if crate::perms::same_device(home, parent) == Some(false) => {
            Ok(home.to_path_buf())
        }
        Some(parent) if !parent.as_os_str().is_empty() => Ok(parent.to_path_buf()),
        // A relative home of one component, `.` included, works in the current directory
        Some(_) => Ok(PathBuf::from(".")),
        None if home.as_os_str().is_empty() => Err(Error::refused(
            "the Radicle home is an empty path, so there is no folder beside it for working files",
            PICK_A_TEMP_DIR,
        )),
        None => Err(Error::refused(
            format!(
                "{} has no folder beside it for working files",
                home.display()
            ),
            PICK_A_TEMP_DIR,
        )),
    }
}

const PICK_A_TEMP_DIR: &str = "pass --temp-dir with a folder on a disk no sync client or stick \
                               carries off this machine, then run the command again";

/// Creates working files at [`beside_the_home`], and names `--temp-dir` when that fails.
pub fn private_scratch(temp_dir: Option<&Path>, home: &Path) -> Result<Scratch> {
    create_for_the_key(&beside_the_home(temp_dir, home)?, temp_dir.is_some())
}

/// Creates working files in `parent`, which [`beside_the_home`] chose, and names `--temp-dir`
/// when that fails and the user did not already give one.
pub fn create_for_the_key(parent: &Path, temp_dir_given: bool) -> Result<Scratch> {
    Scratch::create(parent).map_err(|e| match e {
        Error::Io { .. } if !temp_dir_given => Error::refused(
            format!(
                "could not make working files beside your Radicle home, in {}: {e}",
                parent.display()
            ),
            PICK_A_TEMP_DIR,
        ),
        other => other,
    })
}

impl Scratch {
    pub fn create(parent: &Path) -> Result<Self> {
        // What is left needs a decision only from a restore, which looks for itself
        let _ = crate::leftover::sweep(parent);
        let path = parent.join(format!("{SCRATCH_PREFIX}{}", std::process::id()));
        // The directory is owner-only from creation and never reused, because its name holds
        // a guessable pid and a directory someone else made first would expose its contents.
        // A leftover from a crashed run with this pid is refused too, so the error names it.
        crate::perms::create_private_dir(&path).map_err(|e| match e {
            Error::Io { .. } if path.exists() => Error::refused(
                format!("the working directory {} already exists", path.display()),
                "if an earlier run crashed and left it behind, delete it and run again",
            ),
            other => other,
        })?;
        let watch = crate::leftover::Watch::over(&path);
        Ok(Self { path, watch })
    }

    pub fn path_of(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `error`, or one that names this folder and the way out when it says the disk is full,
    /// because SQLite and git name neither.
    pub fn named_if_full(&self, error: Error) -> Error {
        let said = error.to_string();
        if ![
            "disk is full",
            "No space left on device",
            "Out of diskspace",
        ]
        .iter()
        .any(|full| said.contains(full))
        {
            return error;
        }
        Error::refused(
            format!(
                "the disk with the working files is full: {}",
                self.path.parent().unwrap_or(&self.path).display()
            ),
            PICK_A_TEMP_DIR,
        )
    }

    /// Whether a path is a directory with the name a run gives its working directory.
    pub fn is_one(path: &Path) -> bool {
        path.file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(SCRATCH_PREFIX))
            && path.is_dir()
            && !crate::home::is_a_link(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = std::fs::remove_dir_all(&self.path) {
            // Working files can hold repository data, so a failed removal is reported though
            // nothing can be done about it here
            crate::term::warn_without_a_term(&format!(
                "could not remove the working directory {}: {e}. It may hold copies of your \
                 data. Delete it yourself",
                self.path.display()
            ));
        }
        self.watch.done();
    }
}

/// The commands a message prints for the user to run.
///
/// One names the home when `--home` or `RAD_HOME` chose it, because in a shell without that
/// variable it would work on the default home.
#[derive(Default)]
pub struct Commands {
    chosen_home: Option<PathBuf>,
}

impl Commands {
    pub fn from_env(ctx: &Ctx) -> Self {
        let is_chosen = ctx.global.home.is_some() || std::env::var_os("RAD_HOME").is_some();
        Self {
            chosen_home: is_chosen.then(|| ctx.home.path().to_path_buf()),
        }
    }

    pub fn rad(&self, rest: &str) -> String {
        match &self.chosen_home {
            Some(home) => format!(
                "RAD_HOME={} rad {rest}",
                crate::term::shell_quoted(&home.display().to_string())
            ),
            None => format!("rad {rest}"),
        }
    }

    /// A command of this program. A plain backup is the empty `rest`.
    pub fn rad_backup(&self, rest: &str) -> String {
        let command = format!("rad backup {rest}");
        let command = command.trim_end();
        match &self.chosen_home {
            Some(home) => format!(
                "{command} --home {}",
                crate::term::shell_word(&home.display().to_string())
            ),
            None => command.to_string(),
        }
    }
}

pub fn rad_command(ctx: &Ctx, rest: &str) -> String {
    Commands::from_env(ctx).rad(rest)
}

pub fn rad_backup_command(ctx: &Ctx, rest: &str) -> String {
    Commands::from_env(ctx).rad_backup(rest)
}

/// Refuses a retention of zero, wherever it was spelled.
///
/// A zero on a backup run would delete every archive but the one just written.
pub fn refuse_keep_zero(keep: usize) -> Result<()> {
    if keep == 0 {
        return Err(Error::refused(
            "--keep 0 would delete every archive of your identity",
            "use --keep 1 or more. To delete every archive, delete the files yourself",
        ));
    }
    Ok(())
}

/// Formats `at` as an RFC 3339 UTC timestamp, to the second.
pub fn rfc3339_stamp(at: jiff::Timestamp) -> String {
    at.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A passphrase archive at `work_factor`, encrypted with `passphrase`.
    fn encrypted_at(
        scratch: &crate::key::tests::TestScratch,
        name: &str,
        passphrase: &str,
        work_factor: u8,
    ) -> PathBuf {
        use std::io::Write as _;

        let path = scratch.path_of(name);
        let file = crate::perms::create_private_file(&path).expect("scratch file is creatable");
        let encryption =
            crate::crypt::Encryption::Passphrase(zeroize::Zeroizing::new(passphrase.to_string()));
        let mut sink = crate::crypt::Sink::new(Box::new(file), &encryption, Some(work_factor))
            .expect("sink is buildable");
        sink.write_all(b"secret").expect("plaintext is writable");
        sink.finish().expect("sink finishes");
        path
    }

    /// Unpacked on another disk, the key stays readable there after its files are deleted.
    #[test]
    #[cfg(unix)]
    fn working_files_stay_on_the_disk_that_holds_the_home() {
        let scratch = crate::key::tests::TestScratch::create("beside-the-home");
        let disk = scratch.path_of("disk");
        std::fs::create_dir_all(disk.join("home")).expect("scratch is writable");
        let link = scratch.path_of("link");
        std::os::unix::fs::symlink(disk.join("home"), &link).expect("scratch takes links");
        let beside = |home: &Path| beside_the_home(None, home).expect("there is a folder");
        assert_eq!(beside(&link), disk.canonicalize().expect("it exists"));
        // A mount point on Linux and macOS, though not in every build sandbox
        let device_of = |path| {
            use std::os::unix::fs::MetadataExt as _;
            std::fs::metadata(path).expect("it exists").dev()
        };
        let expected = match device_of("/dev") != device_of("/") {
            true => "/dev",
            false => "/",
        };
        assert_eq!(beside(Path::new("/dev")), Path::new(expected));
    }

    /// The mark is factor 8 alone, and the text as typed is tried when it reads as no code, so
    /// a passphrase that happens to have 35 letters still opens its archive.
    #[test]
    fn a_35_letter_passphrase_still_opens_and_a_code_typo_is_named_by_its_group() {
        let scratch = crate::key::tests::TestScratch::create("move-code-reader");
        let passphrase = "ABCDE-FGHIJ-KLMNO-PQRST-UVWXY-ZABCD-EFGHI";
        assert!(matches!(
            crate::move_code::parse(passphrase),
            crate::move_code::Parsed::Typo { .. }
        ));

        let at_nine = encrypted_at(&scratch, "nine.age", passphrase, 9);
        assert!(!is_encrypted_with_a_move_code(&at_nine).expect("the header reads"));

        let at_eight = encrypted_at(&scratch, "eight.age", passphrase, 8);
        assert!(is_encrypted_with_a_move_code(&at_eight).expect("the header reads"));
        let opened = open_with_move_code(
            &at_eight,
            zeroize::Zeroizing::new(passphrase.to_string()),
            &MoveCodeFrom::Typed,
        )
        .expect("the passphrase as typed opens it");
        assert_eq!(opened.as_str(), passphrase);

        let code = "JYYWD-LNRXA-IUUTS-YKVZI-AYHXT-GXGHV-HFIFF";
        let encrypted = encrypted_at(&scratch, "code.age", code, 8);
        let typo = code.replacen("IUUTS", "IUUTT", 1);
        match open_with_move_code(
            &encrypted,
            zeroize::Zeroizing::new(typo),
            &MoveCodeFrom::Typed,
        ) {
            Err(Error::WrongMoveCode { what, .. }) => {
                assert_eq!(what, "group 3 of the move code has a typo");
            }
            Err(other) => panic!("a typo was refused as {other}"),
            Ok(_) => panic!("a typo opened the archive"),
        }
    }

    #[test]
    fn where_archives_live_prefers_the_flag_then_the_variable_then_where_the_last_one_went() {
        let mut record = crate::state::Record {
            did: "did:key:z6MkAAA".to_string(),
            archive: Some("/mnt/backups/radicle-z6MkAAA-20260901T000000Z.tar.zst".to_string()),
            created: "2026-09-01T00:00:00Z".to_string(),
            tier: "full".to_string(),
            repo_selection: "mine".to_string(),
            entries: 0,
            bytes: 0,
            file_size: None,
            is_incomplete: false,
            is_encrypted: true,
            carried: Default::default(),
            described: Default::default(),
            sigrefs: Default::default(),
            seeded: 0,
            followed: 0,
            policies: None,
            restored: None,
        };
        let flag = PathBuf::from("/flag");
        let variable = PathBuf::from("/variable");

        assert_eq!(
            archive_dir_given(Some(&flag), Some(variable.clone()), Some(&record)),
            flag
        );
        assert_eq!(
            archive_dir_given(None, Some(variable.clone()), Some(&record)),
            variable
        );
        assert_eq!(
            archive_dir_given(None, None, Some(&record)),
            PathBuf::from("/mnt/backups")
        );

        // Neither an archive that went to stdout nor one recorded without a directory names a
        // directory, so neither stands in for one
        record.archive = None;
        assert_eq!(
            archive_dir_given(None, None, Some(&record)),
            PathBuf::from(".")
        );
        record.archive = Some("radicle.tar.zst".to_string());
        assert_eq!(
            archive_dir_given(None, None, Some(&record)),
            PathBuf::from(".")
        );
        assert_eq!(archive_dir_given(None, None, None), PathBuf::from("."));
    }

    #[test]
    #[cfg(unix)]
    fn a_working_directory_is_owner_only_from_the_moment_it_exists() {
        use std::os::unix::fs::PermissionsExt;

        let parent =
            std::env::temp_dir().join(format!("rad-backup-scratch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        std::fs::create_dir_all(&parent).expect("the parent is creatable");

        let scratch = Scratch::create(&parent).expect("a working directory is creatable");
        let mode = std::fs::metadata(&scratch.path)
            .expect("it is there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, crate::perms::MODE_DIR);

        let _ = std::fs::remove_dir_all(&parent);
    }

    #[test]
    fn a_working_directory_somebody_else_made_first_is_refused_and_not_reused() {
        let parent = std::env::temp_dir().join(format!("rad-backup-squat-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&parent);
        std::fs::create_dir_all(&parent).expect("the parent is creatable");

        // An attacker who guessed the pid leaves the directory already there, with permissions
        // of their choosing
        let squatted = parent.join(format!(".rad-backup-{}", std::process::id()));
        std::fs::create_dir_all(&squatted).expect("the squatted directory is creatable");
        crate::perms::set_mode(&squatted, 0o777).expect("its mode is settable");

        let refused = Scratch::create(&parent);
        assert!(
            matches!(refused, Err(Error::Refused { .. })),
            "a directory that was already there was reused"
        );

        let _ = std::fs::remove_dir_all(&parent);
    }
}
