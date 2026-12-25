//! Owner-only files and folders on Windows, where a list of accounts stands in for the mode
//! bits.
//!
//! The lists are written by `icacls` and `whoami`, which every Windows has, because a Windows
//! API call needs `unsafe` code. Revisit if the standard library can write one.
//!
//! Three accounts get full rights: the user, SYSTEM and the Administrators group. The last two
//! are what root is on unix, able to read any file whatever its rights.

#[cfg(windows)]
use std::{
    fs::File,
    hash::{BuildHasher as _, Hasher as _},
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock, PoisonError},
};

#[cfg(windows)]
use crate::error::{Error, Result};

/// The SYSTEM account and the Administrators group, which have the same ids on every Windows
const ADMINISTRATORS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

/// The folders this process made owner-only. What is created in one takes over its rights.
#[cfg(windows)]
#[derive(Default)]
struct Private {
    /// Empty when their rights were set, so everything below them is private too
    created: Vec<PathBuf>,
    /// Had content already, and something deeper in may have rights of its own
    restricted: Vec<PathBuf>,
}

#[cfg(windows)]
impl Private {
    fn covers(&self, path: &Path) -> bool {
        path.ancestors()
            .skip(1)
            .any(|above| self.created.iter().any(|it| it == above))
            || (path.parent()).is_some_and(|parent| self.restricted.iter().any(|it| it == parent))
    }
}

#[cfg(windows)]
static PRIVATE: Mutex<Private> = Mutex::new(Private {
    created: Vec::new(),
    restricted: Vec::new(),
});

#[cfg(windows)]
fn private() -> std::sync::MutexGuard<'static, Private> {
    PRIVATE.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(windows)]
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Creates a file only its owner can read, in place of any file at `path`.
///
/// A stick with FAT has no such rights, and those on a network share are left alone. The file
/// is then an ordinary one, with a warning, as the mode of a file is lost there on unix.
/// Anything else that goes wrong is an error, or getting in the way would be enough to open
/// the file.
#[cfg(windows)]
pub fn create_private_file(path: &Path) -> Result<File> {
    let path = absolute(path);
    let is_covered = private().covers(&path);
    let why_open = match is_covered {
        true => None,
        false => match create_in_a_private_folder(&path) {
            Ok(file) => return Ok(file),
            Err(Unrestricted::KeepsNoRights { why, .. }) => Some(why),
            Err(Unrestricted::Failed(e)) => return Err(e),
        },
    };
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(Error::io(&path, e)),
        _ => {}
    }
    let file = create_new(&path)?;
    if let Some(why) = why_open {
        warn_of_an_open_file(&path, why);
    }
    Ok(file)
}

#[cfg(windows)]
fn create_new(path: &Path) -> Result<File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| Error::io(path, e))
}

/// Creates the file in an owner-only folder beside `path` and moves it from there, because a
/// file whose rights are set after it was created can have been opened by then.
#[cfg(windows)]
fn create_in_a_private_folder(path: &Path) -> std::result::Result<File, Unrestricted> {
    let folder = path.with_file_name(unused_name());
    // Named by the file, because the user knows nothing of the folder
    std::fs::create_dir(&folder).map_err(|e| Unrestricted::Failed(Error::io(path, e)))?;
    make_private(&folder)?;
    let inside = folder.join("new");
    let moved = create_new(&inside)
        .map_err(Unrestricted::Failed)
        .and_then(|file| {
            // Its own rights, because those it took over from the folder can be replaced by
            // those of the folder it moves to
            restrict(&inside, Kind::File)?;
            crate::perms::once_closed(|| std::fs::rename(&inside, path))
                .map_err(|e| Unrestricted::Failed(Error::io(path, e)))?;
            Ok(file)
        });
    private().created.retain(|it| *it != folder);
    let _ = std::fs::remove_dir_all(&folder);
    moved
}

/// Never a name in use, not even by the folder a killed run left.
#[cfg(windows)]
fn unused_name() -> String {
    let tag = std::hash::RandomState::new().build_hasher().finish();
    format!(".rad-backup.new-{tag:016x}")
}

/// Whether nothing made in `folder` can be kept to its owner. A folder is made there to find
/// out and deleted again, because a disk does not say. When none can be made, this does not
/// know and answers no.
#[cfg(windows)]
pub fn is_open_to_others(folder: &Path) -> bool {
    let probe = absolute(folder).join(unused_name());
    if std::fs::create_dir(&probe).is_err() {
        return false;
    }
    let made = make_private(&probe);
    private().created.retain(|it| *it != probe);
    let _ = std::fs::remove_dir(&probe);
    matches!(made, Err(Unrestricted::KeepsNoRights { .. }))
}

/// Warns once per folder, because an archive and the note beside it have the same trouble. It
/// names the folder, because the file still has the name it gets while it is written.
#[cfg(windows)]
fn warn_of_an_open_file(path: &Path, why: &str) {
    static WARNED: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    let folder = path.parent().unwrap_or(path).to_path_buf();
    let mut warned = WARNED.lock().unwrap_or_else(PoisonError::into_inner);
    if !warned.contains(&folder) {
        crate::term::warn_without_a_term(&format!(
            "other accounts may be able to read what this run writes to {}, because {why}",
            folder.display()
        ));
        warned.push(folder);
    }
}

/// Creates a folder only its owner can open.
#[cfg(windows)]
pub fn create_private_dir(path: &Path) -> Result<()> {
    let path = absolute(path);
    std::fs::create_dir(&path).map_err(|e| Error::io(&path, e))?;
    if !private().covers(&path) {
        make_private(&path)?;
    }
    Ok(())
}

/// Restricts a folder this process created just now, or removes it.
#[cfg(windows)]
fn make_private(folder: &Path) -> std::result::Result<(), Unrestricted> {
    let restricted = restrict(folder, Kind::Folder)
        .and_then(|()| is_still_empty(folder).map_err(Unrestricted::Failed));
    if restricted.is_err() {
        // Only when it is empty, because another account may have put something in it
        let _ = std::fs::remove_dir(folder);
    }
    restricted?;
    private().created.push(folder.to_path_buf());
    Ok(())
}

/// Refuses a folder that another account wrote into before its rights were set.
#[cfg(windows)]
fn is_still_empty(path: &Path) -> Result<()> {
    let mut entries = std::fs::read_dir(path).map_err(|e| Error::io(path, e))?;
    match entries.next() {
        None => Ok(()),
        Some(_) => Err(cannot_restrict(
            path,
            "another program wrote into it while it was made",
        )),
    }
}

/// Restricts a folder that is there already to its owner.
#[cfg(windows)]
pub fn set_dir_owner_only(path: &Path) -> Result<()> {
    let path = absolute(path);
    let is_done = {
        let private = private();
        private.covers(&path) || private.restricted.contains(&path)
    };
    if is_done {
        return Ok(());
    }
    restrict(&path, Kind::Folder)?;
    private().restricted.push(path);
    Ok(())
}

/// Restricts a file that is there already to its owner.
#[cfg(windows)]
pub fn set_file_owner_only(path: &Path) -> Result<()> {
    Ok(restrict(&absolute(path), Kind::File)?)
}

/// Why a file or folder is not the user's alone.
#[cfg(windows)]
enum Unrestricted {
    /// Nothing there can be, because the disk has no rights or is a network share
    KeepsNoRights { path: PathBuf, why: &'static str },
    /// It could have been
    Failed(Error),
}

#[cfg(windows)]
impl From<Unrestricted> for Error {
    fn from(why: Unrestricted) -> Self {
        match why {
            Unrestricted::KeepsNoRights { path, why } => cannot_restrict(&path, why),
            Unrestricted::Failed(e) => e,
        }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    File,
    Folder,
}

/// What `icacls` is asked to give each account. A folder's rights go on to what is created in
/// it.
fn grants_for(user: &str, kind: Kind) -> Vec<String> {
    let rights = match kind {
        Kind::File => "F",
        Kind::Folder => "(OI)(CI)F",
    };
    let others = ADMINISTRATORS.into_iter().filter(|id| *id != user);
    std::iter::once(user)
        .chain(others)
        .map(|id| format!("*{id}:{rights}"))
        .collect()
}

/// Gives a file or folder to the user and the administrators, and to nobody else.
///
/// The rights are read back, because `icacls` leaves alone the rights that another account was
/// given for this very file, and on a disk without rights it can report success.
#[cfg(windows)]
fn restrict(path: &Path, kind: Kind) -> std::result::Result<(), Unrestricted> {
    // The share may know the user by another account, which this would lock out
    if crate::home::is_on_a_share(path) {
        let why = "rad-backup changes no rights on a network share";
        return Err(keeps_none(path, why));
    }
    let user = user_id().map_err(Unrestricted::Failed)?;
    let grants = grants_for(user, kind);
    // The user's own rights come first, or dropping the inherited ones could lock the user out
    let mut give = vec![path.as_os_str(), "/grant:r".as_ref()];
    give.extend(grants.iter().map(std::ffi::OsStr::new));
    let icacls = |args: &[&std::ffi::OsStr]| {
        let said = system_tool_from_env("icacls.exe").output(args);
        said.map_err(|e| cannot_restrict(path, &e.one_line()))
    };
    let given = icacls(&give).and_then(|_| icacls(&[path.as_os_str(), "/inheritance:r".as_ref()]));
    let listed = icacls(&[path.as_os_str()]).map(|listed| count_of_accounts(&listed));
    let no_rights = "this disk keeps no rights for a file or folder";
    Err(match (given, listed) {
        (Ok(_), Ok(found)) if found == grants.len() => return Ok(()),
        // A disk without rights lists no account, or everyone
        (_, Ok(0)) => keeps_none(path, no_rights),
        (Ok(_), Ok(found)) if found < grants.len() => keeps_none(path, no_rights),
        (Err(why), _) | (_, Err(why)) => Unrestricted::Failed(why),
        (Ok(_), Ok(_)) => Unrestricted::Failed(Error::refused(
            format!("other accounts were given rights to {}", path.display()),
            format!(
                "take them back with `icacls {} /reset`, then run this again",
                crate::term::shell_quoted(&path.display().to_string())
            ),
        )),
    })
}

#[cfg(windows)]
fn keeps_none(path: &Path, why: &'static str) -> Unrestricted {
    Unrestricted::KeepsNoRights {
        path: path.to_path_buf(),
        why,
    }
}

#[cfg(windows)]
fn cannot_restrict(path: &Path, why: &str) -> Error {
    Error::io(path, std::io::Error::other(why))
}

/// How many accounts `icacls` lists. Each is `NAME:(RIGHTS)`, and no file name or account name
/// holds a colon. The names are in the language of the system, so they are not compared.
fn count_of_accounts(listed: &str) -> usize {
    listed.matches(":(").count()
}

/// The id of the account this runs as.
#[cfg(windows)]
fn user_id() -> Result<&'static str> {
    static ID: OnceLock<String> = OnceLock::new();
    if let Some(id) = ID.get() {
        return Ok(id);
    }
    let whoami = system_tool_from_env("whoami.exe");
    let said = whoami.output(&["/user", "/fo", "csv", "/nh"])?;
    let id = id_in(&said).ok_or_else(|| {
        Error::refused(
            "Windows did not say which account runs this, so no file can be made readable by you \
             alone",
            "run `whoami /user`, which should print an id that starts with S-1",
        )
    })?;
    Ok(ID.get_or_init(|| id.to_string()))
}

/// The id in what `whoami /user /fo csv /nh` prints, which is `"machine\user","S-1-5-21-..."`.
fn id_in(said: &str) -> Option<&str> {
    let (_, id) = said.trim().strip_suffix('"')?.rsplit_once('"')?;
    let is_id = |it: &str| it.chars().all(|c| c.is_ascii_digit() || c == '-');
    id.strip_prefix("S-1-").is_some_and(is_id).then_some(id)
}

/// A program of Windows itself, by its full path, because one of that name can be earlier on
/// PATH.
#[cfg(windows)]
fn system_tool_from_env(name: &str) -> crate::exec::Tool {
    let windows = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    crate::exec::Tool::on_path(PathBuf::from(windows).join("System32").join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_account_id_is_read_whatever_the_name_before_it() {
        let id = "S-1-5-21-1004336348-1177238915-682003330-1001";
        for name in ["pc\\maria", "pc\\Μαρία \u{fffd}", "a\",\"b"] {
            let said = format!("\"{name}\",\"{id}\"\r\n");
            assert_eq!(id_in(&said), Some(id));
        }
        for said in ["", "ERROR: no", "\"pc\\me\",\"\"", "\"pc\\me\",\"S-1-5 *\""] {
            assert_eq!(id_in(said), None, "{said}");
        }
    }

    #[test]
    fn system_backing_up_its_own_home_is_granted_rights_once() {
        assert_eq!(
            grants_for("S-1-5-18", Kind::File),
            ["*S-1-5-18:F", "*S-1-5-32-544:F"]
        );
        assert_eq!(grants_for("S-1-5-21-7", Kind::Folder).len(), 3);
    }

    #[test]
    fn every_account_icacls_lists_is_counted_and_nothing_else_is() {
        let listed = "C:\\a (b)\\key NT AUTHORITY\\SYSTEM:(F)\r\n             \
                      VORDEFINIERT\\Administratoren:(I)(F)\r\n             \
                      Jeder:(OI)(CI)(RX)\r\n\r\n1 Dateien verarbeitet: 0 Fehler\r\n";
        assert_eq!(count_of_accounts(listed), 3);
        assert_eq!(count_of_accounts("E:\\key \r\n1 file processed\r\n"), 0);
    }

    /// Asks Windows itself, which `whoami` and `icacls` in the tests above do not
    #[cfg(windows)]
    #[test]
    fn what_this_tool_makes_private_lists_three_accounts_wherever_it_is_made() {
        let icacls = system_tool_from_env("icacls.exe");
        let accounts = |path: &Path| {
            let listed = icacls.output(&[path.as_os_str()]).expect("icacls runs");
            assert!(!listed.contains("Everyone"), "{listed}");
            count_of_accounts(&listed)
        };
        let expected = grants_for(user_id().expect("whoami answers"), Kind::File).len();
        let open = std::env::temp_dir().join(format!("rad-backup-acl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&open);
        std::fs::create_dir(&open).expect("the temp directory is writable");
        let everyone = ["/grant", "*S-1-1-0:(OI)(CI)F"].map(std::ffi::OsStr::new);
        icacls
            .output(&[&[open.as_os_str()][..], &everyone].concat())
            .expect("the folder can be opened to everyone");

        let file = open.join("archive");
        std::fs::write(&file, b"an older one").expect("the folder is writable");
        drop(create_private_file(&file).expect("it is creatable"));
        assert_eq!(accounts(&file), expected, "a file in an open folder");
        assert_eq!(std::fs::read(&file).expect("its owner reads it"), b"");

        let folder = open.join("folder");
        create_private_dir(&folder).expect("it is creatable");
        assert_eq!(accounts(&folder), expected, "a folder in an open folder");
        drop(create_private_file(&folder.join("key")).expect("it is creatable"));
        assert_eq!(accounts(&folder.join("key")), expected, "a file in it");

        let there = open.join("there");
        std::fs::create_dir(&there).expect("the folder is writable");
        set_dir_owner_only(&there).expect("it is restricted");
        assert_eq!(accounts(&there), expected, "a folder that was there");

        let given = open.join("given");
        std::fs::create_dir(&given).expect("the folder is writable");
        icacls
            .output(&[&[given.as_os_str()][..], &everyone].concat())
            .expect("the folder can be opened to everyone");
        assert!(
            set_dir_owner_only(&given).is_err(),
            "everyone still has the rights given for this very folder"
        );

        assert!(!is_open_to_others(&open), "this disk keeps rights");
        let left = std::fs::read_dir(&open).expect("it lists").count();
        assert_eq!(left, 4, "a folder used on the way is left behind");
        std::fs::remove_dir_all(&open).expect("its owner deletes it");
    }

    /// This machine's own disk, reached as a share, stands in for another machine's.
    #[cfg(windows)]
    #[test]
    fn on_a_network_share_a_folder_is_refused_and_a_file_is_written_and_replaced() {
        use std::io::Write as _;

        let local = std::env::temp_dir().join(format!("rad-backup-share-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&local);
        std::fs::create_dir(&local).expect("the temp directory is writable");
        let share = local.display().to_string().replacen(':', "$", 1);
        let share = PathBuf::from(format!("\\\\localhost\\{share}"));
        if let Err(e) = std::fs::read_dir(&share) {
            // Past the test runner, which hides what a passing test prints
            let _ = writeln!(
                std::io::stderr(),
                "\n::warning::SKIPPED, network shares are not tested: {} does not open: {e}",
                share.display()
            );
            let _ = std::fs::remove_dir_all(&local);
            return;
        }

        assert!(is_open_to_others(&share), "a home there is not refused");
        assert!(create_private_dir(&share.join("folder")).is_err());
        let entries = || std::fs::read_dir(&local).expect("it lists").count();
        assert_eq!(entries(), 0, "a refused folder is left behind");

        let file = share.join("archive");
        for content in [b"older", b"newer"] {
            crate::perms::write_atomically(&file, content, crate::perms::MODE_SECRET)
                .expect("a file is only warned about");
            assert_eq!(std::fs::read(&file).expect("it is there"), content);
        }
        assert_eq!(entries(), 1, "a file used on the way is left behind");
        std::fs::remove_dir_all(&local).expect("its owner deletes it");
    }
}
