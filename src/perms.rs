//! Owner-only files and directories, on systems that can express it.

use std::path::Path;

use crate::error::{Error, Result};

/// Copies a file that may hold key material, writing it owner-only. A missing source is
/// skipped, because an archive of one tier does not include what another tier would.
pub fn copy_secret(from: &Path, to: &Path) -> Result<()> {
    if !from.is_file() {
        return Ok(());
    }
    let bytes = zeroize::Zeroizing::new(std::fs::read(from).map_err(|e| Error::io(from, e))?);
    write_atomically(to, &bytes, MODE_SECRET)
}

/// Copies a file that holds nothing secret, writing it at the mode `rad` gives it in a home.
/// The staging copy sat owner-only beside a private key, and that mode must not carry over.
pub fn copy_doc(from: &Path, to: &Path) -> Result<()> {
    if !from.is_file() {
        return Ok(());
    }
    // Staged like a key, because a half-written `config.json` leaves a home that will not
    // start
    let bytes = std::fs::read(from).map_err(|e| Error::io(from, e))?;
    write_atomically(to, &bytes, MODE_DOC)
}

pub use crate::container::{MODE_DOC, MODE_SECRET};
/// The mode of a working directory, or a home.
#[cfg(unix)]
pub const MODE_DIR: u32 = 0o700;

#[cfg(unix)]
mod platform {
    use super::{Error, Path, Result};

    pub fn create_private_file(path: &Path) -> Result<std::fs::File> {
        use std::os::unix::fs::OpenOptionsExt;

        // open(2) applies its mode only when it creates the file, and follows an existing
        // symlink, so the path is unlinked first. `create_new` then fails if something
        // recreates the path in between.
        match std::fs::remove_file(path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::io(path, e)),
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(super::MODE_SECRET)
            .open(path)
            .map_err(|e| Error::io(path, e))
    }

    pub fn create_private_dir(path: &Path) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;

        std::fs::DirBuilder::new()
            .mode(super::MODE_DIR)
            .create(path)
            .map_err(|e| Error::io(path, e))
    }

    pub fn set_dir_owner_only(path: &Path) -> Result<()> {
        set_mode(path, super::MODE_DIR)
    }

    pub fn set_file_owner_only(path: &Path) -> Result<()> {
        set_mode(path, super::MODE_SECRET)
    }

    pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let permissions = std::fs::Permissions::from_mode(mode);
        std::fs::set_permissions(path, permissions).map_err(|e| Error::io(path, e))
    }

    /// Whether two paths sit on the same filesystem. `false` proves a backup outlives the
    /// disk holding the home, and `true` proves nothing, because a synced directory leaves the
    /// machine whatever `dev` says.
    pub fn same_device(left: &Path, right: &Path) -> Option<bool> {
        use std::os::unix::fs::MetadataExt;

        let left = std::fs::metadata(left).ok()?;
        let right = std::fs::metadata(right).ok()?;
        Some(left.dev() == right.dev())
    }

    /// Whether a disk is mounted at `path`, which then has another device than its parent.
    pub fn is_a_mount(path: &Path) -> bool {
        path.parent()
            .is_some_and(|parent| same_device(path, parent) == Some(false))
    }
}

#[cfg(not(unix))]
mod platform {
    use super::{Path, Result};

    #[cfg(windows)]
    pub use crate::acl::{
        create_private_dir, create_private_file, set_dir_owner_only, set_file_owner_only,
    };

    #[cfg(not(windows))]
    pub use super::unprotected::{
        create_private_dir, create_private_file, set_dir_owner_only, set_file_owner_only,
    };

    /// Nothing to do, because there are no mode bits. A file made owner-only stays so, a config
    /// too.
    pub fn set_mode(_path: &Path, _mode: u32) -> Result<()> {
        Ok(())
    }

    /// Whether two paths sit on the same volume, or `None` when either cannot be resolved. A
    /// junction or a mapped drive can still fool it.
    pub fn same_device(left: &Path, right: &Path) -> Option<bool> {
        use std::path::Component;

        let volume = |path: &Path| -> Option<String> {
            std::fs::canonicalize(path).ok().and_then(|path| {
                path.components().next().and_then(|first| match first {
                    Component::Prefix(prefix) => {
                        Some(prefix.as_os_str().to_string_lossy().to_lowercase())
                    }
                    _ => None,
                })
            })
        };
        Some(volume(left)? == volume(right)?)
    }

    /// Always, because a missing drive letter already fails on its own here.
    pub fn is_a_mount(_path: &Path) -> bool {
        true
    }
}

/// A system that is neither unix nor Windows, where nothing here knows how to keep a file private.
#[cfg(all(not(unix), not(windows)))]
mod unprotected {
    use super::{Error, Path, Result};

    fn refuse<T>(path: &Path) -> Result<T> {
        let why = "this program cannot make it private on this system";
        Err(Error::io(path, std::io::Error::other(why)))
    }

    pub fn create_private_file(path: &Path) -> Result<std::fs::File> {
        refuse(path)
    }

    pub fn create_private_dir(path: &Path) -> Result<()> {
        refuse(path)
    }

    pub fn set_dir_owner_only(path: &Path) -> Result<()> {
        refuse(path)
    }

    pub fn set_file_owner_only(path: &Path) -> Result<()> {
        refuse(path)
    }
}

/// Restricts a directory, or a file, that is there already to its owner. Call it before anything
/// is written into it.
pub use platform::{set_dir_owner_only, set_file_owner_only};

pub use platform::{create_private_file, is_a_mount, same_device, set_mode};

/// Deletes or renames what a node had open. Windows refuses that while a program that is ending
/// still has a file open there, so it is tried again for a few seconds.
pub fn once_closed<T>(change: impl Fn() -> std::io::Result<T>) -> std::io::Result<T> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        match change() {
            Err(e)
                if cfg!(windows)
                    && e.kind() != std::io::ErrorKind::NotFound
                    && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            done => return done,
        }
    }
}

/// Creates a directory only its owner can enter, with that mode from the moment it exists.
///
/// Refuses an existing path, because a directory someone else created first carries their
/// permissions. The parent must exist already.
pub use platform::create_private_dir;

/// Puts `bytes` at `path` so the path holds either its old content or all of the new, never a
/// prefix or nothing.
///
/// `create_private_file` unlinks the target first, so writing in place would lose the old key
/// on a crash. The content is staged beside the target and renamed over it. The parent is not
/// fsynced, because a lost rename keeps the old file.
pub fn write_atomically(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut staging_path = path.as_os_str().to_os_string();
    staging_path.push(".partial");
    let staging_path = std::path::PathBuf::from(staging_path);

    let staged = (|| -> Result<()> {
        use std::io::Write as _;

        // Owner-only from its first byte, so key material is never readable under a
        // predictable name
        let mut file = create_private_file(&staging_path)?;
        file.write_all(bytes)
            .map_err(|e| Error::io(&staging_path, e))?;
        // Synced before the rename, because a rename is atomic against a crash only over
        // content already on disk
        file.sync_all().map_err(|e| Error::io(&staging_path, e))?;
        drop(file);
        set_mode(&staging_path, mode)?;
        std::fs::rename(&staging_path, path).map_err(|e| Error::io(&staging_path, e))
    })();

    if staged.is_err() {
        // Cleanup is best effort, because the error being returned is the one worth reading
        let _ = std::fs::remove_file(&staging_path);
    }
    staged
}

/// Writes a file only its owner can read, created with those permissions, because a private
/// key that is briefly world-readable has been read.
pub fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;

    let mut file = create_private_file(path)?;
    // The path is attached, because a bare "No space left on device" does not say which key or
    // archive failed
    file.write_all(bytes).map_err(|e| Error::io(path, e))?;
    file.flush().map_err(|e| Error::io(path, e))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Says that a test about a mode-000 path checked nothing, because this process reads
    /// through any mode (root, or anything holding `CAP_DAC_OVERRIDE`). CI runs unprivileged,
    /// so a skip there is a run that only looks covered and fails instead.
    #[cfg(unix)]
    pub(crate) fn skip_as_privileged_from_env(what: &str) {
        assert!(
            std::env::var_os("CI").is_none(),
            "CI reads through mode 000, so this checks nothing: {what}"
        );
        eprintln!("skipping {what}: this process reads through mode 000");
    }

    #[test]
    fn a_replacement_that_cannot_even_be_staged_leaves_the_original_alone() {
        // Owner-only, like every fixture that writes a file named after a key
        let scratch = crate::key::tests::TestScratch::create("perms-keeps-the-original");
        let path = scratch.path_of("radicle");
        std::fs::write(&path, b"the identity already here").expect("a file worth protecting");
        // The staging name is occupied, so the replacement fails at its first step
        std::fs::create_dir(scratch.path_of("radicle.partial"))
            .expect("the staging name is occupied");

        assert!(write_atomically(&path, b"the identity being restored", MODE_SECRET).is_err());

        // Writing in place would unlink the target first and lose both identities
        assert_eq!(
            std::fs::read(&path).expect("the original is still readable"),
            b"the identity already here"
        );
    }

    #[test]
    fn a_replacement_that_worked_leaves_no_staging_file_behind() {
        let scratch = crate::key::tests::TestScratch::create("perms-sweeps-up");
        let path = scratch.path_of("radicle");
        write_atomically(&path, b"the identity being restored", MODE_SECRET)
            .expect("the write succeeds");

        assert_eq!(
            std::fs::read(&path).expect("the new content is readable"),
            b"the identity being restored"
        );
        assert!(
            !scratch.path_of("radicle.partial").exists(),
            "the staging name must not survive a successful write"
        );
    }

    /// Pins the mode values themselves, because a test comparing a mode read back with the
    /// constant it was written from still passes when the constant is wrong.
    #[test]
    fn a_secret_and_a_directory_are_owner_only_and_a_document_is_not() {
        assert_eq!(MODE_SECRET, 0o600);
        #[cfg(unix)]
        assert_eq!(MODE_DIR, 0o700);
        assert_eq!(MODE_DOC, 0o644);
    }

    /// The staging file is created owner-only, so the requested mode is applied afterwards or
    /// not at all. Without that step every restored `config.json` comes out `0600`.
    #[cfg(unix)]
    #[test]
    fn a_document_lands_at_the_mode_a_native_home_would_have() {
        use std::os::unix::fs::PermissionsExt as _;

        let scratch = crate::key::tests::TestScratch::create("perms-carries-the-mode");
        let secret = scratch.path_of("radicle");
        let doc = scratch.path_of("config.json");
        write_atomically(&secret, b"a key", MODE_SECRET).expect("the key is written");
        write_atomically(&doc, b"{}", MODE_DOC).expect("the config is written");

        let mode_of = |path: &std::path::Path| {
            std::fs::metadata(path)
                .expect("the file was just written")
                .permissions()
                .mode()
                & 0o777
        };
        assert_eq!(mode_of(&secret), MODE_SECRET);
        assert_eq!(mode_of(&doc), MODE_DOC);
    }
}
