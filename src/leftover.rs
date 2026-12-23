//! Clears a run's working folder when the run is killed.
//!
//! The folder can hold an unencrypted private repository, a copy of the key, and a node that a
//! restore started with that key. A second process outlives the run and clears it at once. When
//! that process dies too, as in a power cut, a note in the state directory leads the next run
//! to the folder, whichever `--temp-dir` it gets.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ExitCode};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::cmd::Scratch;
use crate::error::Result;

/// The argument that makes this program the process that waits for a run to end
const ARGUMENT: &str = "--clear-when-orphaned";
/// What a run writes to that process once it has cleared the folder itself
const DONE: &str = "done";
/// How long a node gets to stop
const STOP_WINDOW: Duration = Duration::from_secs(30);
const STOP_POLL: Duration = Duration::from_millis(200);

/// This program's file, set only when it runs as `rad-backup`
static PROGRAM: OnceLock<PathBuf> = OnceLock::new();

/// Runs as the waiting process when the arguments ask for that, and notes the program's own
/// file otherwise.
pub fn main_from_env() -> Option<ExitCode> {
    let mut args = std::env::args_os().skip(1);
    if args.next().is_none_or(|first| first != ARGUMENT) {
        if let Ok(program) = std::env::current_exe() {
            let _ = PROGRAM.set(program);
        }
        return None;
    }
    let folder = args.next().map(PathBuf::from).unwrap_or_default();
    let mut said = String::new();
    // The run holds the other end of the pipe, so this returns when it ends, however it ends
    let _ = std::io::stdin().read_to_string(&mut said);
    if said != DONE && Scratch::is_one(&folder) {
        clear(&folder);
    }
    Some(ExitCode::SUCCESS)
}

/// Stops the node in a dead run's folder, then deletes the folder.
fn clear(folder: &Path) {
    let home = crate::network::home_in(folder);
    let rad = crate::rad::Rad::new(home.path());
    let socket = home.control_socket_from_env();
    let deadline = Instant::now() + STOP_WINDOW;
    // A node that was still starting finds its folder gone and ends by itself
    while folder.exists() && Instant::now() < deadline {
        // Only a restore starts a node, and only in a home of its own. Any other command leaves
        // the socket alone, because `RAD_SOCKET` may name the user's node.
        match home.path().is_dir() && answers(&socket) {
            true => drop(rad.stop_node()),
            false => drop(std::fs::remove_dir_all(folder)),
        }
        std::thread::sleep(STOP_POLL);
    }
}

/// Whether a node answers on a control socket.
#[cfg(unix)]
fn answers(socket: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(socket).is_ok()
}

#[cfg(not(unix))]
fn answers(_socket: &Path) -> bool {
    false
}

/// Whether a node answers in a working folder. `RAD_SOCKET` is not read, because it was set
/// for this run and the folder is another run's.
fn has_a_node(folder: &Path) -> bool {
    answers(&crate::network::home_in(folder).control_socket_at())
}

/// Looks after one working folder for as long as the run lives.
pub struct Watch {
    child: Option<Child>,
    /// Locked until this process ends, which is how another run tells that it did
    note: Option<(PathBuf, File)>,
}

impl Watch {
    /// Starts looking after `folder`. A run goes on without it, because it only matters when
    /// the run is killed, and says so.
    pub fn over(folder: &Path) -> Self {
        let Some(program) = PROGRAM.get() else {
            return Self {
                child: None,
                note: None,
            };
        };
        let folder = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
        let unprotected = |what: &str, why: String| {
            crate::term::warn_without_a_term(&format!(
                "{what}: {why}. If this run is killed, delete {} yourself",
                folder.display()
            ));
        };
        let note = write_note(&folder)
            .map_err(|e| unprotected("the working folder could not be noted", e.to_string()))
            .ok();
        let child = start(program, &folder)
            .map_err(|e| unprotected("the working folder is not watched", e.to_string()))
            .ok();
        Self { child, note }
    }

    /// Ends the watch once the run has cleared the folder.
    pub fn done(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Some(mut pipe) = child.stdin.take() {
                let _ = pipe.write_all(DONE.as_bytes());
            }
            let _ = child.wait();
        }
        if let Some((path, _lock)) = self.note.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Starts the process that waits, through a shell that has it ignore the signal systemd sends to
/// every process of a unit it stops. It ends by itself once the run is gone.
#[cfg(unix)]
fn start(program: &Path, folder: &Path) -> Result<Child> {
    let ignoring = r#"trap '' TERM; exec "$0" "$@""#;
    crate::exec::Tool::on_path("/bin/sh").waiting(&[
        "-c".as_ref(),
        ignoring.as_ref(),
        program.as_os_str(),
        ARGUMENT.as_ref(),
        folder.as_os_str(),
    ])
}

#[cfg(not(unix))]
fn start(program: &Path, folder: &Path) -> Result<Child> {
    crate::exec::Tool::on_path(program).waiting(&[ARGUMENT.as_ref(), folder.as_os_str()])
}

fn notes_from_env() -> Result<PathBuf> {
    Ok(crate::state::directory_from_env()?.join("working-folders"))
}

fn write_note(folder: &Path) -> Result<(PathBuf, File)> {
    let notes = notes_from_env()?;
    std::fs::create_dir_all(&notes).map_err(|e| crate::error::Error::io(&notes, e))?;
    crate::perms::set_dir_owner_only(&notes)?;
    let path = notes.join(std::process::id().to_string());
    let mut note = crate::perms::create_private_file(&path)?;
    fill_note(&path, &mut note, folder)?;
    Ok((path, note))
}

fn fill_note(path: &Path, note: &mut File, folder: &Path) -> Result<()> {
    let written = note
        .try_lock()
        .map_err(std::io::Error::from)
        .and_then(|()| note.write_all(folder.as_os_str().as_encoded_bytes()));
    written.map_err(|e| {
        // An empty note names no folder, so no later run would delete it
        let _ = std::fs::remove_file(path);
        crate::error::Error::io(path, e)
    })
}

/// What a killed run left that this one did not clear.
#[derive(Debug, PartialEq, Eq)]
pub enum Leftover {
    /// A node with the user's key still answers there
    Node(PathBuf),
    /// Nothing says whether a run still uses it
    Unknown(PathBuf),
}

/// Deletes the working folders of runs that are dead, and returns the ones it could not judge
/// or that a node still uses.
///
/// `beside` is where this run puts its own folder, and is searched for folders with no note.
pub fn sweep(beside: &Path) -> Vec<Leftover> {
    if PROGRAM.get().is_none() {
        return Vec::new();
    }
    let mut left = Vec::new();
    let mut noted = Vec::new();
    let notes = notes_from_env()
        .ok()
        .and_then(|at| std::fs::read_dir(at).ok());
    for note in notes.into_iter().flatten().flatten() {
        let Ok(text) = std::fs::read_to_string(note.path()) else {
            continue;
        };
        let folder = PathBuf::from(text);
        let is_dead = File::open(note.path()).is_ok_and(|file| file.try_lock().is_ok());
        if has_a_node(&folder) {
            left.push(Leftover::Node(folder.clone()));
        } else if is_dead {
            if folder.exists() && Scratch::is_one(&folder) {
                match std::fs::remove_dir_all(&folder) {
                    Ok(()) => crate::term::warn_without_a_term(&format!(
                        "deleted {}, which a run that was stopped left behind",
                        folder.display()
                    )),
                    Err(_) => left.push(Leftover::Unknown(folder.clone())),
                }
            }
            // The folder may be on a disk that is not mounted now
            if !folder.exists() && folder.parent().is_some_and(Path::exists) {
                let _ = std::fs::remove_file(note.path());
            }
        }
        noted.push(folder);
    }
    let beside = std::path::absolute(beside).unwrap_or_else(|_| beside.to_path_buf());
    for entry in std::fs::read_dir(beside).into_iter().flatten().flatten() {
        let folder = entry.path();
        if Scratch::is_one(&folder) && !noted.contains(&folder) {
            left.push(match has_a_node(&folder) {
                true => Leftover::Node(folder),
                false => Leftover::Unknown(folder),
            });
        }
    }
    left
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_that_cannot_be_locked_is_not_left_behind() {
        let scratch = crate::key::tests::TestScratch::create("leftover-note");
        let path = scratch.path_of("note");
        let mut note = File::create(&path).expect("it is creatable");
        let holder = File::open(&path).expect("it opens");
        holder.try_lock().expect("nothing else locks it");

        assert!(fill_note(&path, &mut note, Path::new("/folder")).is_err());

        assert!(!path.exists(), "an empty note is left");
    }
}
