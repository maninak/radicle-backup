//! Spawning `rad`, `git` and the system helpers with a scrubbed environment.

// Never link the `radicle` crate in place of spawning the user's `rad`, because that ties
// every archive to one `rad` version. Revisit if heartwood publishes a stable archive API.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read as _, Seek as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::error::{Error, Result};
use crate::home::Home;
use crate::key::SecretKey;

/// The passphrases a child process may inherit.
///
/// A child's environment is readable by anything it runs, such as a git hook, a credential
/// helper or a pager. So every passphrase a spawn does not name is removed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Secrets {
    /// No passphrase.
    None,
    /// One passphrase. `rad` gets the Radicle key's, because `rad node start`, `rad seed` and
    /// `rad follow` sign with that key.
    Only(crate::crypt::Protects),
}

/// The trimmed stdout and stderr of a finished program, whatever its exit status.
pub struct Spoken {
    pub is_success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// A program to spawn, with the Radicle home and passphrases its environment carries.
#[derive(Clone)]
pub struct Tool {
    program: OsString,
    home: Option<PathBuf>,
    secrets: Secrets,
    /// The Radicle key's passphrase as the user typed it, when the environment has none
    key_passphrase: Option<zeroize::Zeroizing<String>>,
    /// Whether `--verbose` shows what the program prints
    is_overheard: bool,
    /// Whether the program starts another one and leaves it running, as `rad node start` does
    is_leaving_one_running: bool,
}

/// The result of a yes-or-no probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    /// The probe failed to answer. `said` holds its stderr, so a report can name the reason.
    CouldNotAsk {
        said: String,
    },
}

/// The binary `RAD` names, to run in place of `rad` from PATH.
///
/// An empty `RAD` counts as unset. The value stays an `OsString`, so a non-UTF-8 path works.
pub fn rad_override_from_env() -> Option<OsString> {
    std::env::var_os("RAD").filter(|rad| !rad.is_empty())
}

/// Explains why `rad` could not be run.
///
/// The message names `RAD` when it is set, because PATH is never searched then.
pub fn rad_missing(rad_override: Option<&OsStr>) -> String {
    match rad_override {
        Some(rad) => format!("RAD is set to {}, but it could not be run", rad.display()),
        None => "rad is not on PATH".to_string(),
    }
}

#[cfg(unix)]
fn leave_the_group(command: &mut Command) {
    std::os::unix::process::CommandExt::process_group(command, 0);
}

/// Gives the program a console of its own with no window, because Windows ends every program
/// of a console when its window closes.
#[cfg(windows)]
fn leave_the_group(command: &mut Command) {
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::os::windows::process::CommandExt::creation_flags(
        command,
        CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
    );
}

#[cfg(all(not(unix), not(windows)))]
fn leave_the_group(_command: &mut Command) {}

/// Runs a program that leaves another one running, and returns what it printed.
///
/// On Windows the one left running holds every pipe the first one had, so reading a pipe to
/// its end would wait until the node stops. A file has an end without that. It holds a pipe
/// that this program's own output goes to as well, which cannot be helped without `unsafe`
/// code.
fn output_through_files(command: &mut Command) -> io::Result<Output> {
    static NTH: AtomicUsize = AtomicUsize::new(0);
    let nth = NTH.fetch_add(1, Ordering::Relaxed);
    let created = |stream: &str| {
        let name = format!("rad-backup-said-{}-{nth}-{stream}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        // It stays open here, and the name goes at once or when the last program closes it
        let _ = std::fs::remove_file(&path);
        io::Result::Ok(file)
    };
    let (mut stdout, mut stderr) = (created("stdout")?, created("stderr")?);
    let status = command
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?)
        .status()?;
    let said = |file: &mut File| {
        let mut said = Vec::new();
        file.rewind()?;
        file.read_to_end(&mut said)?;
        io::Result::Ok(said)
    };
    Ok(Output {
        status,
        stdout: said(&mut stdout)?,
        stderr: said(&mut stderr)?,
    })
}

impl Tool {
    /// `rad` pointed at the Radicle home `home`, honouring a `RAD` override.
    pub fn rad(home: &Path) -> Self {
        Self {
            program: rad_override_from_env().unwrap_or_else(|| OsString::from("rad")),
            home: Some(home.to_path_buf()),
            secrets: Secrets::Only(crate::crypt::Protects::RadicleKey),
            key_passphrase: None,
            is_overheard: false,
            is_leaving_one_running: false,
        }
    }

    /// The same program, whose output is text for a person and is shown under `--verbose`.
    /// Never for a call whose output is data or can hold a secret.
    pub fn overheard(&self) -> Self {
        Self {
            is_overheard: true,
            ..self.clone()
        }
    }

    /// Hands the program the Radicle key's passphrase, so that it does not ask for it.
    pub fn with_key_passphrase(self, key_passphrase: Option<zeroize::Zeroizing<String>>) -> Self {
        Self {
            key_passphrase,
            ..self
        }
    }

    /// The same `rad`, to start the node with.
    ///
    /// The node decrypts its key with any `RAD_PASSPHRASE` it is given, and dies when that key has
    /// no passphrase. So such a key's node gets none.
    pub fn for_node_start(&self) -> Self {
        let key = self
            .home
            .as_ref()
            .map(|home| SecretKey::read(Home::at(home).secret_key()));
        let starting = Self {
            is_leaving_one_running: true,
            ..self.clone()
        };
        match key {
            Some(Ok(key)) if !key.protection().is_encrypted() => Self {
                secrets: Secrets::None,
                key_passphrase: None,
                ..starting
            },
            _ => starting,
        }
    }

    /// A program on PATH, with no Radicle home and no passphrase.
    pub fn on_path(program: impl AsRef<OsStr>) -> Self {
        Self {
            program: program.as_ref().to_os_string(),
            home: None,
            secrets: Secrets::None,
            key_passphrase: None,
            is_overheard: false,
            is_leaving_one_running: false,
        }
    }

    /// `git`, honouring a `GIT` override.
    pub fn git() -> Self {
        Self {
            program: std::env::var_os("GIT").unwrap_or_else(|| OsString::from("git")),
            home: None,
            secrets: Secrets::None,
            key_passphrase: None,
            is_overheard: false,
            is_leaving_one_running: false,
        }
    }

    /// Runs the program and returns its stdout, failing on a non-zero exit.
    pub fn output<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<String> {
        let finished = self.raw(args)?;
        if !finished.status.success() {
            return Err(self.failure(args, &finished));
        }
        Ok(String::from_utf8_lossy(&finished.stdout).into_owned())
    }

    /// Runs the program and returns its stdout, or `None` on a non-zero exit.
    ///
    /// Suits queries where absence is a legitimate result, such as a ref that does not exist.
    pub fn answer<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<Option<String>> {
        let finished = self.raw(args)?;
        if !finished.status.success() {
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&finished.stdout).into_owned()))
    }

    /// Runs a program whose output is secret and returns `ask`'s verdict on it, never the
    /// text.
    ///
    /// `systemctl --user show-environment` prints the archive passphrase when systemd holds
    /// it. Every buffer this function owns is wiped on drop. The pipe buffer inside
    /// `Command::output` is private to the standard library and stays out of reach.
    pub fn confided<S: AsRef<OsStr>>(
        &self,
        args: &[S],
        ask: impl Fn(&str) -> bool,
    ) -> Result<bool> {
        let finished = self.raw(args)?;
        let stdout = zeroize::Zeroizing::new(finished.stdout);
        let text = zeroize::Zeroizing::new(String::from_utf8_lossy(&stdout).into_owned());
        Ok(ask(&text))
    }

    /// Runs the program and returns what it printed, whatever it exited with.
    ///
    /// Suits programs that answer through a non-zero exit, such as `systemctl is-enabled`,
    /// which prints `disabled` and exits 1.
    pub fn spoken<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<Spoken> {
        let finished = self.raw(args)?;
        Ok(Spoken {
            is_success: finished.status.success(),
            stdout: String::from_utf8_lossy(&finished.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&finished.stderr).trim().to_string(),
        })
    }

    /// Runs a command whose failure is not the run's failure, and returns why it failed.
    ///
    /// Returns `None` on success. Otherwise it returns the program's stderr, else the last
    /// line of its stdout (rad 1.10.3 prints some errors there), else a sentence naming the
    /// exit code, so the report is never blank.
    pub fn refused<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<Option<String>> {
        let finished = self.raw(args)?;
        if finished.status.success() {
            return Ok(None);
        }
        let said = what_it_said(&finished);
        if !said.is_empty() {
            return Ok(Some(said));
        }
        Ok(Some(match finished.status.code() {
            Some(code) => format!(
                "{} exited {code} without saying why",
                self.program.display()
            ),
            None => format!(
                "{} was killed before it could say why",
                self.program.display()
            ),
        }))
    }

    /// Runs a probe that exits 0 for yes and 1 for no, and keeps any other exit apart as
    /// [`Answer::CouldNotAsk`].
    ///
    /// `git merge-base --is-ancestor` exits 128 when it cannot resolve an oid or open the
    /// repository. Read as `No`, that exit would make a restore report a divergence of the user's
    /// own peer history.
    pub fn answers<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<Answer> {
        let finished = self.raw(args)?;
        Ok(match finished.status.code() {
            Some(0) => Answer::Yes,
            Some(1) => Answer::No,
            // A signal (`None`) is no answer either
            _ => Answer::CouldNotAsk {
                said: String::from_utf8_lossy(&finished.stderr).trim().to_string(),
            },
        })
    }

    /// Runs a program that asks its own question at the terminal, with its output visible, and
    /// returns whether it succeeded.
    ///
    /// The child's stdout goes to this process's stderr, because under `--stdout` this
    /// process's stdout is the archive, and a stray line there corrupts it unnoticed.
    pub fn asking_at_the_terminal<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<bool> {
        let status = self
            .command(args)
            .stdout(Stdio::from(io::stderr()))
            .stderr(Stdio::inherit())
            .status()
            .map_err(|source| Error::Spawn {
                program: self.program.to_string_lossy().into_owned(),
                source,
            })?;
        Ok(status.success())
    }

    /// Starts the program with a pipe on its stdin and returns without waiting for it.
    ///
    /// It gets a process group of its own, so Ctrl-C in the terminal ends this process and not
    /// that one.
    pub fn waiting<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<std::process::Child> {
        let mut command = self.command(args);
        leave_the_group(&mut command);
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|source| Error::Spawn {
                program: self.program.to_string_lossy().into_owned(),
                source,
            })
    }

    pub fn is_available(&self) -> bool {
        // The probe goes through `command`, so a shimmed `git` cannot read a passphrase
        // from its environment
        self.command(&["--version"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    fn command<S: AsRef<OsStr>>(&self, args: &[S]) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.args(args);
        if let Some(home) = &self.home {
            cmd.env("RAD_HOME", home);
        }
        // A pager or a password prompt hangs an unattended run, so git gets neither. The
        // system-wide config is skipped for the same reason. The user's config still applies.
        cmd.env("GIT_PAGER", "cat");
        cmd.env("GIT_CONFIG_NOSYSTEM", "1");
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        // It colours output through a pipe, and the codes split the lines this tool reads
        cmd.env_remove("CLICOLOR_FORCE");
        // Walking `Protects` scrubs a secret added to that enum with no second list to update
        for protects in crate::crypt::Protects::all() {
            if self.secrets == Secrets::Only(protects) {
                continue;
            }
            cmd.env_remove(protects.env());
        }
        if let Some(passphrase) = &self.key_passphrase {
            cmd.env(crate::crypt::KEY_PASSPHRASE_ENV, passphrase.as_str());
        }
        cmd
    }

    fn raw<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<Output> {
        let mut command = self.command(args);
        command.stdin(Stdio::null());
        let finished = match cfg!(windows) && self.is_leaving_one_running {
            true => output_through_files(&mut command),
            false => command.output(),
        }
        .map_err(|source| Error::Spawn {
            program: self.program.to_string_lossy().into_owned(),
            source,
        })?;
        if self.is_overheard {
            // `RAD` can name `rad` by a long path
            let program = match self.home {
                Some(_) => "rad".into(),
                None => self.program.to_string_lossy(),
            };
            crate::term::overhear(
                &program,
                &self.command_line(args),
                &[
                    &String::from_utf8_lossy(&finished.stdout),
                    &String::from_utf8_lossy(&finished.stderr),
                ],
            );
        }
        Ok(finished)
    }

    fn failure<S: AsRef<OsStr>>(&self, args: &[S], finished: &Output) -> Error {
        Error::Command {
            command: self.command_line(args),
            status: match finished.status.code() {
                Some(code) => format!("exit code {code}"),
                None => "a signal".to_string(),
            },
            stderr: what_it_said(finished),
        }
    }

    fn command_line<S: AsRef<OsStr>>(&self, args: &[S]) -> String {
        let mut line = self.program.to_string_lossy().into_owned();
        for arg in args {
            line.push(' ');
            line.push_str(&arg.as_ref().to_string_lossy());
        }
        line
    }
}

/// A failed program's stderr, else the last line of its stdout, because `rad` reports some
/// errors there and the lines before the last are progress.
fn what_it_said(finished: &Output) -> String {
    let stderr = String::from_utf8_lossy(&finished.stderr).trim().to_string();
    if !stderr.is_empty() {
        return stderr;
    }
    String::from_utf8_lossy(&finished.stdout)
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .unwrap_or_default()
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The variables `tool`'s command removes from its environment.
    ///
    /// `Command::get_envs` reports a removal as a key with no value, so the check needs no
    /// spawn.
    fn removed_by(tool: &Tool) -> Vec<String> {
        tool.command(&["--version"])
            .get_envs()
            .filter(|(_, value)| value.is_none())
            .map(|(key, _)| key.to_string_lossy().into_owned())
            .collect()
    }

    // Unix only, like the shell it runs. The code it checks is what Windows runs.
    #[cfg(unix)]
    #[test]
    fn a_program_that_leaves_another_running_is_not_waited_for_past_its_own_end() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "sleep 20 & echo started; echo 'no route' >&2; exit 3"]);
        let began = std::time::Instant::now();

        let finished = output_through_files(&mut command).expect("the shell runs");

        assert!(
            began.elapsed() < std::time::Duration::from_secs(10),
            "it waited for the program left running"
        );
        assert_eq!(finished.status.code(), Some(3));
        assert_eq!(finished.stdout, b"started\n");
        assert_eq!(finished.stderr, b"no route\n");
    }

    #[test]
    fn a_helper_that_needs_no_secret_inherits_none_of_them() {
        for tool in [Tool::git(), Tool::on_path("systemctl")] {
            let removed = removed_by(&tool);
            for protects in crate::crypt::Protects::all() {
                assert!(
                    removed.contains(&protects.env().to_string()),
                    "{} would have inherited {}",
                    tool.program.display(),
                    protects.env()
                );
            }
        }
    }

    #[test]
    fn rad_inherits_the_radicle_key_passphrase_and_still_none_of_the_others() {
        let removed = removed_by(&Tool::rad(Path::new("/nowhere")));
        for protects in crate::crypt::Protects::all() {
            let inherited = !removed.contains(&protects.env().to_string());
            assert_eq!(
                inherited,
                protects == crate::crypt::Protects::RadicleKey,
                "rad and {}",
                protects.env()
            );
        }
    }
}
