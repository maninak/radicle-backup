//! The `rad-backup` command line, which `src/main.rs` runs.

use std::io::Write;
use std::process::ExitCode;

use clap::CommandFactory;

use crate::cli::{Cli, Command, Global};
use crate::cmd::Ctx;
use crate::error::Result;
use crate::home::Home;
use crate::term::{Term, Verbosity};
use crate::{cli, cmd, db, error, man};

fn backup_exit_code(outcome: cmd::backup::Outcome) -> ExitCode {
    if outcome.is_incomplete || outcome.is_node_left_down {
        ExitCode::from(crate::error::EXIT_CHECKS_FAILED)
    } else {
        ExitCode::SUCCESS
    }
}

pub fn main() -> ExitCode {
    if let Some(code) = crate::leftover::main_from_env() {
        return code;
    }
    let cli = cli::parse_from_env();
    let term = Term::new(
        cli.global.yes,
        match (cli.global.quiet, cli.global.verbose) {
            (true, _) => Verbosity::Quiet,
            (_, true) => Verbosity::Verbose,
            _ => Verbosity::Normal,
        },
        cli.global.no_color,
    );

    match run(&cli, term) {
        Ok(code) => code,
        Err(error) => {
            let mut stderr = std::io::stderr();
            let _ = writeln!(stderr, "✗ {}", crate::term::visible(&error.to_string()));
            error.exit_code()
        }
    }
}

/// Writes generated output to stdout, treating a closed pipe as success, because `| head`
/// closes it on purpose.
pub(crate) fn emit(stdout: &mut dyn Write, bytes: &[u8]) -> Result<ExitCode> {
    match stdout.write_all(bytes).and_then(|()| stdout.flush()) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(ExitCode::SUCCESS),
        Err(e) => Err(error::Error::PathlessIo(e)),
    }
}

/// Renders into memory first, because clap_complete panics when the writer fails, and `| head`
/// makes it fail.
fn completions(shell: clap_complete::Shell) -> Vec<u8> {
    let mut command = Cli::command();
    let name = command.get_name().to_string();
    let mut rendered = Vec::new();
    clap_complete::generate(shell, &mut command, name, &mut rendered);
    if shell == clap_complete::Shell::Bash {
        // clap_complete spells a hyphenated binary's command names two ways, so the loop picks
        // `rad__backup__subcmd__create`, no case branch matches it, and nothing after a command
        // completes. The test below goes red when clap_complete changes this spelling.
        rendered = String::from_utf8_lossy(&rendered)
            .replace("rad__subcmd__backup", "rad__backup")
            .into_bytes();
    }
    rendered
}

fn run(cli: &Cli, term: Term) -> Result<ExitCode> {
    // Completions and the manual page need no home, because package builds generate them on
    // machines that have never run Radicle
    match &cli.command {
        Some(Command::Completions(args)) => {
            return emit(&mut std::io::stdout(), &completions(args.shell));
        }
        Some(Command::Man) => return man::run(man::Stdout::detect(), &mut std::io::stdout()),
        _ => {}
    }

    let ctx = Ctx {
        term,
        home: Home::from_env(cli.global.home.clone())?,
        global: global_from_env(&cli.global),
    };

    let outcome = dispatch(&ctx, cli);

    // Schema drift is reported after every verb, or a reader told "the routing table is empty"
    // starts a node that is already running. A blank line keeps it from reading as one more
    // line of what the verb printed last, such as the `doctor` tally.
    let drift = db::drain_schema_drift();
    if !drift.is_empty() {
        ctx.term.blank();
    }
    for drift in &drift {
        ctx.term.warn(&db::schema_drift_warning(drift));
    }
    outcome
}

/// The global flags, with the old `RAD_BACKUP_SCRATCH_DIR` read for `--temp-dir` when neither
/// the flag nor the new variable is set, because clap reads one variable per option.
fn global_from_env(global: &Global) -> Global {
    Global {
        temp_dir: global
            .temp_dir
            .clone()
            .or_else(|| std::env::var_os("RAD_BACKUP_SCRATCH_DIR").map(std::path::PathBuf::from)),
        ..global.clone()
    }
}

fn dispatch(ctx: &Ctx, cli: &Cli) -> Result<ExitCode> {
    match &cli.command {
        // Exit 3 when a run lost a repository or left the node down, the code `doctor` and
        // `diff` use for "it worked and you should look", so a timer can tell the two apart
        None => cmd::backup::run(
            ctx,
            &cli.create,
            cmd::backup::Purpose::Backup,
            cmd::backup::Seal::Asked,
        )
        .map(backup_exit_code),
        Some(Command::Create(args)) => cmd::backup::run(
            ctx,
            args,
            cmd::backup::Purpose::Backup,
            cmd::backup::Seal::Asked,
        )
        .map(backup_exit_code),
        Some(Command::Restore(args)) => cmd::restore::run(ctx, args),
        Some(Command::Verify(args)) => cmd::verify::run(ctx, args),
        Some(Command::Ls(args)) => cmd::ls::run(ctx, args).map(|()| ExitCode::SUCCESS),
        Some(Command::Show(args)) => cmd::show::run(ctx, args).map(|()| ExitCode::SUCCESS),
        Some(Command::Prune(args)) => cmd::prune::run(ctx, args).map(|()| ExitCode::SUCCESS),
        Some(Command::Schedule(args)) => cmd::schedule::run(ctx, args).map(|()| ExitCode::SUCCESS),
        Some(Command::Doctor(args)) => cmd::doctor::run(ctx, args),
        Some(Command::Paper(args)) => cmd::paper::run(ctx, args).map(|()| ExitCode::SUCCESS),
        Some(Command::Move(args)) => cmd::migrate::run(ctx, args).map(|()| ExitCode::SUCCESS),
        Some(Command::MoveCode) => cmd::move_code::run(ctx).map(|()| ExitCode::SUCCESS),
        Some(Command::Diff) => cmd::diff::run(ctx),
        Some(Command::Completions(_) | Command::Man) => Ok(ExitCode::SUCCESS),
    }
}

#[cfg(test)]
mod tests {
    use super::completions;

    /// Every command the bash loop picks has a case branch, or nothing after that command
    /// completes.
    #[test]
    fn bash_completion_reaches_every_command() {
        let script = String::from_utf8(completions(clap_complete::Shell::Bash))
            .expect("the script is UTF-8");
        let picked: Vec<&str> = script
            .lines()
            .filter_map(|line| line.trim().strip_prefix("cmd=\"")?.strip_suffix('"'))
            .filter(|cmd| !cmd.is_empty())
            .collect();
        assert!(
            picked.len() > 10,
            "the loop picks {} commands",
            picked.len()
        );
        for cmd in picked {
            assert!(
                script.lines().any(|line| line.trim() == format!("{cmd})")),
                "no case branch for {cmd}"
            );
        }
    }
}
