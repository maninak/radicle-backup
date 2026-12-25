//! The PowerShell command that has the Windows Task Scheduler take a backup every day.
//!
//! It is printed for the user and never run, as a crontab line is on a machine without
//! systemd.

use std::path::Path;

use super::{passphrase_file, rad_from_env, settled};
use crate::cli::Schedule;
use crate::cmd::Ctx;
use crate::error::{Error, Result};

const TASK: &str = "rad-backup";

pub fn run(ctx: &Ctx, args: &Schedule) -> Result<()> {
    if args.status {
        return Err(Error::refused(
            "this command cannot tell on Windows whether backups are scheduled",
            format!("run `Get-ScheduledTaskInfo -TaskName {TASK}` in PowerShell"),
        ));
    }
    if args.off {
        // Exit 0, because the task is the user's to remove
        ctx.term
            .warn("this command never changes the Task Scheduler, so there is nothing to turn off");
        ctx.term
            .detail("if you added the task yourself, remove it in PowerShell with:");
        ctx.term
            .command(&format!("Unregister-ScheduledTask -TaskName {TASK}"));
        return Ok(());
    }
    ctx.home.require_identity()?;
    let args = settled(args)?;
    let passphrase_file = passphrase_file(ctx, &args)?;
    if args.recipient.is_empty() && !args.plaintext && passphrase_file.is_none() {
        return Err(Error::refused(
            "a scheduled run has nobody to ask for the archive passphrase",
            "put it in a file only you can read and pass --passphrase-file <path>",
        ));
    }
    let Some(output) = &args.output else {
        return Err(Error::refused(
            "a scheduled run needs a folder for its archives",
            "pass --output <folder>",
        ));
    };
    let rad_override = crate::exec::rad_override_from_env();
    let rad = rad_from_env(rad_override.clone())?;
    let binary = std::env::current_exe().map_err(|e| Error::io("rad-backup", e))?;
    let home = std::path::absolute(ctx.home.path()).map_err(|e| Error::io(ctx.home.path(), e))?;
    std::fs::create_dir_all(output).map_err(|e| Error::io(output, e))?;

    let mut run = vec!["--home".to_string(), text_of(&home)?];
    run.extend(["--output".to_string(), text_of(output)?]);
    run.extend(["--keep".to_string(), args.keep.unwrap_or(7).to_string()]);
    run.extend(["--yes".to_string(), "--quiet".to_string()]);
    match &passphrase_file {
        _ if args.plaintext => run.push("--plaintext".to_string()),
        Some(file) if args.recipient.is_empty() => {
            run.extend(["--passphrase-file".to_string(), text_of(file)?]);
        }
        _ => {
            for key in &args.recipient {
                run.extend(["--recipient".to_string(), key.clone()]);
            }
        }
    }
    ctx.term
        .warn("this command cannot schedule a backup on Windows by itself");
    ctx.term.detail(
        "this PowerShell line has the Task Scheduler take one every day at 3:00, or as soon as \
         you are signed in after that:",
    );
    ctx.term.blank();
    ctx.term.print(&task_command(&text_of(&binary)?, &run))?;
    ctx.term.blank();
    if args.every != "daily" {
        ctx.term.detail(
            "it does not use the time you passed to --every. To change the time, edit `-Daily -At \
             3am` in it",
        );
    }
    ctx.term
        .detail("it replaces a task you added this way before, also one for another home");
    ctx.term.detail(&format!(
        "to see how the last run went, run `Get-ScheduledTaskInfo -TaskName {TASK}`. After a run, \
         a LastTaskResult other than 0 means it failed or found something to look at"
    ));
    // A profile or this window can set what the task never sees
    ctx.term.detail(&match rad_override {
        Some(_) => {
            "the task does not see the RAD set in this window. Set it for your account".to_string()
        }
        None => format!(
            "the task runs {}, so its folder has to be on the PATH of your account",
            rad.display()
        ),
    });
    Err(Error::refused(
        "no backup was scheduled",
        "paste the line above into PowerShell",
    ))
}

/// A path for the printed line, refused when it is not text, because the line would name
/// another.
fn text_of(path: &Path) -> Result<String> {
    path.to_str().map(str::to_string).ok_or_else(|| {
        Error::refused(
            format!(
                "{} cannot be written into a command as it is",
                path.display()
            ),
            "use a path that is valid Unicode",
        )
    })
}

/// The line that creates the task, or replaces the one it created before.
fn task_command(binary: &str, arguments: &[String]) -> String {
    let arguments: Vec<String> = arguments.iter().map(|it| argument_quoted(it)).collect();
    format!(
        "Register-ScheduledTask -TaskName {TASK} -Force \
         -Trigger (New-ScheduledTaskTrigger -Daily -At 3am) \
         -Settings (New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries \
         -DontStopIfGoingOnBatteries) \
         -Action (New-ScheduledTaskAction -Execute {} -Argument {})",
        powershell_quoted(binary),
        powershell_quoted(&arguments.join(" "))
    )
}

/// Quotes `text` so that PowerShell takes it exactly as it is. It ends such a string at a
/// curly quote too.
fn powershell_quoted(text: &str) -> String {
    let mut quoted = String::from("'");
    for c in text.chars() {
        if matches!(c, '\'' | '\u{2018}'..='\u{201b}') {
            quoted.push(c);
        }
        quoted.push(c);
    }
    quoted.push('\'');
    quoted
}

/// Quotes one argument the way a Windows program splits its command line. A backslash there is
/// a plain one unless it stands before a quote.
fn argument_quoted(text: &str) -> String {
    let is_plain = |c: char| !c.is_whitespace() && c != '"';
    if !text.is_empty() && text.chars().all(is_plain) {
        return text.to_string();
    }
    let mut quoted = String::from("\"");
    let mut backslashes = 0;
    for c in text.chars() {
        if c == '"' {
            quoted.extend(std::iter::repeat_n('\\', backslashes + 1));
        }
        backslashes = match c {
            '\\' => backslashes + 1,
            _ => 0,
        };
        quoted.push(c);
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes));
    quoted.push('"');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_with_spaces_and_quotes_reaches_the_task_as_it_is() {
        let arguments = ["--output", "D:\\my backups\\", "--recipient", "age1x"];
        let line = task_command(
            "C:\\Users\\O'Neil\\rad-backup.exe",
            &arguments.map(str::to_string),
        );
        assert!(
            line.ends_with(
                "-Execute 'C:\\Users\\O''Neil\\rad-backup.exe' \
                 -Argument '--output \"D:\\my backups\\\\\" --recipient age1x')"
            ),
            "{line}"
        );
        assert_eq!(argument_quoted("a \\\"b"), "\"a \\\\\\\"b\"");
    }
}
