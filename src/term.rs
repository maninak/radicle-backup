//! Terminal output, where `--quiet`, `--json` and colour detection are decided.

use std::io::{self, IsTerminal, Write};
use std::sync::{Mutex, OnceLock};

use crate::error::{Error, Result};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    Quiet,
    Normal,
    /// Everything `rad` and `systemctl` say is shown too.
    Verbose,
}

/// How a repository or a whole run came out, as the sign in front of its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// A step, or a repository nothing has to be done about.
    Step,
    Ok,
    Warn,
    Fail,
    /// A question that could not be answered.
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Term {
    uses_colour: bool,
    /// Whether stderr is a terminal, where a picture in block characters can be seen. In a
    /// log it is only noise.
    is_stderr_a_terminal: bool,
    is_interactive: bool,
    verbosity: Verbosity,
    assumes_yes: bool,
}

/// The run's own `Term`, for code that is handed none, such as a `Drop` or a program's runner.
/// Unset until the first one is made, and then everything below prints plain or not at all.
static OF_THIS_RUN: OnceLock<Term> = OnceLock::new();

/// Prints a warning from code that holds no `Term`.
pub fn warn_without_a_term(text: &str) {
    match OF_THIS_RUN.get() {
        Some(term) => term.warn(text),
        None => eprintln!("! {}", visible_lines(text)),
    }
}

/// Shows what another program printed, when `--verbose` asks for it. A command that is asked
/// again and again is shown only when it says something new.
pub fn overhear(program: &str, command: &str, said: &[&str]) {
    static LAST: Mutex<Option<(String, String)>> = Mutex::new(None);
    let Some(term) = (OF_THIS_RUN.get()).filter(|term| term.verbosity == Verbosity::Verbose) else {
        return;
    };
    let heard = (command.to_string(), said.concat());
    let mut last = LAST.lock().unwrap_or_else(|broken| broken.into_inner());
    if last.as_ref() == Some(&heard) {
        return;
    }
    for text in said {
        term.quote(program, text.trim());
    }
    *last = Some(heard);
}

/// What another program said, as lines to put under an error.
pub fn quoted(program: &str, said: &str) -> String {
    said.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| format!("\n{program}: {line}"))
        .collect()
}

#[cfg(unix)]
fn has_controlling_terminal() -> bool {
    std::fs::File::open("/dev/tty").is_ok()
}

#[cfg(not(unix))]
fn has_controlling_terminal() -> bool {
    true
}

impl Term {
    pub fn new(assumes_yes: bool, verbosity: Verbosity, force_no_colour: bool) -> Self {
        // Both stdin and stderr, never `/dev/tty`, which stays open through a redirect and
        // would hang an unattended run that keeps a controlling terminal. Revisit if a
        // `--batch` flag ever gives unattended runs their own way to say nobody is there.
        let is_interactive = io::stdin().is_terminal() && io::stderr().is_terminal();
        // NO_COLOR is honoured for any non-empty value, per the no-color.org convention
        let no_colour_env = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
        let is_stderr_a_terminal = io::stderr().is_terminal();
        let term = Self {
            uses_colour: is_stderr_a_terminal && !no_colour_env && !force_no_colour,
            is_stderr_a_terminal,
            is_interactive,
            verbosity,
            assumes_yes,
        };
        let _ = OF_THIS_RUN.set(term);
        term
    }

    /// Whether a question from a program this one starts is seen and can be answered. `rad` asks
    /// on stderr and reads `/dev/tty`, so its stdin does not matter.
    pub fn can_show_a_question(&self) -> bool {
        self.is_stderr_a_terminal && has_controlling_terminal()
    }

    /// Prints progress and status to stderr, so `--stdout` archives and `--json` reports pipe
    /// clean. `--quiet` drops it.
    fn narrate(&self, line: &str) {
        if self.verbosity != Verbosity::Quiet {
            self.always(line);
        }
    }

    /// Prints a line `--quiet` must not swallow. The shipped systemd unit and the README's
    /// crontab pass `--quiet`, so a swallowed warning would let an unattended run narrow what
    /// it archived and still look clean.
    fn always(&self, line: &str) {
        let mut stderr = io::stderr();
        let _ = writeln!(stderr, "{line}");
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.uses_colour {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }

    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }

    pub fn headline(&self, text: &str) {
        self.narrate(&self.bold(&visible(text)));
    }

    fn marked(&self, mark: Mark, text: &str) -> String {
        let sign = match mark {
            Mark::Step => self.dim("·"),
            Mark::Ok => self.paint("32", "✓"),
            Mark::Warn => self.paint("33", "!"),
            Mark::Fail => self.paint("31", "✗"),
            Mark::Unknown => self.dim("?"),
        };
        format!("{sign} {text}")
    }

    pub fn step(&self, text: &str) {
        self.narrate(&self.marked(Mark::Step, &visible(text)));
    }

    pub fn ok(&self, text: &str) {
        self.narrate(&self.marked(Mark::Ok, &visible(text)));
    }

    pub fn fail(&self, text: &str) {
        self.always(&self.marked(Mark::Fail, &visible_lines(text)));
    }

    /// The error that ends a run. Its first line says what happened, and the ones after it
    /// what to do.
    pub fn error(&self, text: &str) {
        let mut lines = text.lines();
        self.fail(lines.next().unwrap_or_default());
        for line in lines {
            self.detail(line);
        }
    }

    pub fn warn(&self, text: &str) {
        self.always(&self.marked(Mark::Warn, &visible_lines(text)));
    }

    /// The line that says how the whole run came out. `--quiet` drops it only when all is well.
    pub fn closing(&self, mark: Mark, text: &str) {
        self.unless_fine(mark, &self.marked(mark, &self.bold(&visible(text))));
    }

    /// One finding about a topic, which `--quiet` drops when nothing is wrong with it.
    pub fn finding(&self, mark: Mark, topic: &str, found: &str) {
        let topic = self.bold(&format!("{topic}:"));
        self.unless_fine(
            mark,
            &self.marked(mark, &format!("{topic} {}", visible_lines(found))),
        );
    }

    fn unless_fine(&self, mark: Mark, line: &str) {
        match mark {
            Mark::Step | Mark::Ok => self.narrate(line),
            Mark::Warn | Mark::Fail | Mark::Unknown => self.always(line),
        }
    }

    /// What fixes the finding above, in the colour of a command when it is one.
    pub fn remedy(&self, mark: Mark, fix: &str) {
        let is_command = ["rad ", "RAD_HOME=", "$was=$env:RAD_HOME;", "journalctl "]
            .iter()
            .any(|program| fix.starts_with(program));
        let fix = visible_lines(fix);
        match (mark, is_command) {
            (Mark::Ok | Mark::Step, _) => self.narrate(&self.dim(&format!("  --> {fix}"))),
            (_, true) => self.always(&format!("  --> {}", self.paint("36", &fix))),
            (_, false) => self.always(&format!("  --> {fix}")),
        }
    }

    /// What happened to one repository, in a column of its own. `--quiet` drops it, because the
    /// closing report names every repository that needs the user.
    pub fn row(&self, mark: Mark, name: &str, width: usize, what_happened: &str) {
        let name = padded(name, width);
        let what_happened = visible(what_happened);
        self.narrate(&format!(
            "  {}",
            self.marked(mark, &format!("{name}   {what_happened}"))
        ));
    }

    /// The path a closing line is about, on a line of its own so that it can be copied.
    pub fn path(&self, mark: Mark, path: &std::path::Path) {
        let line = format!("    {}", visible(&path.display().to_string()));
        self.unless_fine(mark, &line);
    }

    /// One entry of a list under a `warn` or a `fail`.
    pub fn item(&self, text: &str) {
        self.always(&format!("    {}", visible(text)));
    }

    /// One entry of a list under an `ok` or a `step`, which `--quiet` drops with it.
    pub fn passing_item(&self, text: &str) {
        self.narrate(&format!("    {}", visible(text)));
    }

    /// Entries of a list in two columns, a name and its id. One without a name shows the id alone.
    pub fn named_item(&self, name: &str, width: usize, id: &str) {
        match name == id {
            true => self.item(id),
            false => self.always(&format!("    {}  {}", padded(name, width), visible(id))),
        }
    }

    /// Why the entry above is in the list, in our own words.
    pub fn reason(&self, why: &str) {
        for line in why.lines() {
            self.always(&self.dim(&format!("      {}", visible(line))));
        }
    }

    /// What another program said about the entry above, each line with the program's name.
    pub fn quote(&self, program: &str, said: &str) {
        for line in said.lines() {
            self.reason(&format!("{program}: {line}"));
        }
    }

    /// A command to run, alone on its line so that it can be copied.
    pub fn command(&self, command: &str) {
        self.always(&format!("    {}", self.paint("36", &visible(command))));
    }

    /// A command that `--quiet` drops, because nothing needs it.
    pub fn passing_command(&self, command: &str) {
        self.narrate(&format!("    {}", self.paint("36", &visible(command))));
    }

    /// What to do next after a run that went well, which `--quiet` drops.
    pub fn next_step(&self, text: &str) {
        self.narrate(&format!("  {}", visible(text)));
    }

    /// A hint attached to a step that went fine, which `--quiet` drops.
    pub fn hint(&self, text: &str) {
        self.narrate(&self.dim(&format!("  {}", visible(text))));
    }

    /// A hint that only `--verbose` shows.
    pub fn verbose(&self, text: &str) {
        if self.verbosity == Verbosity::Verbose {
            self.hint(text);
        }
    }

    /// The lines under a `warn` or a `fail` that say what it means and what to do next. Never
    /// swallowed by `--quiet`, and not dim, because the user has to act on them.
    pub fn detail(&self, text: &str) {
        self.always(&format!("  {}", visible_lines(text)));
    }

    pub fn blank(&self) {
        self.narrate("");
    }

    pub fn uses_colour(&self) -> bool {
        self.uses_colour
    }

    /// Whether [`Term::picture`] draws: not under `--quiet`, and only on a terminal.
    pub fn shows_pictures(&self) -> bool {
        self.verbosity != Verbosity::Quiet && self.is_stderr_a_terminal
    }

    /// Prints a picture drawn in block characters, such as a QR code, exactly as given.
    pub fn picture(&self, drawn: &str) {
        if self.shows_pictures() {
            self.always(drawn);
        }
    }

    /// Prints machine output (JSON reports, listings, recovery sheets) to stdout.
    ///
    /// # Errors
    ///
    /// Returns a failed write, because half a JSON report under a success exit code is
    /// indistinguishable from a whole one. A closed pipe is not an error, since `| head`
    /// closes it on purpose.
    pub fn print(&self, line: &str) -> Result<()> {
        self.print_as_is(&visible(line))
    }

    /// Prints text of several lines that this program put together itself.
    pub fn print_as_is(&self, line: &str) -> Result<()> {
        let mut stdout = io::stdout();
        match writeln!(stdout, "{line}").and_then(|()| stdout.flush()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
            Err(e) => Err(Error::PathlessIo(e)),
        }
    }

    pub fn print_json(&self, value: &serde_json::Value) -> Result<()> {
        // serde escapes the control characters below U+0020 and no others. What is left can only
        // be inside a string, where JSON takes this spelling.
        let mut spelled = String::new();
        for c in serde_json::to_string_pretty(value)?.chars() {
            match c {
                c if ('\u{7f}'..='\u{9f}').contains(&c) || is_unseen(c) => {
                    for unit in c.encode_utf16(&mut [0; 2]) {
                        spelled.push_str(&format!("\\u{unit:04x}"));
                    }
                }
                c => spelled.push(c),
            }
        }
        self.print_as_is(&spelled)
    }

    pub fn is_interactive(&self) -> bool {
        self.is_interactive
    }

    /// Asks a yes/no question. With nobody to ask (cron, a pipe) the answer is no unless
    /// `--yes` was passed, because a guessed yes can overwrite a home nobody meant to touch.
    pub fn confirm(&self, question: &str) -> Result<bool> {
        if self.assumes_yes {
            return Ok(true);
        }
        if !self.is_interactive {
            return Ok(false);
        }
        let mut stderr = io::stderr();
        write!(stderr, "{} [y/N] ", visible(question)).map_err(Error::PathlessIo)?;
        stderr.flush().map_err(Error::PathlessIo)?;

        let mut answer = String::new();
        io::stdin()
            .read_line(&mut answer)
            .map_err(Error::PathlessIo)?;
        Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes"))
    }
}

/// Text as a terminal can show it without obeying it, on one line.
///
/// Names and errors can come from an archive or another node. A control character in one could
/// repaint what was printed, and a line break could add a line that reads as ours.
pub fn visible(text: &str) -> String {
    let mut shown = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' | '\t' => shown.push(' '),
            c if c.is_control() || is_unseen(c) => shown.extend(c.escape_default()),
            c => shown.push(c),
        }
    }
    shown
}

/// [`visible`] for our own sentences and what git and rad say, which can have several lines.
///
/// A name goes into one of these only through [`visible`] or `RepoRecord::display_name`, because
/// a line break in it would survive here.
fn visible_lines(text: &str) -> String {
    let lines: Vec<String> = text.split('\n').map(visible).collect();
    lines.join("\n    ")
}

/// Whether a character takes no room of its own, or turns the direction of the text around it.
///
/// The two joiners, U+200C and U+200D, are left out, because Persian words and emoji need them.
fn is_unseen(c: char) -> bool {
    matches!(
        c,
        '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'
            | '\u{200e}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}'
    )
}

fn padded(name: &str, width: usize) -> String {
    format!("{:width$}", visible(name))
}

/// The width of the column that holds all of `names`.
pub fn column_of(names: impl IntoIterator<Item = impl AsRef<str>>) -> usize {
    let names = names.into_iter();
    let widths = names.map(|name| visible(name.as_ref()).chars().count());
    widths.max().unwrap_or(0)
}

/// Renders a byte count in the largest binary unit that keeps a whole part.
pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut size = n as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

/// A count with the noun that agrees with it, so no line reads "1 repositories".
pub fn count(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("{n} {singular}")
    } else {
        format!("{n} {plural}")
    }
}

/// Names the first five ids and counts the rest, because a long list of identifiers stops
/// being readable while the count still says how much of the home is affected.
pub fn shortlist<S: AsRef<str>>(ids: impl IntoIterator<Item = S>) -> String {
    const NAMED: usize = 5;
    let all: Vec<S> = ids.into_iter().collect();
    let named = all
        .iter()
        .take(NAMED)
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(", ");
    match all.len().saturating_sub(NAMED) {
        0 => named,
        rest => format!("{named}, and {rest} more"),
    }
}

/// The first five of a list, and a last line that counts the rest.
pub fn first_few(lines: impl IntoIterator<Item = String>) -> Vec<String> {
    const NAMED: usize = 5;
    let mut lines: Vec<String> = lines.into_iter().collect();
    let rest = lines.len().saturating_sub(NAMED);
    if rest > 0 {
        lines.truncate(NAMED);
        lines.push(format!("and {rest} more"));
    }
    lines
}

/// The verb that agrees with a count, so no line reads "1 of 3 are in no archive".
pub fn is_or_are(n: usize) -> &'static str {
    if n == 1 { "is" } else { "are" }
}

/// Quotes `text` as one word for the shells of this system.
pub fn shell_quoted(text: &str) -> String {
    match cfg!(windows) {
        true => windows_quoted(text),
        false => format!("'{}'", text.replace('\'', "'\\''")),
    }
}

/// Quotes `text` as one shell word when it needs quoting, so a command pastes as printed.
pub fn shell_word(text: &str) -> String {
    let is_bare = match cfg!(windows) {
        true => is_bare_on_windows(text),
        false => {
            let plain = |c: char| c.is_ascii_alphanumeric() || "/._-+=:@,".contains(c);
            text.chars().all(plain) && !text.is_empty()
        }
    };
    match is_bare {
        true => text.to_string(),
        false => shell_quoted(text),
    }
}

/// `command` as a user types it to have `rad` work on `home`.
///
/// Windows gets it for PowerShell, the shell its terminal opens. PowerShell cannot set a variable
/// for one command, so the line puts back what was there. Left set, it would send the next restore
/// to this home.
pub fn with_rad_home(home: &std::path::Path, command: &str) -> String {
    let home = shell_quoted(&home.display().to_string());
    match cfg!(windows) {
        true => format!("$was=$env:RAD_HOME; $env:RAD_HOME={home}; {command}; $env:RAD_HOME=$was"),
        false => format!("RAD_HOME={home} {command}"),
    }
}

/// Whether cmd.exe and PowerShell both take `text` as it is.
fn is_bare_on_windows(text: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || "/\\._-+=:~".contains(c);
    text.chars().all(plain) && !text.is_empty() && !text.starts_with('~')
}

/// Double quotes, the only ones cmd.exe knows.
///
/// PowerShell reads `$`, the backtick and curly double quotes inside them, so those are escaped its
/// way. cmd.exe then takes the escape as part of the name and finds no such file, and it replaces a
/// `%NAME%` it knows. No spelling of any of those is right in both shells.
fn windows_quoted(text: &str) -> String {
    let mut quoted = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => quoted.push('"'),
            '$' | '`' | '\u{201c}'..='\u{201e}' => quoted.push('`'),
            _ => {}
        }
        quoted.push(c);
    }
    // A program reads a backslash before the closing quote as an escaped quote
    let trailing = text.chars().rev().take_while(|c| *c == '\\').count();
    quoted.extend(std::iter::repeat_n('\\', trailing));
    quoted.push('"');
    quoted
}

/// Whole days between two instants, negative when `from` is ahead of `to`.
///
/// An archive's age is read off two stamps (the state file and the file name), and both go
/// through this, so one archive is never stale in one report and fresh in the other.
pub fn days_between(from: jiff::Timestamp, to: jiff::Timestamp) -> i64 {
    to.duration_since(from).as_secs().div_euclid(60 * 60 * 24)
}

/// Renders a day count for "this backup is 40 days old" style reporting.
pub fn days_ago(days: i64) -> String {
    match days {
        0 => "today".to_string(),
        1 => "yesterday".to_string(),
        // A clock that ran fast on the machine that took it, where "-36 days ago" would read
        // as a typo
        n if n < 0 => "at a time in the future".to_string(),
        n => format!("{n} days ago"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_archive_stamped_ahead_of_this_clock_is_not_reported_as_negative_days_old() {
        assert_eq!(days_ago(-36), "at a time in the future");
        assert_eq!(days_ago(0), "today");
        assert_eq!(days_ago(2), "2 days ago");
    }

    #[test]
    fn a_windows_path_pastes_into_both_of_its_shells() {
        let path = r"C:\Users\RUNNER~1\AppData\radicle.tar.zst";
        assert!(is_bare_on_windows(path));
        for needs_quotes in [
            "",
            "~",
            r"C:\My files",
            "a,b",
            "a&b",
            "100%",
            "$HOME",
            "(x)",
        ] {
            assert!(!is_bare_on_windows(needs_quotes), "{needs_quotes}");
        }
        assert_eq!(windows_quoted(r"C:\My files\"), r#""C:\My files\\""#);
        assert_eq!(windows_quoted("a$(b)`c\"&d"), "\"a`$(b)``c\"\"&d\"");
    }

    #[test]
    fn byte_counts_render_in_the_largest_unit_that_keeps_a_whole_part() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(524), "524 B");
        assert_eq!(human_bytes(1024), "1.0 KiB");
        assert_eq!(human_bytes(20_480), "20.0 KiB");
        assert_eq!(human_bytes(976 * 1024 * 1024), "976.0 MiB");
        assert_eq!(human_bytes(2_147_483_648), "2.0 GiB");
    }
}
