//! End-to-end tests against the shipped binary, with `rad` and the network stubbed out.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

// Only the Grove-shaped archive's name and passphrase are read here
#[allow(dead_code)]
#[path = "support/fixtures.rs"]
mod fixtures;

/// The BIP-39 mnemonic for all-zero entropy, which rebuilds the same key on every run.
const WORDS: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon abandon abandon abandon abandon \
                     abandon abandon abandon abandon abandon art";

/// The identity `WORDS` rebuilds.
///
/// A change in key derivation would orphan every printed recovery sheet, so this DID is
/// spelled out manually.
const DID: &str = "did:key:z6MkiTBz1ymuepAQ4HEHYSF1H8quG5GLVVQR3djdX3mDooWp";

const KEY_PASSPHRASE: &str = "the key passphrase";
const ARCHIVE_PASSPHRASE: &str = "the archive passphrase";

const RID: &str = "z3gqcJUoA1n9HaHKufZs5FCSGazv5";

/// A fixture root short enough that a control socket still fits under it.
///
/// A restore probes `<home>/node/control.sock`, which must fit in `sun_path` (104 bytes on
/// macOS, 108 on Linux). The macOS temp directory is long, so `/tmp` is used when it would
/// not fit.
#[cfg(unix)]
fn scratch_root(name: &str) -> PathBuf {
    // The longest home a fixture names, plus the socket under it
    const DEEPEST: usize = "/identity-passphrase/node/control.sock".len();
    const SUN_LEN: usize = 104;

    let under_temp = std::env::temp_dir().join(name);
    match under_temp.as_os_str().len() + DEEPEST < SUN_LEN {
        true => under_temp,
        false => PathBuf::from("/tmp").join(name),
    }
}

/// Without the name, because the temp directory of a Windows account leaves no room for one in
/// the 108 bytes of `sun_path` there.
#[cfg(not(unix))]
fn scratch_root(_name: &str) -> PathBuf {
    static NTH: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let nth = NTH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("rb-{}-{nth}", std::process::id()))
}

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    /// Builds a Radicle home with an identity, policies and one repository.
    fn create(name: &str) -> Self {
        let root = scratch_root(&format!("rad-backup-it-{name}-{}", std::process::id()));
        // The root holds a real secret key under a name guessable from the pid, so it must be
        // new and owner-only. The guard is armed before the first write, so a panic partway
        // through still cleans up.
        create_private_dir(&root).expect("the fixture root is creatable and was not already there");
        let fixture = Self { root };

        // The config goes first, so the words restore keeps it and runs no `rad`
        std::fs::create_dir(fixture.home()).expect("the home is creatable");
        fixture.write_config();
        fixture.restore_from_words();
        fixture.write_policies();
        fixture.write_repository();
        fixture
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.join(relative)
    }

    fn restore_from_words(&self) {
        let ran = run_piping(
            self.command(&["restore", "--words", "--yes"], &self.home()),
            WORDS,
        );
        assert_success(&ran, "restoring the fixture identity from words");
        assert!(
            stderr(&ran).contains(DID),
            "the fixed mnemonic no longer rebuilds {DID}: {}",
            stderr(&ran)
        );
    }

    /// Leaves the home's key on disk without a passphrase.
    #[cfg(unix)]
    fn unlock_key(&self) {
        let seed = zeroize::Zeroizing::new([0u8; 32]);
        let key = radicle_backup::key::openssh_from_seed(&seed, None).expect("it encodes");
        std::fs::write(self.home().join("keys/radicle"), key.as_bytes()).expect("it is writable");
        std::fs::write(self.path("unlocked"), "").expect("it is writable");
    }

    fn write_config(&self) {
        let config = r#"{"node":{"alias":"fixture","network":"main"},"cli":{"hints":true}}"#;
        std::fs::write(self.home().join("config.json"), config).expect("config is writable");
    }

    fn write_policies(&self) {
        let path = self.home().join("node/policies.db");
        std::fs::create_dir_all(path.parent().expect("it has a parent"))
            .expect("the node directory is creatable");
        let db = rusqlite::Connection::open(&path).expect("the policy database opens");
        db.execute_batch(
            r#"
            create table if not exists "following" (
              "id" text primary key not null,
              "alias" text default '',
              "policy" text default 'allow'
            ) strict;
            create table if not exists "seeding" (
              "id" text primary key not null,
              "scope" text default 'followed',
              "policy" text default 'allow'
            ) strict;
            insert into seeding values ('rad:z3gqcJUoA1n9HaHKufZs5FCSGazv5', 'all', 'allow');
            insert into seeding values ('rad:z4Vg1Kh4RcCf7RyfhpUsAeMLuRuMS', 'followed', 'block');
            insert into following values ('z6MkFriend', 'friend', 'allow');
            "#,
        )
        .expect("the fixture policies are writable");
    }

    /// Writes a bare repository holding this peer's namespace.
    fn write_repository(&self) {
        let work = self.path("work");
        let storage = self.home().join("storage").join(RID);
        std::fs::create_dir_all(&work).expect("the working copy is creatable");

        git(&["init", "--quiet", "--initial-branch=master", "."], &work);
        std::fs::write(work.join("a.txt"), b"hello\n").expect("a file is writable");
        git(&["add", "."], &work);
        git(
            &[
                "-c",
                "user.email=fixture@example.com",
                "-c",
                "user.name=fixture",
                "commit",
                "--quiet",
                "-m",
                "first",
            ],
            &work,
        );
        git(
            &["init", "--quiet", "--bare", &storage.to_string_lossy()],
            &work,
        );
        // `rad` adds the node's alias and DID to a storage config, and a restore carries these
        // settings over, so tests about that carrying need them here
        for (name, value) in [
            ("user.name", "fixture".to_string()),
            ("user.email", format!("fixture@{DID}")),
        ] {
            git(
                &[
                    "--git-dir",
                    &storage.to_string_lossy(),
                    "config",
                    name,
                    &value,
                ],
                &work,
            );
        }
        self.publish(&work);
    }

    /// Pushes the working copy into this peer's namespace and signs it, as a node would.
    fn publish(&self, work: &Path) {
        let storage = self.home().join("storage").join(RID);
        let node_id = DID.trim_start_matches("did:key:");
        let namespace = format!("refs/namespaces/{node_id}");
        git(
            &[
                "push",
                "--quiet",
                "--force",
                &storage.to_string_lossy(),
                &format!("master:{namespace}/refs/heads/master"),
            ],
            work,
        );
        let head = git(&["rev-parse", "master"], work);
        git(
            &[
                "--git-dir",
                &storage.to_string_lossy(),
                "update-ref",
                &format!("{namespace}/refs/rad/sigrefs"),
                head.trim(),
            ],
            work,
        );
        git(
            &[
                "--git-dir",
                &storage.to_string_lossy(),
                "symbolic-ref",
                "HEAD",
                &format!("{namespace}/refs/heads/master"),
            ],
            work,
        );
    }

    /// Adds a commit and re-signs, so an archive taken earlier is behind this home.
    fn advance(&self) {
        let work = self.path("work");
        std::fs::write(work.join("a.txt"), b"hello again\n").expect("a file is writable");
        git(&["add", "."], &work);
        git(
            &[
                "-c",
                "user.email=fixture@example.com",
                "-c",
                "user.name=fixture",
                "commit",
                "--quiet",
                "--allow-empty",
                "-m",
                "second",
            ],
            &work,
        );
        self.publish(&work);
    }

    fn run(&self, args: &[&str], home: &Path) -> Output {
        self.command(args, home).output().expect("rad-backup runs")
    }

    /// Puts a stub `rad` where this fixture's runs find it, answering for a repository of
    /// the given `visibility`.
    ///
    /// The stub prints `STUB-RAD-UNSTUBBED` on stderr and fails on any call it was not taught.
    /// The stub appends every `cob`, `issue` and `patch` call to `rad-calls`.
    #[cfg(unix)]
    fn stub_rad(&self, visibility: &str) {
        use std::os::unix::fs::PermissionsExt as _;

        let bin = self.path("bin");
        std::fs::create_dir_all(&bin).expect("the stub directory is creatable");
        let calls = self.path("rad-calls");
        let calls = calls.display();
        let private_listing = match visibility {
            "private" => format!("echo 'rad:{RID}  stub  a stub repository'"),
            _ => "true".to_string(),
        };
        let script = format!(
            r#"#!/bin/sh
case "$1" in
--version) echo "rad 1.0.0-stub" ;;
ls)
	case "$2" in
	--private) {private_listing} ;;
	*) echo 'rad:{RID}  stub  a stub repository' ;;
	esac
	;;
inspect)
	[ "$3" = "--identity" ] || exit 1
	printf '%s
' '{{"payload":{{"xyz.radicle.project":{{"name":"stub"}}}},"delegates":["{DID}"],"visibility":{{"type":"{visibility}"}}}}'
	;;
cob|issue|patch) echo "$*" >> '{calls}' ;;
*)
	echo "STUB-RAD-UNSTUBBED: $*" >&2
	exit 1
	;;
esac
"#
        );
        let path = bin.join("rad");
        std::fs::write(&path, script).expect("the stub is writable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("the stub is executable");
    }

    fn command(&self, args: &[&str], home: &Path) -> Command {
        let stub = self.path("bin/rad");
        let mut command = hermetic_from_env(env!("CARGO_BIN_EXE_rad-backup"));
        command
            .args(args)
            .arg("--home")
            .arg(home)
            // A test run must never rewrite the real state that `doctor` reads
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("RAD_PASSPHRASE", KEY_PASSPHRASE)
            .env("RAD_BACKUP_PASSPHRASE", ARCHIVE_PASSPHRASE)
            .env("NO_COLOR", "1")
            // A real `rad` on PATH would reach for a node this fixture does not have
            .env(
                "RAD",
                match stub.is_file() {
                    true => stub,
                    false => PathBuf::from("/nonexistent/rad"),
                },
            );
        command
    }
}

/// Runs `command` with `input` and a line ending on its stdin.
fn run_piping(mut command: Command, input: &str) -> Output {
    use std::io::Write as _;

    let mut child = command
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("rad-backup starts");
    let written = child
        .stdin
        .as_mut()
        .expect("stdin is piped")
        .write_all(format!("{input}\n").as_bytes());
    // A run that refuses before it reads may have closed the pipe already
    if let Err(e) = written {
        assert_eq!(e.kind(), std::io::ErrorKind::BrokenPipe, "{e}");
    }
    child.wait_with_output().expect("rad-backup finishes")
}

/// Writes a `rad` into `bin` that appends its arguments to `calls` and succeeds.
#[cfg(unix)]
fn write_recording_rad(bin: &Path, calls: &Path) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::create_dir_all(bin).expect("the stub directory is creatable");
    let path = bin.join("rad");
    let script = format!("#!/bin/sh\necho \"$*\" >> '{}'\n", calls.display());
    std::fs::write(&path, script).expect("the stub is writable");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
        .expect("the stub is executable");
    path
}

#[cfg(not(unix))]
fn write_recording_rad(bin: &Path, calls: &Path) -> PathBuf {
    std::fs::create_dir_all(bin).expect("the stub directory is creatable");
    let path = bin.join("rad.cmd");
    let script = format!("@echo %*>> \"{}\"\r\n", calls.display());
    std::fs::write(&path, script).expect("the stub is writable");
    path
}

/// Creates an owner-only directory, failing when the path exists, as `crate::perms` does.
#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;

    std::fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir(path)
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A child process with every `RAD*` and `GIT*` variable, each `env = "..."` in `src/cli.rs`,
/// and the global and system gitconfig removed
fn hermetic_from_env(program: &str) -> Command {
    const CLI: &str = include_str!("../src/cli.rs");
    let declared: Vec<&str> = CLI
        .split("env = \"")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .collect();
    assert!(
        declared.contains(&"RAD_BACKUP_DIR"),
        "no `env = \"...\"` found in src/cli.rs, so nothing it declares is cleared"
    );

    let mut command = Command::new(program);
    for (name, _) in std::env::vars_os() {
        let name_text = name.to_string_lossy();
        if name_text.starts_with("RAD") || name_text.starts_with("GIT") {
            command.env_remove(&name);
        }
    }
    for name in declared {
        command.env_remove(name);
    }
    command
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    command
}

fn git(args: &[&str], cwd: &Path) -> String {
    let ran = hermetic_from_env("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("git runs");
    assert!(
        ran.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&ran.stderr)
    );
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::metadata(path)
        .expect("the file is there")
        .permissions()
        .mode()
}

fn stderr(ran: &Output) -> String {
    String::from_utf8_lossy(&ran.stderr).into_owned()
}

fn stdout(ran: &Output) -> String {
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

fn assert_success(ran: &Output, what: &str) {
    assert!(
        ran.status.success(),
        "{what} exited {:?}: {}",
        ran.status.code(),
        stderr(ran)
    );
}

/// Asserts exit `3`, a run that did what it was asked and could not finish a check.
///
/// A restore in this suite exits `3` whenever it reaches the network comparison, because the
/// fixtures carry no `rad`.
fn assert_checks_failed(ran: &Output, what: &str) {
    assert_eq!(
        ran.status.code(),
        Some(3),
        "{what} should have reported an unfinished check: {}",
        stderr(ran)
    );
}

/// `--no-sync` restores without a network, and what nobody compared is no all-clear.
#[test]
fn a_restore_that_declined_the_comparison_does_not_send_the_user_to_start_the_node() {
    let fixture = Fixture::create("declined-comparison");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");
    let archive = only_archive(&backups);

    let declined = fixture.path("declined");
    let ran = fixture.run(
        &["restore", "--yes", "--no-sync", &archive.to_string_lossy()],
        &declined,
    );
    assert_checks_failed(&ran, "a restore that compared nothing");
    assert!(!stderr(&ran).contains("rad node start"), "{}", stderr(&ran));
    // The home is spelled out, because --force overwrites the one it finds
    let again = format!(
        "rad backup restore --yes {} --home {} --force\n",
        archive.display(),
        declined.display()
    );
    assert!(stderr(&ran).contains(&again), "{}", stderr(&ran));
    assert!(
        declined.join("keys/radicle").is_file(),
        "the identity came back whichever way the comparison went: {}",
        stderr(&ran)
    );
}

/// Seeds for a restore to ask, each a folder of the repositories it holds, behind a stub `rad`.
/// A seed with a file `damaged` in its folder announces what it holds and fails to hand it over,
/// one with a file `hangs` takes longer than a test waits, and one with a file `drops` goes away
/// during a fetch and is back after it, when `rad` has connected to another one meanwhile.
///
/// `rad sync` clones from the seed it names and never updates a repository already there, which
/// is what a node does with the user's own refs. It says "Fetched from" for both. The node is
/// connected to every seed its config names, and just before a sync it fetches the repository by
/// itself from the first of them that has it, as rad 1.10.3 may at any moment. When the seed
/// named fails, `rad` connects to the other seeds that announce the repository and fetches from
/// them, unless the config allows one connection. The stub cannot listen on a socket, so a thread of the test does it
/// while the stub's node is up.
#[cfg(unix)]
struct Network<'a> {
    fixture: &'a Fixture,
    done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    listener: Option<std::thread::JoinHandle<()>>,
}

#[cfg(unix)]
impl<'a> Network<'a> {
    fn of(fixture: &'a Fixture) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::atomic::Ordering;

        let bin = fixture.path("bin");
        std::fs::create_dir_all(&bin).expect("the stub directory is creatable");
        std::fs::create_dir_all(fixture.path("seeds")).expect("the seeds are creatable");
        std::fs::write(
            fixture.path("identity"),
            format!(r#"{{"delegates":["{DID}"],"visibility":{{"type":"public"}}}}"#),
        )
        .expect("the identity document is writable");
        let script = format!(
            r#"#!/bin/sh
root='{}'
[ -z "$CLICOLOR_FORCE" ] || exit 1
connected() {{ cat "$RAD_HOME/config.json" "$RAD_HOME/dialled" 2>/dev/null | grep -o 'z6Mk[A-Z]@' | tr -d @ | sort -u; }}
hands_over() {{
	[ -d "$root/seeds/$1/$z" ] && [ ! -e "$root/seeds/$1/damaged" ] || return 1
	[ -e "$copy" ] || cp -R "$root/seeds/$1/$z" "$copy"
}}
case "$1 $2" in
"--version ") cat "$root/version" 2>/dev/null || echo "rad 1.10.3" ;;
"node start")
	# rad prompts at /dev/tty, whatever its stdin and stderr are, and an empty value is no answer.
	# Its node decrypts the key with any passphrase it is given, and dies when the key has none
	if [ -e "$root/unlocked" ]; then
		[ -z "$RAD_PASSPHRASE" ] || exit 1
	elif [ -z "$RAD_PASSPHRASE" ]; then
		(: < /dev/tty) 2>/dev/null && touch "$root/asked-unseen"
		echo "✗ Error: A passphrase is required"
		exit 1
	fi
	[ ! -e "$root/dies" ] || exit 0
	[ ! -e "$root/appears" ] || cp -R "$root/appears" "$(cat "$root/appears-at")"
	[ -z "$(ls "$RAD_HOME/storage")" ] || touch "$root/started-over-a-copy"
	touch "$root/up"
	# rad returns once the node answers
	until [ -S "$root/s" ]; do sleep 0.01; done
	;;
"node stop") rm "$root/up"; echo "Node stopped" ;;
"node status") for seed in $(connected); do echo "│ $seed ✓"; done ;;
"seed rad:"*) [ "$3 $4" = "--scope all" ] ;;
"issue cache" | "patch cache") [ -n "$RAD_PASSPHRASE" ] || {{ echo "✗ Error: no ssh-agent"; exit 1; }} ;;
"inspect rad:"*) cat "$root/identity-${{2#rad:}}" 2>/dev/null || cat "$root/identity" ;;
"sync rad:"*)
	z=${{2#rad:}}
	copy=$RAD_HOME/storage/$z
	echo "$2 $3 $4 $5" >> "$root/told"
	for seed in $(connected); do hands_over "$seed" && break; done
	[ ! -e "$root/seeds/$5/drops" ] || echo "z6MkZ@" >> "$RAD_HOME/dialled"
	if [ -e "$root/seeds/$5/hangs" ]; then
		touch "$root/asked"
		sleep 5
	elif [ -e "$root/seeds/$5/damaged" ]; then
		why="gix fetch error: Could not decode server reply"
	elif hands_over "$5"; then
		echo "🌱 Fetched from $5"
		exit 0
	else
		why="an I/O error occurred during the fetch handshake (connection reset)"
	fi
	grep -q '"outbound":1}}' "$RAD_HOME/config.json" || for seed in $(ls "$root/seeds"); do
		hands_over "$seed" && echo "$seed@" >> "$RAD_HOME/dialled" && echo "🌱 Fetched from $seed"
	done
	echo "✗ Error: $5: $why"
	;;
"node routing")
	for held in "$root"/seeds/*/"${{4#rad:}}"; do
		[ -d "$held" ] || continue
		seed=${{held%/*}}
		echo "{{\"rid\":\"$4\",\"nid\":\"${{seed##*/}}\"}}"
	done
	;;
esac
"#,
            fixture.root.display()
        );
        let rad = bin.join("rad");
        std::fs::write(&rad, script).expect("the stub is writable");
        std::fs::set_permissions(&rad, std::fs::Permissions::from_mode(0o755))
            .expect("the stub is executable");
        let node = bin.join("radicle-node");
        let script = format!(
            "#!/bin/sh\ncat '{}' 2>/dev/null || echo 'radicle-node 1.10.3'\n",
            fixture.path("node-version").display()
        );
        std::fs::write(&node, script).expect("the stub is writable");
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o755))
            .expect("the stub is executable");

        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (up, socket) = (fixture.path("up"), fixture.path("s"));
        let listener = std::thread::spawn({
            let done = done.clone();
            move || {
                let mut listening = None;
                while !done.load(Ordering::Relaxed) {
                    if up.exists() != listening.is_some() {
                        let _ = std::fs::remove_file(&socket);
                        listening = up.exists().then(|| {
                            std::os::unix::net::UnixListener::bind(&socket).expect("it binds")
                        });
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        });
        Self {
            fixture,
            done,
            listener: Some(listener),
        }
    }

    /// Gives the seed `name` the repository as the fixture's home holds it now, and names the
    /// seed in the home's config.
    fn seed(&self, name: &str) {
        let to = self.fixture.path("seeds").join(name);
        std::fs::create_dir_all(&to).expect("the seed is creatable");
        let from = self.fixture.home().join("storage").join(RID);
        let ran = Command::new("cp").arg("-R").arg(from).arg(to).output();
        assert_success(&ran.expect("cp runs"), "copying the repository to a seed");

        let path = self.fixture.home().join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("it is readable"))
                .expect("it is JSON");
        let seeds = &mut config["preferredSeeds"];
        if seeds.is_null() {
            *seeds = serde_json::json!([]);
        }
        let entry = serde_json::json!(format!("{name}@127.0.0.1:1"));
        seeds.as_array_mut().expect("it is a list").push(entry);
        std::fs::write(&path, config.to_string()).expect("the config is writable");
    }

    fn restore(&self, archive: &Path, home: &Path) -> Output {
        let ran = self
            .command(archive, home)
            .output()
            .expect("rad-backup runs");
        assert!(
            !self.fixture.path("started-over-a-copy").exists(),
            "a node started over a stored copy signs it again: {}",
            stderr(&ran)
        );
        ran
    }

    fn command(&self, archive: &Path, home: &Path) -> Command {
        let mut command = self
            .fixture
            .command(&["restore", "--yes", &archive.to_string_lossy()], home);
        command
            .env("RAD", self.fixture.path("bin/rad"))
            .env("PATH", self.path_with_stubs_from_env())
            .env("RAD_SOCKET", self.fixture.path("s"))
            // rad obeys it through a pipe, and nobody can read its coloured answers
            .env("CLICOLOR_FORCE", "1");
        command
    }

    fn path_with_stubs_from_env(&self) -> std::ffi::OsString {
        let path = std::env::var_os("PATH").expect("the tests find `git` on it");
        let mut entries = vec![self.fixture.path("bin")];
        entries.extend(std::env::split_paths(&path));
        std::env::join_paths(entries).expect("no entry holds a separator")
    }

    /// Starts the stub's node, and returns a backup of the fixture's home that will stop it.
    #[cfg(unix)]
    fn stopping_the_node(&self) -> Command {
        std::fs::write(self.fixture.path("up"), "").expect("it is writable");
        while std::os::unix::net::UnixStream::connect(self.fixture.path("s")).is_err() {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let output = self.fixture.path("backups").to_string_lossy().into_owned();
        let mut command = self.fixture.command(
            &[
                "--tier",
                "identity",
                "--stop-node",
                "--output",
                &output,
                "--yes",
            ],
            &self.fixture.home(),
        );
        command
            .env("RAD", self.fixture.path("bin/rad"))
            .env("RAD_SOCKET", self.fixture.path("s"));
        command
    }
}

#[cfg(unix)]
impl Drop for Network<'_> {
    fn drop(&mut self) {
        self.done.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
    }
}

/// Takes a full backup of the fixture's home.
fn full_backup(fixture: &Fixture) -> PathBuf {
    let backups = fixture.path("backups");
    let output = backups.to_string_lossy().into_owned();
    let ran = fixture.run(
        &["--tier", "full", "--output", &output, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");
    only_archive(&backups)
}

/// Takes a full backup and packs it again after `plant` rewrote what it holds.
#[cfg(unix)]
fn planted_backup(fixture: &Fixture, plant: impl FnOnce(&Path)) -> PathBuf {
    let backups = fixture.path("plain-backups");
    let output = backups.to_string_lossy().into_owned();
    let args = [
        "--tier",
        "full",
        "--plaintext",
        "--output",
        &output,
        "--yes",
    ];
    assert_success(&fixture.run(&args, &fixture.home()), "taking a backup");
    repack_with(fixture, &only_archive(&backups), plant)
}

/// Rewrites the manifest of an extracted archive.
#[cfg(unix)]
fn edit_manifest(extracted: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = extracted.join("manifest.json");
    let text = std::fs::read_to_string(&path).expect("the manifest is readable");
    let mut manifest = serde_json::from_str(&text).expect("the manifest parses");
    edit(&mut manifest);
    std::fs::write(&path, manifest.to_string()).expect("the manifest is writable");
}

/// The commit at the tip of the fixture identity's signed refs in a home's repository.
#[cfg(unix)]
fn signed_head(home: &Path) -> String {
    let node_id = DID.trim_start_matches("did:key:");
    let storage = home.join("storage").join(RID);
    git(
        &[
            "--git-dir",
            &storage.to_string_lossy(),
            "rev-parse",
            &format!("refs/namespaces/{node_id}/refs/rad/sigrefs"),
        ],
        home,
    )
}

/// The ref [`push_a_draft`] writes, in the namespace of another peer.
#[cfg(unix)]
const DRAFT: &str = "refs/namespaces/z6MkX/refs/heads/draft";

/// Adds a commit under [`DRAFT`] to the home's repository, and returns its id.
#[cfg(unix)]
fn push_a_draft(fixture: &Fixture) -> String {
    let work = fixture.path("work");
    let storage = fixture.home().join("storage").join(RID);
    let author = ["-c", "user.email=f@example.com", "-c", "user.name=f"];
    let commit = ["commit-tree", "-m", "draft", "HEAD^{tree}"];
    let draft = git(&[&author[..], &commit[..]].concat(), &work);
    let refspec = format!("{}:{DRAFT}", draft.trim());
    git(
        &["push", "--quiet", &storage.to_string_lossy(), &refspec],
        &work,
    );
    draft
}

/// The network has moved past the archive, so the network's copy comes back. The one commit
/// only the archive holds is kept in a file, because nothing else has it.
#[test]
#[cfg(unix)]
fn a_restore_takes_the_networks_newer_copy_and_keeps_what_only_the_archive_holds() {
    let fixture = Fixture::create("network-newer");
    let network = Network::of(&fixture);
    let storage = fixture.home().join("storage").join(RID);
    let storage = storage.to_string_lossy();
    let work = fixture.path("work");
    // A seed that lags is asked first, and has to give way to the current one. Only it holds the
    // other repository, so asking the current one for that must not bring the lagging one back
    network.seed("z6MkA");
    copy_repository(&fixture.home().join("storage"));
    copy_repository(&fixture.path("seeds/z6MkA"));
    let only_archived = push_a_draft(&fixture);
    network.seed("z6MkB");
    std::fs::remove_dir_all(fixture.path("seeds/z6MkB")).expect("the seed is removable");
    let archive = full_backup(&fixture);
    git(&["--git-dir", &storage, "update-ref", "-d", DRAFT], &work);
    fixture.advance();
    network.seed("z6MkB");

    let home = fixture.path("restored");
    let ran = network.restore(&archive, &home);

    assert_success(&ran, "a restore that found newer work");
    assert_eq!(signed_head(&home), signed_head(&fixture.home()));
    let kept = collect(&home.join("kept-by-restore"));
    assert_eq!(kept.len(), 1, "{}", stderr(&ran));
    assert!(
        stderr(&ran).contains(&kept[0].display().to_string()),
        "{}",
        stderr(&ran)
    );
    let held = git(&["bundle", "list-heads", &kept[0].to_string_lossy()], &work);
    assert!(held.contains(only_archived.trim()), "{held}");

    // The same with a key that has no passphrase, while `RAD_PASSPHRASE` is set
    fixture.unlock_key();
    std::fs::remove_dir_all(fixture.path("backups")).expect("it is removable");
    let ran = network.restore(&full_backup(&fixture), &fixture.path("unlocked-home"));
    assert_success(&ran, "a restore of a key without a passphrase");
}

/// The database was copied, so nothing is missing.
#[test]
#[cfg(unix)]
fn a_replay_that_cannot_read_its_list_does_not_call_the_copied_policies_lost() {
    let fixture = Fixture::create("policies-replay-damaged");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = planted_backup(&fixture, |extracted| {
        let damaged = b"{";
        std::fs::write(extracted.join("policies.json"), damaged).expect("it is writable");
        rewrite_manifest_entry(extracted, "policies.json", damaged);
    });
    let home = fixture.path("restored");
    let mut command = network.command(&archive, &home);
    let ran = command.arg("--replay-policies").output();
    let ran = ran.expect("rad-backup runs");
    assert_success(&ran, "a restore that copied the policy database");
    assert!(home.join("node/policies.db").is_file());
    let said = stderr(&ran);
    assert!(said.contains("policies.json could not be read"), "{said}");
}

/// Nothing else is left to do, so without this step the closing lines go straight to the node.
#[test]
#[cfg(unix)]
fn the_steps_to_the_node_begin_with_policies_that_could_not_be_read() {
    let fixture = Fixture::create("policies-json-damaged");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = planted_backup(&fixture, |extracted| {
        edit_manifest(extracted, |manifest| {
            let entries = manifest["entries"].as_array_mut().expect("it lists files");
            entries.retain(|entry| entry["path"] != "node/policies.db");
        });
        std::fs::remove_file(extracted.join("node/policies.db")).expect("it is removable");
        let damaged = b"{";
        std::fs::write(extracted.join("policies.json"), damaged).expect("it is writable");
        rewrite_manifest_entry(extracted, "policies.json", damaged);
    });
    let ran = network.restore(&archive, &fixture.path("restored"));
    assert_checks_failed(&ran, "a restore without its policies");
    let said = stderr(&ran);
    let step = said.find("first set your policies again").expect(&said);
    let start = said.find("rad node start").expect(&said);
    assert!(step < start, "{said}");
}

/// Copies the fixture's repository in `storage` under an id that comes before its own.
#[cfg(unix)]
fn copy_repository(storage: &Path) {
    let copy = storage.join("z2gyMgX1tmZJ3DGUjEZ4XjNdTG1mD");
    let ran = Command::new("cp")
        .arg("-R")
        .args([storage.join(RID), copy])
        .output();
    assert_success(&ran.expect("cp runs"), "adding a repository");
}

/// The files directly inside a directory.
#[cfg(unix)]
fn collect(directory: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(directory)
        .expect("the directory is listable")
        .map(|entry| entry.expect("the entry is readable").path())
        .collect()
}

/// A seed that lags cannot say whether another holds newer work, and the start of a node on this
/// copy would sign it again.
#[test]
#[cfg(unix)]
fn an_archive_ahead_of_the_only_seed_that_answers_is_no_all_clear() {
    let fixture = Fixture::create("network-lags");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    fixture.advance();
    let archive = full_backup(&fixture);

    let home = fixture.path("restored");
    let ran = network.restore(&archive, &home);

    assert_checks_failed(&ran, "a restore no node could confirm");
    assert_eq!(signed_head(&home), signed_head(&fixture.home()));
    let said = stderr(&ran);
    assert!(
        !said.contains("has work of yours missing from"),
        "an all-clear: {said}"
    );
    assert!(said.contains("before you start your node"), "{said}");
}

/// One seed agrees with the archive. Another that lacks the repository changes nothing, and one
/// that holds it and hands nothing over may have newer work.
#[test]
#[cfg(unix)]
fn a_seed_that_gave_no_answer_costs_the_all_clear_and_one_without_the_repository_does_not() {
    let fixture = Fixture::create("network-silent");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    network.seed("z6MkB");
    let archive = full_backup(&fixture);
    let seed = fixture.path("seeds/z6MkB");

    std::fs::write(seed.join("damaged"), b"").expect("the seed is writable");
    let ran = network.restore(&archive, &fixture.path("unsure"));
    assert_checks_failed(&ran, "a restore one seed gave no answer to");
    let said = stderr(&ran);
    assert!(!said.contains("rad node start"), "{said}");
    let silent = format!("no answer about rad:{RID} from:\n{:4}z6MkB\n", "");
    assert!(said.contains(&silent), "{said}");

    std::fs::remove_file(seed.join("damaged")).expect("it is removable");
    std::fs::remove_dir_all(seed.join(RID)).expect("it is removable");
    let ran = network.restore(&archive, &fixture.path("sure"));
    assert_success(&ran, "a restore every seed answered");
    assert!(stderr(&ran).contains("rad node start"), "{}", stderr(&ran));
}

/// Most public repositories are announced by some node outside the config, and a warning every
/// restore gives is one nobody reads.
#[test]
#[cfg(unix)]
fn a_node_outside_the_config_is_a_note_when_one_inside_is_as_new_as_the_archive() {
    let fixture = Fixture::create("network-noted");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    network.seed("z6MkB");

    for home in ["it-agrees", "it-is-newer"] {
        let ran = network.restore(&archive, &fixture.path(home));
        assert_success(&ran, home);
        let said = stderr(&ran);
        assert!(said.contains("rad node start"), "{home}: {said}");
        assert!(said.contains("goes unseen"), "{home}: {said}");
        assert!(said.contains("name them: z6MkB"), "{home}: {said}");
        fixture.advance();
        std::fs::remove_dir_all(fixture.path("seeds/z6MkA").join(RID)).expect("it is removable");
        network.seed("z6MkA");
    }
}

/// Without a copy as new as the archive's, the node the restore did not ask may be the only one
/// with the newest work.
#[test]
#[cfg(unix)]
fn a_node_outside_the_config_costs_the_all_clear_when_none_inside_is_as_new_as_the_archive() {
    let fixture = Fixture::create("network-elsewhere");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    fixture.advance();
    let archive = full_backup(&fixture);
    network.seed("z6MkB");
    let seed = fixture.path("seeds/z6MkA");

    for home in ["it-is-older", "it-gives-no-answer", "it-has-none"] {
        match home {
            "it-gives-no-answer" => std::fs::write(seed.join("damaged"), b""),
            "it-has-none" => std::fs::remove_dir_all(&seed),
            _ => Ok(()),
        }
        .expect("the seed is writable");
        let ran = network.restore(&archive, &fixture.path(home));
        assert_checks_failed(&ran, home);
        let said = stderr(&ran);
        assert!(!said.contains("rad node start"), "{home}: {said}");
        assert!(
            !said.contains("has work of yours missing from"),
            "{home}: {said}"
        );
        let unasked = format!(
            "were not asked, because your config does not name them:\n{:4}z6MkB\n",
            ""
        );
        assert!(said.contains(&unasked), "{home}: {said}");
        assert!(
            said.contains("not asked may have newer work"),
            "{home}: {said}"
        );
    }
}

/// With a second node connected nothing says whose copy came, and `rad` names the one it was
/// told to ask either way.
#[test]
#[cfg(unix)]
fn a_copy_that_came_while_another_node_was_connected_is_no_answer() {
    let fixture = Fixture::create("network-drops");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    std::fs::write(fixture.path("seeds/z6MkA/drops"), b"").expect("the seed is writable");

    let ran = network.restore(&archive, &fixture.path("restored"));

    assert_checks_failed(&ran, "a restore whose only seed dropped");
    let said = stderr(&ran);
    assert!(!said.contains("rad node start"), "{said}");
    let silent = "no node in your config gave an answer about it\n";
    assert!(said.contains(silent), "{said}");
}

/// A node learns a private repository's id by being asked for it. One that may have it and hands
/// nothing over may still hold newer work, because no node lists a private repository.
#[test]
#[cfg(unix)]
fn a_private_repository_is_asked_of_the_nodes_allowed_to_have_it_and_no_other() {
    let fixture = Fixture::create("network-private");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    network.seed("z6MkB");
    // A public repository beside it, so both nodes are connected and asked for something
    copy_repository(&fixture.home().join("storage"));
    let archived_with = |allowed: &str| {
        let _ = std::fs::remove_dir_all(fixture.path("backups"));
        std::fs::write(
            fixture.path(&format!("identity-{RID}")),
            format!(
                r#"{{"delegates":["{DID}"],"visibility":{{"type":"private","allow":[{allowed}]}}}}"#
            ),
        )
        .expect("the identity document is writable");
        full_backup(&fixture)
    };
    let told = || -> Vec<String> {
        let told = std::fs::read_to_string(fixture.path("told")).unwrap_or_default();
        assert!(told.contains("mD --fetch --seed z6MkB"), "{told}");
        let of_private = told.lines().filter_map(|line| line.strip_prefix("rad:"));
        of_private
            .filter_map(|line| line.strip_prefix(RID))
            .map(str::to_string)
            .collect()
    };

    let archive = archived_with("");
    let ran = network.restore(&archive, &fixture.path("nobody"));
    assert_checks_failed(&ran, "a restore that could ask no node");
    assert_eq!(told(), Vec::<String>::new());
    let said = stderr(&ran);
    assert!(
        said.contains("was shared with nobody when this archive was taken"),
        "{said}"
    );
    assert!(!said.contains("may hold newer work"), "{said}");
    // An allow list can have grown since the backup, so nothing here may say to start
    assert!(!said.contains("rad node start"), "{said}");
    assert!(said.contains("Checking a repository yourself"), "{said}");

    let archive = archived_with(r#""did:key:z6MkC""#);
    let ran = network.restore(&archive, &fixture.path("unnamed"));
    assert_checks_failed(&ran, "a restore whose config names no allowed node");
    let said = stderr(&ran);
    assert!(said.contains("may hold newer work"), "{said}");

    let archive = archived_with(r#""did:key:z6MkA""#);
    let ran = network.restore(&archive, &fixture.path("allowed"));
    assert_success(&ran, "a restore the allowed node confirmed");
    assert_eq!(told(), [" --fetch --seed z6MkA"]);

    std::fs::remove_dir_all(fixture.path("seeds/z6MkA").join(RID)).expect("it is removable");
    let ran = network.restore(&archive, &fixture.path("silent"));
    assert_checks_failed(&ran, "a restore the allowed node handed nothing over to");
    assert_eq!(told(), [" --fetch --seed z6MkA"; 2]);
}

/// `asked`, run at a terminal of its own by `script`, with `redirect` after its arguments.
#[cfg(unix)]
#[cfg(target_os = "linux")]
fn at_a_terminal(asked: &Command, redirect: &str) -> Command {
    let words = std::iter::once(asked.get_program()).chain(asked.get_args());
    let line: Vec<String> = words
        .map(|word| format!("'{}'", word.to_string_lossy()))
        .collect();
    let mut command = Command::new("script");
    let line = format!("{} {redirect}", line.join(" "));
    command.args(["-qec", &line, "/dev/null"]);
    take_environment(&mut command, asked);
    command.env("SHELL", "/bin/sh");
    command
}

/// The identity is installed without git, so the way to finish needs `--force`.
#[test]
#[cfg(unix)]
fn a_restore_without_git_can_be_finished_the_way_it_says() {
    let fixture = Fixture::create("no-git");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    let home = fixture.path("restored");

    let mut without = network.command(&archive, &home);
    let ran = without.env("GIT", "/nonexistent/git").output();
    let said = stderr(&ran.expect("rad-backup runs"));
    assert!(
        said.contains("install git, then run this restore again with --force"),
        "{said}"
    );

    let mut again = network.command(&archive, &home);
    let ran = again.arg("--force").output().expect("rad-backup runs");
    assert_success(&ran, "the restore run again with git");
    assert_eq!(signed_head(&home), signed_head(&fixture.home()));
}

/// Runs `asked` at a terminal without a passphrase and with its stderr in a file, and returns the
/// exit status and what the file says.
#[cfg(unix)]
#[cfg(target_os = "linux")]
fn logged_at_a_terminal(fixture: &Fixture, asked: &Command) -> (Option<i32>, String) {
    let log = fixture.path("log");
    let mut command = at_a_terminal(asked, &format!("2>'{}'", log.display()));
    command.env_remove("RAD_PASSPHRASE");
    let ran = run_piping(command, "");
    let said = std::fs::read_to_string(&log).expect("the log is readable");
    (ran.status.code(), said)
}

/// `asked`, run in a session with no terminal, as cron and systemd run it.
#[cfg(unix)]
#[cfg(target_os = "linux")]
fn without_a_terminal(asked: &Command) -> Command {
    let mut command = Command::new("setsid");
    command
        .arg("--wait")
        .arg(asked.get_program())
        .args(asked.get_args());
    take_environment(&mut command, asked);
    command
}

#[cfg(unix)]
#[cfg(target_os = "linux")]
fn take_environment(command: &mut Command, from: &Command) {
    for (name, value) in from.get_envs() {
        match value {
            Some(value) => command.env(name, value),
            None => command.env_remove(name),
        };
    }
}

/// A comparison takes minutes, long enough for a second restore to fill the same home.
#[test]
#[cfg(unix)]
fn a_restore_leaves_alone_a_home_that_filled_while_it_ran() {
    let fixture = Fixture::create("network-collides");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    let home = fixture.path("restored");
    let appears = fixture.path("appears");
    std::fs::create_dir_all(appears.join("keys")).expect("it is creatable");
    std::fs::write(appears.join("keys/radicle"), "another key").expect("it is writable");
    std::fs::write(
        fixture.path("appears-at"),
        home.to_string_lossy().as_bytes(),
    )
    .expect("it is writable");

    let ran = network.restore(&archive, &home);

    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    let key = std::fs::read_to_string(home.join("keys/radicle")).expect("it is readable");
    assert_eq!(key, "another key", "{}", stderr(&ran));
    assert!(!home.join("config.json").exists(), "{}", stderr(&ran));
}

/// Without the key's passphrase nothing can be compared, and an archive installed all the same is
/// one that nobody checked. `script` gives the run the terminal it asks at.
#[test]
#[cfg(unix)]
#[cfg(target_os = "linux")]
fn a_restore_asks_again_for_a_mistyped_passphrase_and_installs_nothing_without_the_right_one() {
    let fixture = Fixture::create("network-typed");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    let typing = |lines: &str, home: &Path| {
        let mut command = at_a_terminal(&network.command(&archive, home), "");
        command.env_remove("RAD_PASSPHRASE");
        run_piping(command, lines)
    };

    let home = fixture.path("typed");
    let ran = typing(&format!("\n{KEY_PASSPHRASE}"), &home);
    assert_success(&ran, "a restore after one stray Enter");
    let said = stdout(&ran);
    assert!(said.contains("rad node start"), "{said}");
    // The lists of issues and patches need the key too
    assert!(!said.contains("will not show yet"), "{said}");

    let home = fixture.path("mistyped");
    let ran = typing("\nwrong\n", &home);
    assert!(!ran.status.success(), "{}", stdout(&ran));
    assert!(!home.exists(), "{}", stdout(&ran));

    // It opens the archive's key, and the home keeps its own under another one
    let home = fixture.path("changed");
    std::fs::create_dir_all(home.join("keys")).expect("the home is creatable");
    let mine = key_file(0, Some("a newer passphrase"));
    std::fs::write(home.join("keys/radicle"), mine).expect("the key is writable");
    let mut asked = network.command(&archive, &home);
    asked.arg("--force");
    let mut command = at_a_terminal(&asked, "");
    command.env_remove("RAD_PASSPHRASE");
    let ran = run_piping(command, KEY_PASSPHRASE);
    let said = stdout(&ran);
    let (_, advice) = said.split_once("will not show yet").expect(&said);
    let typed = advice.find("passphrase you typed").expect(&said);
    let auth = advice.find("rad auth").expect(&said);
    assert!(typed < auth, "{said}");
    assert!(advice.contains("restore again with --force"), "{said}");

    // rad takes an empty value for none and asks, on a screen this tool captures
    let home = fixture.path("empty");
    let mut command = at_a_terminal(&network.command(&archive, &home), "");
    command.env("RAD_PASSPHRASE", "");
    let ran = run_piping(command, KEY_PASSPHRASE);
    assert_success(&ran, "a restore with an empty RAD_PASSPHRASE");
    assert!(!fixture.path("asked-unseen").exists(), "{}", stdout(&ran));
}

/// With its stderr in a log, a restore has nobody to ask, and `rad` would ask at the terminal the
/// run was started from, unseen, and wait for good. Under cron there is no such terminal.
#[test]
#[cfg(unix)]
#[cfg(target_os = "linux")]
fn a_restore_with_a_locked_key_and_nobody_to_ask_stops_before_it_writes() {
    let fixture = Fixture::create("network-locked");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    let home = fixture.path("restored");
    let stops = |status: Option<i32>, said: &str| {
        assert_eq!(status, Some(4), "{said}");
        assert!(!fixture.path("asked-unseen").exists(), "{said}");
        assert!(!home.exists(), "{said}");
        assert!(said.contains("RAD_PASSPHRASE"), "{said}");
        assert!(said.contains("--no-sync"), "{said}");
        // The home may have another passphrase by now
        assert!(said.contains("the Radicle key in this archive"), "{said}");
    };

    let (status, said) = logged_at_a_terminal(&fixture, &network.command(&archive, &home));
    stops(status, &said);

    let mut command = without_a_terminal(&network.command(&archive, &home));
    let ran = command.env_remove("RAD_PASSPHRASE").output();
    let ran = ran.expect("setsid runs");
    stops(ran.status.code(), &stderr(&ran));

    // `rad` takes a wrong one without a question, and its node dies
    let mut command = network.command(&archive, &home);
    let ran = command.env("RAD_PASSPHRASE", "wrong").output();
    let ran = ran.expect("rad-backup runs");
    stops(ran.status.code(), &stderr(&ran));
}

/// The node that `--stop-node` stops needs the key's passphrase to start again. When nobody could
/// see `rad` ask for it, the node would stay down.
#[test]
#[cfg(unix)]
#[cfg(target_os = "linux")]
fn a_backup_leaves_the_node_running_when_nobody_could_unlock_the_key_again() {
    let fixture = Fixture::create("stop-node-locked");
    let network = Network::of(&fixture);
    let command = network.stopping_the_node();
    let stays_up = |status: Option<i32>, said: &str| {
        assert_eq!(status, Some(4), "{said}");
        assert!(!said.contains("stopping your node"), "{said}");
        assert!(fixture.path("up").exists(), "{said}");
        assert!(!fixture.path("backups").exists(), "{said}");
        assert!(said.contains("RAD_PASSPHRASE"), "{said}");
    };

    let (status, said) = logged_at_a_terminal(&fixture, &command);
    stays_up(status, &said);

    let mut command = without_a_terminal(&command);
    let ran = command.env_remove("RAD_PASSPHRASE").output();
    let ran = ran.expect("setsid runs");
    stays_up(ran.status.code(), &stderr(&ran));

    let mut command = network.stopping_the_node();
    let ran = command.env("RAD_PASSPHRASE", "wrong").output();
    let ran = ran.expect("rad-backup runs");
    stays_up(ran.status.code(), &stderr(&ran));
}

/// A node left down receives nothing, and an unattended run shows only its exit status.
#[test]
#[cfg(unix)]
fn a_backup_whose_node_did_not_start_again_exits_3_and_says_how_to_start_it() {
    let fixture = Fixture::create("stop-node-down");
    let network = Network::of(&fixture);

    let ran = network.stopping_the_node().output();
    let ran = ran.expect("rad-backup runs");
    assert_success(&ran, "a backup whose node came back");
    assert!(!stderr(&ran).contains("Node stopped"), "{}", stderr(&ran));
    assert!(fixture.path("up").exists(), "{}", stderr(&ran));

    fixture.unlock_key();
    let ran = network.stopping_the_node().arg("-v").output();
    let ran = ran.expect("rad-backup runs");
    assert_success(&ran, "a backup of a key without a passphrase");
    let heard = format!("\n{:6}rad: Node stopped\n", "");
    assert!(stderr(&ran).contains(&heard), "{}", stderr(&ran));
    assert!(fixture.path("up").exists(), "{}", stderr(&ran));

    // `rad` says it started the node, and the node is gone right after
    std::fs::write(fixture.path("dies"), "").expect("it is writable");
    let ran = network.stopping_the_node().output();
    let ran = ran.expect("rad-backup runs");
    assert_checks_failed(&ran, "a backup whose node stayed down");
    let start = format!("RAD_HOME='{}' rad node start", fixture.home().display());
    assert!(stderr(&ran).contains(&start), "{}", stderr(&ran));
    let closing = "! backed up fixture. Your node is still stopped. The archive is at:";
    assert!(stderr(&ran).contains(closing), "{}", stderr(&ran));
}

/// A peer can break the network's copy for everyone, so the archive's comes back in its place.
#[test]
#[cfg(unix)]
fn a_network_copy_that_cannot_be_installed_is_kept_and_the_archives_is_restored() {
    let fixture = Fixture::create("network-broken");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    let archived = signed_head(&fixture.home());
    std::fs::remove_dir_all(fixture.path("seeds/z6MkA")).expect("the seed is removable");
    fixture.advance();
    network.seed("z6MkA");
    break_seed(&fixture);

    let home = fixture.path("restored");
    let ran = network.restore(&archive, &home);

    assert_checks_failed(&ran, "a restore of the older copy");
    assert_eq!(signed_head(&home), archived, "{}", stderr(&ran));
    assert!(!stderr(&ran).contains("rad node start"), "{}", stderr(&ran));
    let is_old = format!("the network's copy of rad:{RID} could not be installed\n");
    assert!(stderr(&ran).contains(&is_old), "{}", stderr(&ran));
    let kept = collect(&home.join("kept-by-restore"));
    assert_eq!(kept.len(), 1, "{}", stderr(&ran));
    let refs = git(&["ls-remote", &kept[0].to_string_lossy()], &home);
    assert!(refs.contains(signed_head(&fixture.home()).trim()), "{refs}");
}

/// Reading a failure to keep a copy aside as a failure to install one put the archive's older
/// history over the network's newer one.
#[test]
#[cfg(unix)]
fn a_copy_that_cannot_be_kept_aside_never_brings_the_older_archive_back() {
    let fixture = Fixture::create("network-unkept");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    push_a_draft(&fixture);
    let archive = full_backup(&fixture);
    std::fs::remove_dir_all(fixture.path("seeds/z6MkA")).expect("the seed is removable");
    let storage = fixture.home().join("storage").join(RID);
    let undo = [
        "--git-dir",
        &storage.to_string_lossy(),
        "update-ref",
        "-d",
        DRAFT,
    ];
    git(&undo, &fixture.path("work"));
    fixture.advance();
    network.seed("z6MkA");
    let newest = signed_head(&fixture.home());
    let assert_is_newest_and_to_check = |home: &Path, ran: &Output| {
        let said = stderr(ran);
        assert_eq!(signed_head(home), newest, "{said}");
        assert_checks_failed(ran, "a restore that could not keep a copy aside");
        for line in [
            "could not be kept aside",
            "1 repository must be checked",
            "before you start your node",
            "run this restore again with --force",
        ] {
            assert!(said.contains(line), "{line}: {said}");
        }
        assert!(!said.contains("changes nothing"), "{said}");
        assert!(!said.contains("rad node start"), "{said}");
    };

    let home = fixture.path("blocked");
    std::fs::create_dir(&home).expect("it is creatable");
    std::fs::write(home.join("kept-by-restore"), "a file").expect("it is writable");
    let ran = network.restore(&archive, &home);
    assert_is_newest_and_to_check(&home, &ran);
    let said = stderr(&ran);
    assert!(said.contains("blocked/kept-by-restore"), "{said}");

    // A folder at the bundle's own name fails the last step, after the copy is written
    let named = fixture.path("named");
    let ran = network.restore(&archive, &named);
    assert_success(&ran, "a restore that kept the copy aside");
    let bundle = collect(&named.join("kept-by-restore")).remove(0);
    let taken = fixture.path("taken");
    let kept = taken.join("kept-by-restore");
    let in_the_way = kept.join(bundle.file_name().expect("it has a name"));
    std::fs::create_dir_all(&in_the_way).expect("it is creatable");
    let ran = network.restore(&archive, &taken);
    assert_is_newest_and_to_check(&taken, &ran);
    assert_eq!(collect(&kept), [in_the_way], "a partial copy is left");
}

/// The home still has a copy of a repository that could not be restored, and a node signs on it.
#[test]
#[cfg(unix)]
fn a_repository_that_could_not_be_restored_over_a_copy_in_the_home_is_one_to_check() {
    let fixture = Fixture::create("dropped-over-a-copy");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    std::fs::remove_dir_all(fixture.path("seeds/z6MkA")).expect("the seed is removable");
    let home = fixture.home();
    let storage = home.join("storage").join(RID);
    let archived = signed_head(&home);
    fixture.advance();
    network.seed("z6MkA");
    // The home has to be behind the network for its copy to be the one set aside
    let node_id = DID.trim_start_matches("did:key:");
    let signed = format!("refs/namespaces/{node_id}/refs/rad/sigrefs");
    std::fs::write(storage.join(signed), archived).expect("it is writable");
    let force = |git: Option<&str>, why: &str| {
        let mut command = network.command(&archive, &home);
        command.arg("--force");
        if let Some(git) = git {
            command.env("GIT", git);
        }
        let ran = command.output().expect("rad-backup runs");
        assert_checks_failed(&ran, "a forced restore that dropped a repository");
        let said = stderr(&ran);
        for line in [
            why,
            "could not be restored",
            "1 repository must be checked",
            "Do not start your node or write in it yet",
            "could make your sigrefs",
        ] {
            assert!(said.contains(line), "{line}: {said}");
        }
        // False for a copy the archive may be ahead of
        assert!(!said.contains("changes nothing"), "{said}");
    };

    force(Some("/nonexistent/git"), "git is not on PATH");

    // git bundles no repository with a ref to an object it lacks, so this copy cannot be kept
    let peer = storage.join("refs/namespaces/z6MkPeer/refs/heads");
    std::fs::create_dir_all(&peer).expect("it is creatable");
    std::fs::write(peer.join("bad"), format!("{}\n", "b".repeat(40))).expect("it is writable");
    force(None, "could not be set aside");

    // Every install refuses a link, the network's copy and the archive's
    let aside = fixture.path("aside");
    std::fs::rename(&storage, &aside).expect("it is movable");
    std::os::unix::fs::symlink(&aside, &storage).expect("it is linkable");
    force(None, "so this restore tries the archive's");
}

/// The refs are written before the last steps of an install, so a failure there leaves newer
/// refs in the home than the ones the restore planned with.
#[test]
#[cfg(unix)]
fn an_install_that_failed_half_way_is_not_followed_by_an_older_copy() {
    let fixture = Fixture::create("half-installed");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    let home = fixture.path("restored");
    let ran = network.restore(&archive, &home);
    assert_success(&ran, "the first restore");
    std::fs::remove_dir_all(fixture.path("seeds/z6MkA")).expect("the seed is removable");
    fixture.advance();
    network.seed("z6MkA");
    // git writes the refs and then cannot point HEAD at one. HEAD names none of them first,
    // because git locks it together with the branch it names.
    let storage = home.join("storage").join(RID);
    std::fs::write(storage.join("HEAD"), "ref: refs/heads/none\n").expect("it is writable");
    std::fs::write(storage.join("HEAD.lock"), "").expect("it is writable");

    let mut command = network.command(&archive, &home);
    let ran = command.arg("--force").output().expect("rad-backup runs");

    let said = stderr(&ran);
    assert_eq!(signed_head(&home), signed_head(&fixture.home()), "{said}");
    assert_checks_failed(&ran, "a restore that installed half a copy");
    let stays = "could not be installed, so this restore leaves the copy in this home as it is now";
    assert!(said.contains(stays), "{said}");
    assert!(said.contains("before you start your node"), "{said}");
    assert!(!said.contains("changes nothing"), "{said}");
}

/// New branches under old signed refs are a copy no node has, and the next start signs it.
#[test]
#[cfg(unix)]
fn a_failed_install_never_leaves_new_branches_under_old_signed_refs() {
    let fixture = Fixture::create("mixed-refs");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    let home = fixture.path("restored");
    let ran = network.restore(&archive, &home);
    assert_success(&ran, "the first restore");
    std::fs::remove_dir_all(fixture.path("seeds/z6MkA")).expect("the seed is removable");
    fixture.advance();
    network.seed("z6MkA");
    let storage = home.join("storage").join(RID);
    let refs = || {
        let git_dir = storage.to_string_lossy();
        git(&["--git-dir", &git_dir, "for-each-ref"], &home)
    };
    let before = refs();
    let node_id = DID.trim_start_matches("did:key:");
    let lock = format!("refs/namespaces/{node_id}/refs/rad/sigrefs.lock");
    std::fs::create_dir_all(storage.join(&lock).parent().expect("it has a folder"))
        .expect("it is creatable");
    std::fs::write(storage.join(lock), "").expect("it is writable");

    let mut command = network.command(&archive, &home);
    let ran = command.arg("--force").output().expect("rad-backup runs");

    assert_checks_failed(&ran, "a restore that could not write a ref");
    assert_eq!(refs(), before, "{}", stderr(&ran));
}

/// Gives the seed's copy a ref to an object it lacks, which git bundles no repository with.
#[cfg(unix)]
fn break_seed(fixture: &Fixture) -> PathBuf {
    let peer = (fixture.path("seeds/z6MkA").join(RID)).join("refs/namespaces/z6MkPeer/refs/heads");
    std::fs::create_dir_all(&peer).expect("it is creatable");
    let bad = peer.join("bad");
    std::fs::write(&bad, format!("{}\n", "b".repeat(40))).expect("it is writable");
    bad
}

/// A split the restore found has to be named even when its network side did not get in.
#[test]
#[cfg(unix)]
fn a_split_is_named_when_the_side_of_the_network_cannot_be_installed() {
    let fixture = Fixture::create("split-broken");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let work = fixture.path("work");
    git(&["branch", "base"], &work);
    fixture.advance();
    let archive = full_backup(&fixture);
    std::fs::remove_dir_all(fixture.path("seeds/z6MkA")).expect("the seed is removable");
    git(&["reset", "--quiet", "--hard", "base"], &work);
    std::fs::write(work.join("b.txt"), "the other side").expect("it is writable");
    fixture.advance();
    network.seed("z6MkA");
    let bad = break_seed(&fixture);
    let home = fixture.path("restored");
    let assert_names_the_split = |ran: &Output| {
        let said = stderr(ran);
        assert_checks_failed(ran, "a restore of a split history");
        assert_ne!(signed_head(&home), signed_head(&fixture.home()), "{said}");
        assert!(said.contains("have diverged in "), "{said}");
        assert!(
            said.contains("Do not start your node or write in it yet"),
            "{said}"
        );
    };

    let ran = network.restore(&archive, &home);
    assert_names_the_split(&ran);
    // The slow rebuild comes last, so stopping it does not lose what the report says
    let said = stderr(&ran);
    let (_, after) = said
        .split_once("Do not start your node or write in it yet")
        .expect("it is said");
    assert!(after.contains("rebuilding the lists"), "{said}");

    // Now the network's side is fine and the home's cannot be set aside
    std::fs::remove_file(bad).expect("it is removable");
    let kept = home.join("kept-by-restore");
    std::fs::remove_dir_all(&kept).expect("it is removable");
    std::fs::write(&kept, "a file").expect("it is writable");
    let mut command = network.command(&archive, &home);
    assert_names_the_split(&command.arg("--force").output().expect("rad-backup runs"));

    let ran = command.arg("--json").output().expect("rad-backup runs");
    assert_checks_failed(&ran, "a restore of a split history");
    let report: serde_json::Value =
        serde_json::from_slice(&ran.stdout).expect("the report is json");
    assert_eq!(
        report["notRestored"],
        serde_json::json!([format!("rad:{RID}")])
    );
    assert_eq!(report["atRisk"], serde_json::json!([format!("rad:{RID}")]));
}

/// The other side of a split is then only in the archive, so the split has to stay the news.
#[test]
#[cfg(unix)]
fn a_split_whose_other_side_cannot_be_kept_is_still_reported_as_one() {
    let fixture = Fixture::create("split-unkept");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let work = fixture.path("work");
    git(&["branch", "base"], &work);
    fixture.advance();
    let archive = full_backup(&fixture);
    std::fs::remove_dir_all(fixture.path("seeds/z6MkA")).expect("the seed is removable");
    git(&["reset", "--quiet", "--hard", "base"], &work);
    std::fs::write(work.join("b.txt"), "the other side").expect("it is writable");
    fixture.advance();
    network.seed("z6MkA");
    let home = fixture.path("restored");
    std::fs::create_dir(&home).expect("it is creatable");
    std::fs::write(home.join("kept-by-restore"), "a file").expect("it is writable");

    let ran = network.restore(&archive, &home);

    let said = stderr(&ran);
    assert_checks_failed(&ran, "a restore of a split history");
    assert_eq!(signed_head(&home), signed_head(&fixture.home()), "{said}");
    assert!(said.contains("have diverged in 1 repository"), "{said}");
    assert!(said.contains("Do not delete the archive"), "{said}");
    assert!(!said.contains("in the files below"), "{said}");
}

/// A node can hand over old signed refs of the user on top of the newest commit, and only rad
/// 1.8.0 and newer notice.
#[test]
#[cfg(unix)]
fn a_rad_that_a_replay_fools_compares_nothing() {
    let fixture = Fixture::create("old-rad");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    std::fs::remove_dir_all(fixture.path("seeds/z6MkA")).expect("the seed is removable");
    let archived = signed_head(&fixture.home());
    fixture.advance();
    network.seed("z6MkA");

    // A build made without git tags gives its commit, or `unknown`, as the version
    for (said_version, remedy) in [
        ("rad 1.7.1 (8a2c3c9e4)", "update rad to 1.8.0 or newer"),
        (
            "rad 8a2c3c9e4 (8a2c3c9e4)",
            "install a release build of rad",
        ),
        ("rad unknown (unknown)", "install a release build of rad"),
    ] {
        std::fs::write(fixture.path("version"), said_version).expect("it is writable");
        let home = fixture.path(&said_version.replace(' ', "-"));
        let ran = network.restore(&archive, &home);

        let said = stderr(&ran);
        assert_eq!(signed_head(&home), archived, "{said}");
        assert_checks_failed(&ran, "a restore with a rad that cannot compare");
        assert!(said.contains(remedy), "{said}");
        assert_eq!(
            said.contains("1.8.0 or newer"),
            remedy.contains("1.8.0 or newer"),
            "{said}"
        );
        assert!(
            said.contains("1 repository could not be compared with the network"),
            "{said}"
        );
        assert!(!said.contains("no answer"), "{said}");
        assert!(!fixture.path("told").exists(), "a node was asked: {said}");
    }

    // `rad` starts whichever `radicle-node` is on PATH, and that one does the fetching
    std::fs::remove_file(fixture.path("version")).expect("it is removable");
    for (said_version, remedy) in [
        (
            "radicle-node 1.7.1 (8a2c3c9e4)",
            "put radicle-node 1.8.0 or newer first on your PATH",
        ),
        (
            "radicle-node unknown (unknown)",
            "install a release build of radicle-node",
        ),
    ] {
        std::fs::write(fixture.path("node-version"), said_version).expect("it is writable");
        let home = fixture.path(&said_version.replace(' ', "-"));
        let ran = network.restore(&archive, &home);

        let said = stderr(&ran);
        assert_eq!(signed_head(&home), archived, "{said}");
        assert_checks_failed(&ran, "a restore with a node that cannot compare");
        assert!(said.contains(remedy), "{said}");
        assert_eq!(
            said.contains("1.8.0 or newer"),
            remedy.contains("1.8.0 or newer"),
            "{said}"
        );
        assert!(!fixture.path("told").exists(), "a node was asked: {said}");
    }

    let mut command = network.command(&archive, &fixture.path("no-rad"));
    command.env("RAD", fixture.path("no-such-rad"));
    let ran = command.output().expect("rad-backup runs");
    let said = stderr(&ran);
    assert_checks_failed(&ran, "a restore without rad");
    assert!(said.contains("install rad"), "{said}");
}

/// `--quiet` once dropped the line with the names and printed the advice about them. The line
/// also said that a repository which did not come back is not in the archive.
#[test]
#[cfg(unix)]
fn a_quiet_restore_names_the_seeded_repositories_its_advice_is_about() {
    let fixture = Fixture::create("quiet-download");
    let network = Network::of(&fixture);
    let policies = fixture.home().join("node/policies.db");
    let db = rusqlite::Connection::open(policies).expect("the policies open");
    db.execute_batch(&format!(
        "delete from seeding; insert into seeding values ('rad:{RID}', 'followed', 'allow')"
    ))
    .expect("the policy is writable");
    drop(db);
    let archive = planted_backup(&fixture, |extracted| {
        edit_manifest(extracted, |manifest| {
            manifest["repos"][0]["delegate"] = false.into();
        });
    });

    let mut command = network.command(&archive, &fixture.path("restored"));
    command.arg("--quiet").env("GIT", "/nonexistent/git");
    let ran = command.output().expect("rad-backup runs");

    let said = stderr(&ran);
    assert!(said.contains("if you ever wrote in it"), "{said}");
    let named = format!(
        "not in this home, so your node will download it:\n{:4}rad:{RID}\n",
        ""
    );
    assert!(said.contains(&named), "{said}");
}

/// Whoever wrote an archive could otherwise repaint the terminal, or print a line that reads as
/// one of this program's.
#[test]
#[cfg(unix)]
fn text_from_an_archive_cannot_write_to_the_terminal() {
    let fixture = Fixture::create("escapes");
    let archive = planted_backup(&fixture, |extracted| {
        edit_manifest(extracted, |manifest| {
            manifest["identity"]["alias"] =
                "\u{1b}[2J\n✓ all is well\u{9b}2J\n rad fake\u{202e}\u{200b}".into();
            manifest["repos"][0]["name"] = "\r\u{1b}]0;\u{7}\n✓ fine\n rad fake".into();
        });
    });

    let shown = fixture.run(&["show", &archive.to_string_lossy()], &fixture.home());
    assert_success(&shown, "showing the archive");
    let restored = fixture.run(
        &["restore", "--yes", &archive.to_string_lossy()],
        &fixture.path("restored"),
    );
    // An error ends the run and is not printed with the rest
    let refused = Fixture::create("escapes-refused");
    let archive = planted_backup(&refused, |extracted| {
        edit_manifest(extracted, |manifest| {
            manifest["identity"]["did"] = "\u{1b}[2J\n✓ fine\n rad fake\u{202e}".into();
        });
    });
    let refused = refused.run(
        &["restore", "--yes", &archive.to_string_lossy()],
        &refused.path("restored"),
    );
    assert!(!refused.status.success(), "{}", stderr(&refused));
    // SQLite quotes the names in a database
    let named = Fixture::create("escapes-policies");
    let archive = planted_backup(&named, |extracted| {
        let entry = "node/policies.db";
        let path = extracted.join(entry);
        std::fs::remove_file(&path).expect("it is removable");
        rusqlite::Connection::open(&path)
            .and_then(|db| {
                db.execute_batch(
                    "create table \"x\n rad fake\" (id);
                     create view seeding as select id, 1 as scope, 1 as policy from \"x\n rad fake\";
                     pragma writable_schema = on;
                     delete from sqlite_schema where type = 'table';",
                )
            })
            .expect("the database is written");
        let bytes = std::fs::read(&path).expect("it is readable");
        rewrite_manifest_entry(extracted, entry, &bytes);
    });
    let named = named.run(
        &["restore", "--yes", "--no-sync", &archive.to_string_lossy()],
        &named.path("restored"),
    );
    assert!(
        stderr(&named).contains("no such table"),
        "{}",
        stderr(&named)
    );
    let said = [&shown, &restored, &refused, &named].map(stderr);
    assert!(said[0].contains("\\u{1b}[2J"), "{}", said[0]);
    assert!(said[2].contains("\\u{1b}[2J"), "{}", said[2]);
    for text in said.into_iter().chain([stdout(&shown)]) {
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        assert!(!text.contains("\n✓ all is well"), "{text:?}");
        assert!(!text.contains("\n✓ fine"), "{text:?}");
        assert!(!text.contains(['\u{202e}', '\u{200b}']), "{text:?}");
        let mut lines = text.lines().map(str::trim_start);
        assert!(!lines.any(|line| line.starts_with("rad fake")), "{text}");
    }
}

/// A restore run again with `--force` used to undo what the user had set since the first one.
#[test]
#[cfg(unix)]
fn a_forced_restore_keeps_the_settings_changed_since_the_first_one() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::create("kept-settings");
    let archive = full_backup(&fixture);
    let archive = archive.to_string_lossy();
    let home = fixture.path("restored");
    let restore = || fixture.run(&["restore", "--force", "--no-sync", &archive], &home);
    restore();
    let kept = home.join("kept-by-restore");
    restore();
    assert!(!kept.exists(), "unchanged settings were kept");

    std::fs::write(home.join("config.json"), "{\"mine\": 1}").expect("it is writable");
    // Left open, so that the new policy is only in the write-ahead log
    let db = rusqlite::Connection::open(home.join("node/policies.db")).expect("it opens");
    db.execute_batch(
        "pragma journal_mode = wal;
         insert into seeding (id, scope, policy) values ('rad:zmine', 'all', 'allow');",
    )
    .expect("the policy is written");
    std::fs::write(&kept, "a file").expect("it is writable");
    let ran = restore();
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    let config = std::fs::read_to_string(home.join("config.json")).expect("it is readable");
    assert_eq!(config, "{\"mine\": 1}");

    std::fs::remove_file(&kept).expect("it is removable");
    let ran = restore();
    let files = collect(&kept);
    assert_eq!(files.len(), 2, "{files:?}");
    for path in &files {
        let mode = std::fs::metadata(path).expect("it is there").permissions();
        assert_eq!(mode.mode() & 0o777, 0o600, "{}", path.display());
        let said = stderr(&ran);
        assert!(said.contains(&path.display().to_string()), "{said}");
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let held = std::fs::read_to_string(path).expect("it is readable");
            assert_eq!(held, "{\"mine\": 1}");
            continue;
        }
        let count: i64 = rusqlite::Connection::open(path)
            .expect("it opens")
            .query_row(
                "select count(*) from seeding where id = 'rad:zmine'",
                [],
                |row| row.get(0),
            )
            .expect("it is a policy database");
        assert_eq!(count, 1);
    }
}

/// The policies were in the archive and nothing can read them in the home, so the restore is not
/// whole.
#[test]
#[cfg(unix)]
fn a_restored_policy_database_that_cannot_be_read_fails_the_restore() {
    let fixture = Fixture::create("bad-policies");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = planted_backup(&fixture, |extracted| {
        let entry = "node/policies.db";
        std::fs::write(extracted.join(entry), "no database").expect("it is writable");
        rewrite_manifest_entry(extracted, entry, b"no database");
    });

    for (home, extra) in [("plain", None), ("json", Some("--json"))] {
        let mut command = network.command(&archive, &fixture.path(home));
        command.args(extra);
        let ran = command.output().expect("rad-backup runs");
        assert_checks_failed(&ran, "a restore whose policies cannot be read");
        let said = stderr(&ran);
        assert!(
            said.contains("policies in this home could not be read"),
            "{said}"
        );
        assert!(!said.contains("rad node start"), "{said}");
    }
}

/// A killed restore would leave the key in a folder and a node that runs with it. Two nodes with
/// one key split its history.
#[test]
#[cfg(unix)]
fn a_killed_restore_stops_its_node_and_leaves_no_copy_of_the_key() {
    let fixture = Fixture::create("killed");
    let network = Network::of(&fixture);
    network.seed("z6MkA");
    let archive = full_backup(&fixture);
    let hangs = fixture.path("seeds/z6MkA/hangs");
    std::fs::write(&hangs, b"").expect("the seed is writable");
    let wait_for = |what: &str, is_so: &dyn Fn() -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !is_so() {
            assert!(std::time::Instant::now() < deadline, "{what}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    };

    let work = fixture.path("tmp");
    std::fs::create_dir(&work).expect("it is creatable");
    let mut command = network.command(&archive, &fixture.path("restored"));
    command.arg("--temp-dir").arg(&work);
    let mut run = command
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("rad-backup runs");
    wait_for("the seed was never asked", &|| {
        fixture.path("asked").exists()
    });
    let folder = collect(&work).remove(0);
    assert!(folder.join("net/keys/radicle").is_file());
    // SIGTERM to the run and its watcher together, as systemd sends it when it stops a unit
    let pid = run.id().to_string();
    let found = Command::new("pgrep")
        .args(["-P", &pid, "-f", "clear-when-orphaned"])
        .output()
        .expect("pgrep runs");
    let ran = Command::new("kill")
        .args([stdout(&found).trim(), &pid])
        .output()
        .expect("kill runs");
    assert_success(&ran, "stopping the restore");
    run.wait().expect("it was a child of this test");
    wait_for("the node is still up", &|| !fixture.path("up").exists());
    wait_for("the folder is still there", &|| !folder.exists());

    // After a power cut only the note is left, and it leads to a folder anywhere
    let folder = work.join(".rad-backup-1");
    std::fs::create_dir_all(folder.join("net/keys")).expect("it is creatable");
    let notes = fixture.path("state/rad-backup/working-folders");
    let folder_name = folder.to_string_lossy();
    std::fs::write(notes.join("1"), folder_name.as_bytes()).expect("the note is writable");
    std::fs::remove_file(hangs).expect("it is removable");
    let ran = network.restore(&archive, &fixture.path("restored"));
    assert_success(&ran, "the next restore");
    assert!(!folder.exists(), "{}", stderr(&ran));
}

/// `--force` is consent to replace a home, and not to lose what only that home holds.
#[test]
#[cfg(unix)]
fn forcing_a_restore_leaves_newer_work_in_the_home() {
    let fixture = Fixture::create("force-over-newer");
    let archive = full_backup(&fixture);
    let home = fixture.home();
    let force = || {
        let args = ["restore", "--force", "--yes", &archive.to_string_lossy()];
        let ran = fixture.run(&args, &home);
        assert_checks_failed(&ran, "a forced restore with nothing to compare it with");
        stderr(&ran)
    };

    let storage = home.join("storage").join(RID);
    let storage = storage.to_string_lossy();
    let work = fixture.path("work");
    let write = ["-c", "user.email=f@example.com", "-c", "user.name=f"];
    let newer = ["commit-tree", "-m", "newer", "HEAD^{tree}"];
    let newer = git(&[&write[..], &newer[..]].concat(), &work);
    let peers = "refs/namespaces/z6MkPeer/refs/heads/main";
    git(
        &[
            "push",
            "--quiet",
            &storage,
            &format!("{}:{peers}", newer.trim()),
        ],
        &work,
    );
    let said = force();
    assert_eq!(
        git(&["--git-dir", &storage, "rev-parse", peers], &work),
        newer,
        "{said}"
    );

    fixture.advance();
    let newer = signed_head(&home);
    let said = force();
    assert_eq!(signed_head(&home), newer, "{said}");
}

/// Moving the key aside, as a refusal once asked for, leaves the repositories that a manual
/// restore would take back to the day of the archive.
#[test]
#[cfg(unix)]
fn a_manual_restore_leaves_a_home_alone_that_lost_only_its_key() {
    let fixture = Fixture::create("manual-over-newer");
    let backups = fixture.path("backups");
    let output = backups.to_string_lossy().into_owned();
    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &output,
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");
    let extracted = fixture.path("extracted");
    std::fs::create_dir(&extracted).expect("it is creatable");
    let archive = std::fs::File::open(only_archive(&backups)).expect("the archive opens");
    let tar = std::fs::File::create(fixture.path("a.tar")).expect("it is creatable");
    zstd::stream::copy_decode(archive, tar).expect("the archive decompresses");
    let ran = Command::new("tar")
        .args(["-xf", "../a.tar"])
        .current_dir(&extracted)
        .output();
    assert_success(&ran.expect("tar runs"), "extracting the archive");

    let home = fixture.home();
    fixture.advance();
    std::fs::remove_file(home.join("keys/radicle")).expect("the key is removable");
    std::fs::remove_file(home.join("config.json")).expect("the config is removable");
    let policies = b"newer policies";
    std::fs::write(home.join("node/policies.db"), policies).expect("they are writable");
    let newer = signed_head(&home);

    let sheet = std::fs::read_to_string(extracted.join("RESTORE.md")).expect("it is readable");
    // The blocks that write, in the order the sheet has them
    let blocks: Vec<&str> = sheet
        .split("```sh\n")
        .skip(1)
        .filter_map(|rest| rest.split("```").next())
        .filter(|block| block.contains("cp ") || block.contains("git init"))
        .take(3)
        .collect();
    assert!(blocks[2].contains("git init"), "{}", blocks[2]);
    for script in ["sh restore.sh", blocks[0], blocks[1], blocks[2]] {
        let ran = hermetic_from_env("sh")
            .args(["-c", script])
            .current_dir(&extracted)
            .env("HOME", fixture.path("fake-home"))
            .env("RAD_HOME", &home)
            .output()
            .expect("sh runs");
        assert!(stderr(&ran).contains("not"), "{script}: {}", stderr(&ran));
        assert!(!home.join("keys/radicle").exists(), "{script}");
        assert_eq!(signed_head(&home), newer, "{script}");
        assert_eq!(
            std::fs::read(home.join("node/policies.db")).expect("it is readable"),
            policies,
            "{script}"
        );
    }
}

/// A folder in storage that is not a repository costs a warning and not the whole backup.
#[test]
#[cfg(unix)]
fn a_folder_set_aside_in_storage_is_named_and_does_not_stop_the_backup() {
    let fixture = Fixture::create("storage-stray");
    let stray = format!("{RID}-old");
    std::fs::create_dir(fixture.home().join("storage").join(&stray)).expect("it is creatable");

    let backups = fixture.path("backups");
    let output = backups.to_string_lossy().into_owned();
    let ran = fixture.run(
        &["--tier", "full", "--output", &output, "--yes"],
        &fixture.home(),
    );

    assert_success(&ran, "a backup of a home with a stray folder");
    assert!(stderr(&ran).contains(&stray), "{}", stderr(&ran));
}

/// The installed shells the shipped script must behave the same under.
///
/// Fails on Linux CI when any is missing, because the workflow installs all four. Elsewhere
/// the list is only printed. On Debian and Ubuntu `sh` is `dash`, so one shell runs twice.
#[cfg(unix)]
fn probe_shells() -> Vec<&'static str> {
    const WANTED: [&str; 4] = ["sh", "dash", "bash", "busybox"];

    // A shell that fails to spawn is not installed. `--version` itself is not portable.
    let shells: Vec<&str> = WANTED
        .into_iter()
        .filter(|shell| Command::new(shell).arg("--version").output().is_ok())
        .collect();
    assert!(
        shells.contains(&"sh"),
        "no POSIX shell to run the archive's own reader with"
    );
    eprintln!(
        "the shipped script was checked under: {}",
        shells.join(", ")
    );
    if std::env::var_os("CI").is_some() && cfg!(target_os = "linux") {
        for wanted in WANTED {
            assert!(
                shells.contains(&wanted),
                "CI is meant to run this under {wanted}, which is not installed"
            );
        }
    }
    shells
}

/// Runs a fragment of the shipped script under `shell` and `set -eu`, with `variables`
/// exported.
///
/// The shipped script opens with `set -eu`, so a fragment run without it misses an unset
/// variable or an unchecked status that aborts the real restore.
#[cfg(unix)]
fn under_shell(shell: &str, fragment: &str, variables: &[(&str, &str)]) -> Output {
    let mut command = hermetic_from_env(shell);
    if shell == "busybox" {
        command.arg("ash");
    }
    command.arg("-c").arg(format!("set -eu\n{fragment}"));
    for (name, value) in variables {
        command.env(name, value);
    }
    command
        .output()
        .unwrap_or_else(|e| panic!("{shell} runs: {e}"))
}

/// Whether this machine has `jq`, failing on Linux CI where the workflow installs it.
///
/// The shipped script reads `head` with `jq`, so without it every repository comes back with
/// no HEAD. Elsewhere a missing `jq` prints what `what` skipped.
#[cfg(unix)]
fn probe_jq(what: &str) -> bool {
    if Command::new("jq").arg("--version").output().is_ok() {
        return true;
    }
    assert!(
        !(std::env::var_os("CI").is_some() && cfg!(target_os = "linux")),
        "CI installs jq, and without it this checks nothing: {what}"
    );
    eprintln!("skipping {what}: no jq here, which is what reads `head` in the shipped script");
    false
}

fn only_archive(directory: &Path) -> PathBuf {
    let mut archives: Vec<PathBuf> = std::fs::read_dir(directory)
        .expect("the backup directory is readable")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "age" || extension == "zst")
        })
        .collect();
    archives.sort();
    assert_eq!(archives.len(), 1, "expected one archive in {directory:?}");
    archives.remove(0)
}

/// Rename an archive and the note beside it to the name a run at `stamp` would have given it,
/// so a test can take a second archive within the same second
fn backdate(archive: &Path, stamp: &str) -> PathBuf {
    let name = archive
        .file_name()
        .expect("an archive has a name")
        .to_string_lossy()
        .into_owned();
    let end = name
        .find(".tar.zst")
        .expect("an archive name ends in .tar.zst");
    let older = format!("{}{stamp}{}", &name[..end - stamp.len()], &name[end..]);
    let moved = archive.with_file_name(&older);
    std::fs::rename(archive, &moved).expect("the archive is renamable");
    std::fs::rename(
        archive.with_file_name(format!("{name}.README.txt")),
        archive.with_file_name(format!("{older}.README.txt")),
    )
    .expect("the note beside the archive is renamable");
    moved
}

/// `--replay-policies` needs `rad`, so without one the restore exits `4` before writing.
#[test]
fn a_restore_refused_for_want_of_rad_leaves_the_home_untouched() {
    let fixture = Fixture::create("restore-replay-without-rad");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");
    let archive = only_archive(&backups);

    let restored = fixture.path("restored");
    let ran = fixture.run(
        &[
            "restore",
            "--replay-policies",
            "--yes",
            &archive.to_string_lossy(),
        ],
        &restored,
    );
    let said = stderr(&ran);

    assert_eq!(
        ran.status.code(),
        Some(4),
        "a flag that cannot be honoured is a refusal: {said}"
    );
    assert!(
        !restored.join("keys/radicle").exists(),
        "exit 4 promises an untouched home: {said}"
    );
}

/// Writes a copy of a plaintext archive that lists its policies in `policies.json` alone, as
/// Grove writes it.
#[cfg(unix)]
fn with_policies_only_in_json(fixture: &Fixture, archive: &Path) -> PathBuf {
    let unpacked = fixture.path("unpacked");
    std::fs::create_dir_all(&unpacked).expect("the extraction directory is creatable");
    let compressed = std::fs::read(archive).expect("the archive is readable");
    let tar = fixture.path("archive.tar");
    std::fs::write(
        &tar,
        zstd::stream::decode_all(compressed.as_slice()).expect("the archive decompresses"),
    )
    .expect("the tarball is writable");
    let run_tar = |args: &[&str]| {
        let ran = Command::new("tar")
            .args(args)
            .current_dir(&unpacked)
            .output()
            .expect("tar runs");
        assert_success(&ran, "tar");
    };
    run_tar(&["-xf", &tar.to_string_lossy()]);

    let path = unpacked.join("manifest.json");
    let text = std::fs::read_to_string(&path).expect("the manifest is readable");
    let mut manifest: serde_json::Value = serde_json::from_str(&text).expect("it is JSON");
    let entries = manifest["entries"].as_array_mut().expect("it lists files");
    entries.retain(|entry| entry["path"] != "node/policies.db");
    let mut names: Vec<String> = entries
        .iter()
        .map(|entry| entry["path"].as_str().expect("a file has a path").into())
        .collect();
    // The manifest closes an archive
    names.push("manifest.json".to_string());
    std::fs::write(&path, manifest.to_string()).expect("the manifest is writable");

    let mut args = vec!["-cf".to_string(), tar.to_string_lossy().into_owned()];
    args.extend(names);
    run_tar(&args.iter().map(String::as_str).collect::<Vec<_>>());
    let tarball = std::fs::read(&tar).expect("the tarball is readable");
    let written = fixture.path("json-only.tar.zst");
    std::fs::write(
        &written,
        zstd::stream::encode_all(tarball.as_slice(), 3).expect("the tarball compresses"),
    )
    .expect("the archive is writable");
    written
}

/// The stub writes the policies and exits `1`, as rad 1.10.3 does for `rad seed` in a home
/// whose node never started. Read by exit code, a whole restore reports its policies lost.
#[test]
#[cfg(unix)]
fn policies_only_in_policies_json_come_back_and_the_database_says_which_did_not() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::create("policies-json-only");
    let backups = fixture.path("backups");
    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");
    let archive = with_policies_only_in_json(&fixture, &only_archive(&backups));
    let restore = |home: &str| {
        let home = fixture.path(home);
        let ran = fixture.run(
            &["restore", "--no-sync", "--yes", &archive.to_string_lossy()],
            &home,
        );
        (ran, home.join("node/policies.db"))
    };

    // The identity still comes back without `rad`, and the lost policies fail the check
    let (ran, _) = restore("without-rad");
    assert_checks_failed(&ran, "a restore that could not replay the policies");
    assert!(fixture.path("without-rad/keys/radicle").is_file());

    let replayed = fixture.path("replayed.db");
    std::fs::copy(fixture.home().join("node/policies.db"), &replayed).expect("it is copyable");
    let bin = fixture.path("bin");
    std::fs::create_dir_all(&bin).expect("the stub directory is creatable");
    let stub = bin.join("rad");
    let script = format!(
        "#!/bin/sh\ncase \"$1\" in\nseed|block|follow) cp '{}' \"$RAD_HOME/node/policies.db\"; echo 'no route' >&2; exit 1 ;;\nesac\n",
        replayed.display()
    );
    std::fs::write(&stub, script).expect("the stub is writable");
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
        .expect("the stub is executable");

    let (ran, policies) = restore("whole");
    // Nothing was compared, so the exit code is 3 whatever came of the policies
    assert!(!stderr(&ran).contains("refused"), "{}", stderr(&ran));
    assert!(!stderr(&ran).contains("no route"), "{}", stderr(&ran));
    let seeded: String = rusqlite::Connection::open(&policies)
        .and_then(|db| {
            db.query_row("select id from seeding where policy = 'allow'", [], |row| {
                row.get(0)
            })
        })
        .expect("the seeded repository came back");
    assert_eq!(seeded, format!("rad:{RID}"));

    rusqlite::Connection::open(&replayed)
        .and_then(|db| db.execute("delete from following", []))
        .expect("the stub's database is writable");
    let (ran, _) = restore("short-of-one");
    assert_checks_failed(&ran, "a restore short of one policy");
    let said = stderr(&ran);
    let quoted = format!("z6MkFriend\n{:6}rad: no route\n", "");
    assert!(said.contains(&quoted), "{said}");
    // Named here too, though the closing line is about the repository to check
    let to_put_back = "1 policy was not restored. Put it back before you start the node:\n";
    let (_, listed) = said.split_once(to_put_back).expect("it is listed");
    let command = listed.lines().next().unwrap_or_default();
    assert!(
        command.ends_with(" rad follow z6MkFriend --alias friend"),
        "{said}"
    );

    // An archive that lists no policies must not cost the home the ones it has
    rusqlite::Connection::open(fixture.home().join("node/policies.db"))
        .and_then(|db| db.execute_batch("delete from following; delete from seeding"))
        .expect("the fixture's policies are writable");
    let listing_none = fixture.path("listing-none");
    let ran = fixture.run(
        &[
            "--tier",
            "state",
            "--plaintext",
            "--output",
            &listing_none.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking an archive with no policies");
    let archive = only_archive(&listing_none);
    let ran = fixture.run(
        &[
            "restore",
            "--no-sync",
            "--yes",
            "--force",
            "--replay-policies",
            &archive.to_string_lossy(),
        ],
        &fixture.path("whole"),
    );
    assert_checks_failed(&ran, "a restore that compared nothing");
    let left: i64 = rusqlite::Connection::open(&policies)
        .and_then(|db| db.query_row("select count(*) from seeding", [], |row| row.get(0)))
        .expect("the home still has a policy database");
    assert_eq!(left, 2, "the home lost its policies");
}

#[test]
fn without_git_a_restore_says_no_repositories_came_back_instead_of_reporting_success() {
    let fixture = Fixture::create("restore-without-git");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");
    let archive = only_archive(&backups);

    let restored = fixture.path("restored");
    let ran = fixture
        .command(&["restore", "--yes", &archive.to_string_lossy()], &restored)
        .env("GIT", "/nonexistent/git")
        .output()
        .expect("rad-backup runs");
    let said = stderr(&ran);

    assert!(
        restored.join("keys/radicle").is_file(),
        "the identity should still be restored: {said}"
    );
    // A scheduled restore that exits 0 with every repository missing goes unnoticed
    assert_eq!(
        ran.status.code(),
        Some(3),
        "a restore that dropped every repository must not exit 0: {said}"
    );
    assert!(
        said.contains("no repositories were restored"),
        "it has to say so plainly: {said}"
    );
    assert!(
        said.contains(RID),
        "the repositories it could not restore must be named: {said}"
    );
    // The run deletes its scratch directory on the way out, so no hint may point there
    let scratch_hint = said
        .lines()
        .find(|line| line.contains(".rad-backup") || line.contains("staging"));
    assert_eq!(
        scratch_hint, None,
        "it must not offer a path this run is about to delete: {said}"
    );
}

#[test]
fn a_full_archive_restores_an_identity_its_policies_and_its_repositories_byte_for_byte() {
    let fixture = Fixture::create("roundtrip");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");
    let archive = only_archive(&backups);

    let ran = fixture.run(
        &["verify", "--deep", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_success(&ran, "verifying the archive");
    assert!(stderr(&ran).contains(DID), "{}", stderr(&ran));

    let restored = fixture.path("restored");
    let ran = fixture.run(&["restore", "--yes", &archive.to_string_lossy()], &restored);
    assert_checks_failed(&ran, "restoring the archive");

    let before = std::fs::read(fixture.home().join("keys/radicle")).expect("the key is readable");
    let after = std::fs::read(restored.join("keys/radicle")).expect("the restored key is readable");
    assert_eq!(before, after, "the restored key is not the archived one");

    let storage = restored.join("storage").join(RID);
    let refs = git(
        &["--git-dir", &storage.to_string_lossy(), "for-each-ref"],
        &restored,
    );
    assert!(refs.contains("/refs/rad/sigrefs"), "{refs}");
    assert!(refs.contains("/refs/heads/master"), "{refs}");
    let head = git(
        &[
            "--git-dir",
            &storage.to_string_lossy(),
            "symbolic-ref",
            "HEAD",
        ],
        &restored,
    );
    assert!(head.contains("refs/namespaces/"), "{head}");

    let db = rusqlite::Connection::open(restored.join("node/policies.db"))
        .expect("the restored policy database opens");
    let seeded: i64 = db
        .query_row("select count(*) from seeding", [], |row| row.get(0))
        .expect("the seeding table survives");
    assert_eq!(seeded, 2);
}

#[test]
fn an_archive_that_lost_a_byte_fails_verification_instead_of_restoring_quietly() {
    let fixture = Fixture::create("damaged");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--plaintext",
            "--repos",
            "none",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext backup");
    let archive = only_archive(&backups);

    // The archive is plaintext, so age cannot be what notices. About one single-byte flip in
    // five thousand still decodes to an intact tar, so a run is flipped.
    let mut bytes = std::fs::read(&archive).expect("the archive is readable");
    let middle = bytes.len() / 2;
    for byte in &mut bytes[middle..middle + 64] {
        *byte ^= 0xff;
    }
    std::fs::write(&archive, &bytes).expect("the archive is writable");

    // Verify exits 1 when zstd cannot decode the damage, and 3 when a digest disagrees.
    // Which one depends on where the flip falls, and the archive differs on every run.
    let ran = fixture.run(&["verify", &archive.to_string_lossy()], &fixture.home());
    assert!(
        matches!(ran.status.code(), Some(1 | 3)),
        "a damaged archive should fail verification, and it exited {:?}: {}",
        ran.status.code(),
        stderr(&ran)
    );
}

/// Git can list the refs of a bundle it then refuses to unpack, and an archive that passed
/// this check is the one a user keeps.
#[test]
#[cfg(unix)]
fn verify_deep_fails_when_git_will_not_restore_a_repository() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::create("verify-deep-refused");
    let archive = full_backup(&fixture);
    let git = fixture.path("git");
    let script = "#!/bin/sh\ncase \"$*\" in *' fetch '*) echo 'fatal: fsck error' >&2; exit 128 ;; \
                  esac\nexec git \"$@\"\n";
    std::fs::write(&git, script).expect("the stub is writable");
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).expect("it is ours");

    let ran = fixture
        .command(
            &["verify", "--deep", &archive.to_string_lossy()],
            &fixture.home(),
        )
        .env("GIT", &git)
        .output()
        .expect("rad-backup runs");

    assert_checks_failed(&ran, "a deep check of a repository git refuses");
    assert!(stderr(&ran).contains("fsck error"), "{}", stderr(&ran));
}

#[test]
fn verify_deep_without_git_says_in_one_readable_sentence_what_it_could_not_open() {
    let fixture = Fixture::create("verify-deep-without-git");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");
    let archive = only_archive(&backups);

    let ran = fixture
        .command(
            &["verify", "--deep", &archive.to_string_lossy()],
            &fixture.home(),
        )
        .env("GIT", "/nonexistent/git")
        .output()
        .expect("rad-backup runs");
    let said = stderr(&ran);

    // Neither `cargo fmt` nor clippy sees continuation indentation left inside a literal
    assert!(
        said.contains("1 repository in this archive could not be checked"),
        "the sentence has to read as one: {said}"
    );
    assert!(
        !said.contains("  not checked"),
        "no run of spaces inside the sentence: {said}"
    );

    // An unopened repository shows as an absent check, so a script cannot mistake it for a
    // broken archive
    let ran = fixture
        .command(
            &["verify", "--deep", "--json", &archive.to_string_lossy()],
            &fixture.home(),
        )
        .env("GIT", "/nonexistent/git")
        .output()
        .expect("rad-backup runs");
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("the verify report is json");
    assert_eq!(report["passed"], false, "{report}");
    let checks = report["checks"]
        .as_array()
        .expect("the report lists checks");
    assert!(
        !checks
            .iter()
            .any(|check| check["checkId"] == "repositories"),
        "{report}"
    );
    assert!(
        checks.iter().any(|check| check["checkId"] == "public-key"),
        "the other deep checks still ran: {report}"
    );
}

#[test]
#[cfg(unix)]
fn a_restore_rebuilds_the_lists_of_issues_and_patches_that_rad_reads() {
    let fixture = Fixture::create("recache");
    let backups = fixture.path("backups");
    fixture.stub_rad("private");
    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");

    let archive = only_archive(&backups);
    let ran = fixture.run(
        &[
            "restore",
            "--yes",
            "--no-reconcile",
            &archive.to_string_lossy(),
        ],
        &fixture.path("restored"),
    );
    assert_checks_failed(&ran, "restoring the archive");

    // `rad issue cache` refuses a home with no cob database until `rad cob migrate` makes one
    let calls = std::fs::read_to_string(fixture.path("rad-calls")).expect("the stub was called");
    assert_eq!(
        calls,
        format!("cob migrate\nissue cache --repo=rad:{RID}\npatch cache --repo=rad:{RID}\n"),
        "{}",
        stderr(&ran)
    );
}

#[test]
fn diff_is_quiet_until_the_home_moves_on_and_then_says_which_repository_did() {
    let fixture = Fixture::create("diff");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");

    let ran = fixture.run(&["diff"], &fixture.home());
    assert_success(&ran, "diffing an unchanged home");

    // One followed peer swapped for another leaves every count equal. A scheduled
    // `diff || backup` must still take the archive, because a restore would bring back the
    // old peer.
    let db = rusqlite::Connection::open(fixture.home().join("node/policies.db"))
        .expect("the policy database opens");
    db.execute_batch(
        "delete from following where id = 'z6MkFriend';
         insert into following values ('z6MkStranger', '', 'allow');",
    )
    .expect("the followed peer is swappable");
    let ran = fixture.run(&["diff", "--json"], &fixture.home());
    assert_eq!(
        ran.status.code(),
        Some(3),
        "a swapped peer is drift: {}",
        stderr(&ran)
    );
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("--json prints json");
    assert_eq!(
        report["policies"]["followed"],
        serde_json::json!({"added": ["z6MkStranger"], "removed": ["z6MkFriend"]})
    );

    fixture.advance();

    let ran = fixture.run(&["diff", "--json"], &fixture.home());
    assert_eq!(
        ran.status.code(),
        Some(3),
        "a changed home should exit 3: {}",
        stderr(&ran)
    );
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("--json prints json");
    assert_eq!(report["changed"], serde_json::Value::Bool(true));
    assert_eq!(
        report["repositoriesMoved"],
        serde_json::json!([format!("rad:{RID}")])
    );
}

/// `diff || backup` runs a nightly backup, so a clean `diff` over an archive that cannot be
/// restored ends all backups.
#[test]
fn diff_and_doctor_notice_an_archive_that_was_cut_short_or_deleted() {
    let fixture = Fixture::create("archive-damaged");
    let archive = full_backup(&fixture);
    let exit = |args: &[&str]| fixture.run(args, &fixture.home()).status.code();
    assert_eq!(exit(&["diff"]), Some(0));

    let whole = std::fs::read(&archive).expect("the archive is readable");
    std::fs::write(&archive, &whole[..whole.len() / 2]).expect("the archive is writable");
    assert_eq!(exit(&["diff"]), Some(3));
    let report = fixture.run(&["doctor", "--json"], &fixture.home());
    assert_eq!(verdict_of(&report, "backup"), "fail");

    std::fs::remove_file(&archive).expect("the archive is removable");
    assert_eq!(exit(&["diff"]), Some(3));

    // An archive folder that cannot be looked into, whoever runs the test
    let folder = archive.parent().expect("it is in a folder");
    std::fs::remove_dir_all(folder).expect("the folder is removable");
    std::fs::write(folder, b"").expect("a file goes in its place");
    assert_eq!(exit(&["diff"]), Some(3));
}

/// The run that loses a repository is the one whose archive must not replace the last good one.
#[test]
#[cfg(unix)]
fn an_incomplete_backup_replaces_no_archive_and_leaves_diff_asking_for_another() {
    let fixture = Fixture::create("incomplete-over-good");
    fixture.stub_rad("private");
    let archive = fixture.path("backups/mine.tar.zst");
    let output = archive.to_string_lossy().into_owned();
    let back_up = || {
        fixture.run(
            &["--plaintext", "--output", &output, "--yes"],
            &fixture.home(),
        )
    };
    assert_success(&back_up(), "a backup of a whole repository");
    let good = std::fs::read(&archive).expect("the archive is readable");

    let objects = fixture.home().join("storage").join(RID).join("objects");
    std::fs::remove_dir_all(&objects).expect("the object directory is removable");
    std::fs::write(&objects, b"not a directory").expect("something else goes in its place");
    // Two nights in a row, because one archive each night fills the disk
    let aside = archive.with_file_name("incomplete-mine.tar.zst");
    for _ in 0..2 {
        let ran = back_up();
        assert_checks_failed(&ran, "a backup that lost a repository");
        assert_eq!(std::fs::read(&archive).ok().as_ref(), Some(&good));
        let archives: Vec<_> = collect(&fixture.path("backups"))
            .into_iter()
            .filter(|path| path.extension().is_some_and(|kind| kind == "zst"))
            .collect();
        assert_eq!(archives.len(), 2, "{archives:?}");
        assert!(archives.contains(&aside), "{archives:?}");
    }
    let ran = fixture.run(&["verify", &aside.to_string_lossy()], &fixture.home());
    assert!(
        stderr(&ran).contains("1 repository is missing from this archive: stub"),
        "{}",
        stderr(&ran)
    );

    let ran = fixture.run(&["diff", "--json"], &fixture.home());
    assert_checks_failed(&ran, "a diff after it");
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("--json prints json");
    assert_eq!(report["changed"], false, "{report}");
    assert_eq!(
        report["privateRepositoriesNotArchived"],
        serde_json::json!([format!("rad:{RID}")])
    );

    // Nothing is lost by replacing an archive that lacks a repository itself
    for path in collect(&fixture.path("backups")) {
        std::fs::remove_file(path).expect("it is removable");
    }
    for _ in 0..2 {
        assert_checks_failed(&back_up(), "a backup with nothing better there");
        assert!(archive.is_file() && !aside.exists());
    }
}

/// An archive in a plain folder where the backup disk belongs is lost with the machine.
#[test]
#[cfg(unix)]
fn a_scheduled_run_writes_nothing_while_its_disk_is_not_mounted() {
    let fixture = Fixture::create("unmounted");
    let disk = fixture.path("disk");
    std::fs::create_dir(&disk).expect("a mount point with no disk");
    let ran = fixture
        .command(&["--yes", "--quiet"], &fixture.home())
        .env("RAD_BACKUP_DIR", disk.join("radicle"))
        .env("RAD_BACKUP_MOUNT", &disk)
        .output()
        .expect("rad-backup runs");
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    assert!(!disk.join("radicle").exists());
}

/// A mistake here shows only when a restore needs the archive that no run could write.
#[test]
#[cfg(unix)]
fn a_schedule_is_refused_when_its_runs_would_fail_and_saves_absolute_paths() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::create("schedule");
    fixture.stub_rad("private");
    let systemctl = fixture.path("bin/systemctl");
    std::fs::write(&systemctl, "#!/bin/sh\n").expect("the stub is writable");
    std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755))
        .expect("the stub is executable");
    let environment = fixture.path("config/rad-backup/env");
    let schedule = |output: &str| {
        let path = std::env::var("PATH").unwrap_or_default();
        fixture
            .command(
                &["schedule", "--passphrase-file", "pass", "--output", output],
                &fixture.home(),
            )
            .env("PATH", format!("{}:{path}", fixture.path("bin").display()))
            .current_dir(fixture.path(""))
            .output()
            .expect("rad-backup runs")
    };

    assert!(!schedule("backups").status.success(), "no passphrase file");
    std::fs::write(fixture.path("pass"), "secret\n").expect("it is writable");
    assert!(!schedule("mine.tar.zst.age").status.success(), "one file");
    assert!(!environment.exists(), "a refusal must install nothing");

    let ran = schedule("backups");
    assert_success(&ran, "a schedule that can work");
    let saved = std::fs::read_to_string(&environment).expect("the settings are saved");
    let value = |name: &str| {
        let line = saved.lines().find_map(|line| line.strip_prefix(name));
        PathBuf::from(line.unwrap_or_default())
    };
    for name in ["RAD_BACKUP_DIR=", "RAD_BACKUP_PASSPHRASE_FILE="] {
        assert!(value(name).is_absolute(), "{name} in {saved}");
    }
}

/// Takes a `--repos private` archive with a stub `rad`, returning its manifest and stderr.
#[cfg(unix)]
fn private_run(name: &str, visibility: &str) -> (serde_json::Value, String) {
    let fixture = Fixture::create(name);
    fixture.stub_rad(visibility);
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--repos",
            "private",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a private-selection archive");
    let said = stderr(&ran).to_string();

    // Without this check the test passes against a `rad` that fails every call
    assert!(!said.contains("STUB-RAD-UNSTUBBED"), "{said}");

    let archive = only_archive(&backups);
    let shown = fixture.run(
        &["show", "--json", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_success(&shown, "showing the archive");
    let manifest: serde_json::Value =
        serde_json::from_slice(&shown.stdout).expect("the report is json");
    assert_eq!(
        manifest["source"]["radVersion"], "rad 1.0.0-stub",
        "the run did not go through the stub at all"
    );
    (manifest, said)
}

#[test]
#[cfg(unix)]
fn a_private_selection_carries_the_repository_rad_calls_private() {
    let (manifest, _said) = private_run("private-yes", "private");

    let repo = &manifest["repos"][0];
    assert_eq!(repo["visibility"], "private", "{manifest}");
    assert_eq!(repo["name"], "stub", "{manifest}");
    assert!(
        !repo["bundle"].is_null(),
        "a private repository was left out of a --repos private archive: {manifest}"
    );
}

#[test]
#[cfg(unix)]
fn a_private_selection_leaves_out_the_repository_rad_calls_public() {
    let (manifest, said) = private_run("private-no", "public");

    let repo = &manifest["repos"][0];
    assert_eq!(repo["visibility"], "public", "{manifest}");
    assert!(
        repo["bundle"].is_null(),
        "a public repository was carried by a --repos private archive: {manifest}"
    );

    // An archive that carries none of the repositories it was taken for says so in the summary
    assert!(
        said.contains("saved: your key, 0 private repositories ("),
        "{said}"
    );
}

#[test]
fn a_state_archive_includes_the_policies_but_not_the_repositories() {
    let fixture = Fixture::create("state-tier");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &["--output", &backups.to_string_lossy(), "--yes"],
        &fixture.home(),
    );
    // Without `rad` the default private selection cannot see which repository is private and
    // carries none. The run still writes the archive, and exits 3 so a timer hears.
    assert_checks_failed(
        &ran,
        "a state backup that could not tell private repositories apart",
    );
    let archive = only_archive(&backups);

    let ran = fixture.run(
        &["show", "--json", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_success(&ran, "showing the archive");
    let manifest: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("--json prints json");

    assert_eq!(manifest["tier"], "state");
    let entries: Vec<String> = manifest["entries"]
        .as_array()
        .expect("entries is an array")
        .iter()
        .map(|entry| entry["path"].as_str().unwrap_or_default().to_string())
        .collect();
    assert!(entries.contains(&"keys/radicle".to_string()), "{entries:?}");
    assert!(
        entries.contains(&"node/policies.db".to_string()),
        "{entries:?}"
    );
    assert!(
        !entries.iter().any(|path| path.ends_with(".bundle")),
        "a state archive carried repository data: {entries:?}"
    );

    // The manifest still describes the repository it carries no bundle for
    let repos = manifest["repos"].as_array().expect("repos is an array");
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["rid"], format!("rad:{RID}"));
    assert!(repos[0]["bundle"].is_null());
}

#[cfg(unix)]
#[test]
fn the_note_beside_an_archive_replaces_a_symlink_at_its_name_and_not_its_target() {
    let fixture = Fixture::create("note-symlink");
    let backups = fixture.path("backups");
    create_private_dir(&backups).expect("the backup directory is creatable");
    let archive = backups.join("named.tar.zst");
    let victim = fixture.path("victim");
    std::fs::write(&victim, b"not the note").expect("the victim is writable");
    std::os::unix::fs::symlink(&victim, backups.join("named.tar.zst.README.txt"))
        .expect("a symlink is creatable");

    let ran = fixture.run(
        &[
            "--tier",
            "identity",
            "--plaintext",
            "--output",
            &archive.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "a backup beside a planted symlink");

    assert_eq!(
        std::fs::read_to_string(&victim).expect("the victim is readable"),
        "not the note"
    );
    let note = backups.join("named.tar.zst.README.txt");
    assert!(
        !std::fs::symlink_metadata(&note)
            .expect("the note is there")
            .is_symlink()
    );
    let written = std::fs::read_to_string(&note).expect("the note is readable");
    assert!(written.contains("named.tar.zst"), "{written}");
}

#[test]
fn restoring_into_an_occupied_home_is_refused_before_anything_is_overwritten() {
    let fixture = Fixture::create("occupied");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--repos",
            "none",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a backup");
    let archive = only_archive(&backups);

    let before = std::fs::read(fixture.home().join("keys/radicle")).expect("the key is readable");
    let ran = fixture.run(
        &["restore", "--yes", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    let after = std::fs::read(fixture.home().join("keys/radicle")).expect("the key is readable");
    assert_eq!(before, after, "a refused restore still touched the key");
}

#[cfg(unix)]
fn listen(socket: &Path) -> std::os::unix::net::UnixListener {
    std::os::unix::net::UnixListener::bind(socket).expect("the socket is bindable")
}

#[cfg(windows)]
fn listen(socket: &Path) -> uds_windows::UnixListener {
    uds_windows::UnixListener::bind(socket).expect("the socket is bindable")
}

/// Two writers in one home split the identity's history, whatever `--force` allows.
#[test]
#[cfg(not(all(not(unix), not(windows))))]
fn a_forced_restore_into_a_home_whose_node_is_running_is_refused() {
    let fixture = Fixture::create("node-is-up");
    let backups = fixture.path("backups");
    let args = ["--tier", "identity", "--output", &backups.to_string_lossy()];
    let ran = fixture.run(&[&args[..], &["--yes"]].concat(), &fixture.home());
    assert_success(&ran, "taking a backup");
    let archive = only_archive(&backups).to_string_lossy().into_owned();

    let node = listen(&fixture.home().join("node/control.sock"));
    let restore = ["restore", "--force", "--yes", "--no-sync", &archive];
    let ran = fixture.run(&restore, &fixture.home());
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    assert!(stderr(&ran).contains("node stop"), "{}", stderr(&ran));

    drop(node);
    let ran = fixture.run(&restore, &fixture.home());
    assert_success(&ran, "the same restore once the node is gone");
}

/// A link at `keys`, `node` or `storage` needs consent before a restore writes through it.
///
/// `--yes` gives that consent, `--force` does not, and a run with nobody to ask refuses.
#[cfg(unix)]
#[test]
fn a_home_whose_directories_point_elsewhere_is_asked_about_and_never_assumed() {
    let fixture = Fixture::create("linked-dirs");
    let backups = fixture.path("backups");

    // The full tier gives an accepted restore a repository to write through the link
    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a backup");
    let archive = only_archive(&backups);
    let named = archive.to_string_lossy().to_string();

    // One link at a time, so a check firing for `keys` proves nothing about the other two
    for name in ["keys", "node", "storage"] {
        let home = fixture.path(&format!("one-{name}"));
        let elsewhere = fixture.path(&format!("one-elsewhere-{name}"));
        std::fs::create_dir_all(&home).expect("the home is creatable");
        std::fs::create_dir_all(&elsewhere).expect("the directory pointed at is creatable");
        std::os::unix::fs::symlink(&elsewhere, home.join(name)).expect("a symlink is creatable");

        // The suite's runs are not interactive, so without `--yes` there is nobody to ask
        let ran = fixture.run(&["restore", &named], &home);
        let said = stderr(&ran);
        assert_eq!(ran.status.code(), Some(4), "{said}");
        assert!(said.contains(&format!("{name} is a symlink")), "{said}");
        assert!(
            said.contains(&elsewhere.display().to_string()),
            "the question has to name where the link leads: {said}"
        );
        assert_eq!(
            std::fs::read_dir(&elsewhere)
                .expect("the directory pointed at is listable")
                .count(),
            0,
            "a restore nobody consented to wrote through the link: {said}"
        );
    }

    // `--force` lets a restore overwrite what is in the home, never write outside it
    let home = fixture.path("forced");
    let elsewhere = fixture.path("forced-elsewhere");
    std::fs::create_dir_all(&home).expect("the home is creatable");
    std::fs::create_dir_all(&elsewhere).expect("the directory pointed at is creatable");
    std::os::unix::fs::symlink(&elsewhere, home.join("storage")).expect("a symlink is creatable");
    let ran = fixture.run(&["restore", "--force", &named], &home);
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));

    // `--yes` lets a user who made the link on purpose restore through it
    let ran = fixture.run(&["restore", "--yes", &named], &home);
    assert_checks_failed(&ran, "restoring through a link the run was told to accept");
    assert!(
        std::fs::read_dir(&elsewhere)
            .expect("the directory pointed at is listable")
            .count()
            > 0,
        "an accepted restore should have written through the link"
    );
}

/// A home without `config.json` cannot start a node, so the words restore has `rad` write one
#[test]
fn rebuilding_from_words_into_an_empty_home_has_rad_write_the_alias() {
    let fixture = Fixture::create("words-alias");
    let home = fixture.path("empty");
    let calls = fixture.path("rad-calls");
    let mut command = fixture.command(&["restore", "--words", "--yes", "--alias", "kept"], &home);
    command.env("RAD", write_recording_rad(&fixture.path("bin"), &calls));
    let ran = run_piping(command, WORDS);
    assert_success(&ran, "rebuilding from words into an empty home");
    assert_eq!(
        std::fs::read_to_string(&calls)
            .unwrap_or_default()
            .lines()
            .last(),
        Some("config init --alias kept"),
        "{}",
        stderr(&ran)
    );
}

/// `--words` writes into `keys` without an archive, so it skips the archive restore's checks.
#[cfg(unix)]
#[test]
fn rebuilding_from_words_asks_about_a_linked_keys_directory_before_writing_a_key() {
    let fixture = Fixture::create("words-linked-dir");
    let home = fixture.path("linked");
    let elsewhere = fixture.path("keys-elsewhere");
    std::fs::create_dir_all(&home).expect("the home is creatable");
    std::fs::create_dir_all(&elsewhere).expect("the directory pointed at is creatable");
    std::os::unix::fs::symlink(&elsewhere, home.join("keys")).expect("a symlink is creatable");

    let ran = run_piping(
        fixture.command(&["restore", "--words", "--alias", "fixture"], &home),
        WORDS,
    );
    let said = stderr(&ran);
    assert_eq!(ran.status.code(), Some(4), "{said}");
    // The link is named, so the refusal is the link question and not a later one
    assert!(
        said.contains(&home.join("keys").display().to_string()),
        "{said}"
    );
    assert_eq!(
        std::fs::read_dir(&elsewhere)
            .expect("the directory pointed at is listable")
            .count(),
        0,
        "a key was written through the link: {said}"
    );
}

/// A link at the repository's own name inside a real `storage`, which the check over the
/// home's three directories cannot see.
#[cfg(unix)]
#[test]
fn a_repository_whose_directory_points_out_of_storage_is_dropped_and_not_restored() {
    let fixture = Fixture::create("linked-repo");
    let backups = fixture.path("backups");

    // The default tier carries no repositories
    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a backup");
    let archive = only_archive(&backups);

    let home = fixture.path("linked-storage");
    let elsewhere = fixture.path("repo-elsewhere");
    std::fs::create_dir_all(home.join("storage")).expect("storage is creatable");
    std::fs::create_dir_all(&elsewhere).expect("the directory pointed at is creatable");
    std::os::unix::fs::symlink(&elsewhere, home.join("storage").join(RID))
        .expect("a symlink is creatable");

    // The link makes `storage` occupied, so `--force` is needed to reach the repository
    let ran = fixture.run(
        &["restore", "--force", "--yes", &archive.to_string_lossy()],
        &home,
    );
    let said = stderr(&ran);
    assert!(said.contains("is a symlink"), "{said}");
    assert_eq!(ran.status.code(), Some(3), "{said}");
    assert_eq!(
        std::fs::read_dir(&elsewhere)
            .expect("the directory pointed at is listable")
            .count(),
        0,
        "the repository was restored through the link: {said}"
    );
}

/// A restore fetches every bundle with `--force`, rewinding every stored ref, so stored
/// repositories make a home occupied even with no key.
#[test]
fn a_home_with_repositories_and_no_key_is_still_occupied() {
    let fixture = Fixture::create("keyless-occupied");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--repos",
            "none",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a backup");
    let archive = only_archive(&backups);

    // `move` leaves no key and every repository still there
    std::fs::remove_file(fixture.home().join("keys/radicle")).expect("the key is removable");
    let repositories = files_under(&fixture.home().join("storage"));
    assert!(!repositories.is_empty(), "the fixture has repositories");

    let ran = fixture.run(
        &["restore", "--yes", &archive.to_string_lossy()],
        &fixture.home(),
    );
    let said = stderr(&ran);
    assert_eq!(ran.status.code(), Some(4), "{said}");
    assert!(said.contains("stored repositories"), "{said}");
    assert_eq!(
        files_under(&fixture.home().join("storage")),
        repositories,
        "a refused restore still touched storage"
    );
}

/// The file names leak, such as every DID this machine keeps a record for.
#[cfg(unix)]
#[test]
fn a_directory_this_tool_makes_is_owner_only_and_not_only_the_files_in_it() {
    let fixture = Fixture::create("owner-only-dirs");
    assert_eq!(mode(&fixture.home()) & 0o777, 0o700, "the home itself");
    assert_eq!(
        mode(&fixture.home().join("keys")) & 0o777,
        0o700,
        "the keys directory a recovery sheet rebuilt"
    );

    let backups = fixture.path("backups");
    let ran = fixture.run(
        &[
            "--tier",
            "identity",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking an archive, which writes the state record");
    assert_eq!(
        mode(&fixture.path("state/rad-backup")) & 0o777,
        0o700,
        "the state directory: {}",
        stderr(&ran)
    );
}

/// The homes this tool and the shipped script restored from one archive, with their stderr.
#[cfg(unix)]
struct BothWays {
    by_tool: PathBuf,
    tool_said: String,
    by_script: PathBuf,
    script_said: String,
}

#[cfg(unix)]
impl BothWays {
    /// The settings git reads from the restored repository's config.
    ///
    /// Fails on a config git refuses to read, which a text assertion would pass over.
    fn settings(&self, home: &Path) -> String {
        let repo = home.join(format!("storage/{RID}"));
        // `--local` keeps the global git config of whoever runs the suite out of the answer
        let ran = hermetic_from_env("git")
            .args([
                "--git-dir",
                &repo.to_string_lossy(),
                "config",
                "--local",
                "--list",
            ])
            .output()
            .expect("git runs");
        assert_success(&ran, "reading the restored repository's config");
        stdout(&ran)
    }

    fn is_bare(&self, home: &Path) -> bool {
        let repo = home.join(format!("storage/{RID}"));
        let ran = hermetic_from_env("git")
            .args([
                "--git-dir",
                &repo.to_string_lossy(),
                "rev-parse",
                "--is-bare-repository",
            ])
            .output()
            .expect("git runs");
        assert_success(&ran, "opening the restored repository");
        stdout(&ran).trim() == "true"
    }
}

#[cfg(unix)]
fn restore_with_planted_config(fixture: &Fixture, planted: &str) -> BothWays {
    let backups = fixture.path("backups");
    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full archive");

    // A hostile archive carries a matching size and digest, so the manifest is rewritten too
    let archive = repack_with(fixture, &only_archive(&backups), |extracted| {
        let entry = format!("repos/{RID}.config");
        std::fs::write(extracted.join(&entry), planted).expect("the planted config is writable");
        rewrite_manifest_entry(extracted, &entry, planted.as_bytes());
    });

    let by_tool = fixture.path("by-tool");
    let ran = fixture.run(&["restore", "--yes", &archive.to_string_lossy()], &by_tool);
    let tool_said = stderr(&ran);

    let extracted = fixture.path("manual");
    std::fs::create_dir_all(&extracted).expect("the extraction directory is creatable");
    let bytes = std::fs::read(&archive).expect("the archive is readable");
    let mut tarball = Vec::new();
    zstd::stream::copy_decode(bytes.as_slice(), &mut tarball).expect("the archive decompresses");
    std::fs::write(extracted.join("archive.tar"), &tarball).expect("the tarball is writable");
    let ran = Command::new("tar")
        .args(["-xf", "archive.tar"])
        .current_dir(&extracted)
        .output()
        .expect("tar runs");
    assert_success(&ran, "extracting the archive");

    let by_script = fixture.path("by-script");
    let ran = hermetic_from_env("sh")
        .args(["restore.sh", &by_script.to_string_lossy()])
        .current_dir(&extracted)
        .env("HOME", fixture.path("fake-home"))
        .output()
        .expect("the restore script runs");
    assert_success(&ran, "restoring with the shipped script");
    let script_said = stderr(&ran);

    BothWays {
        by_tool,
        tool_said,
        by_script,
        script_said,
    }
}

/// git runs the value of `core.pager`, `core.fsmonitor` and an `ext::` remote URL on ordinary
/// operations, so neither reader may restore them.
#[cfg(unix)]
#[test]
fn a_repository_config_from_an_archive_cannot_carry_a_command_into_storage() {
    let fixture = Fixture::create("hostile-config");
    // `[user] name` is allowed and only the archive can supply it, so its arrival proves the
    // reader read the config
    let both = restore_with_planted_config(
        &fixture,
        "[core]\n\tbare = true\n\tpager = /tmp/rad-backup-pwn\n\
         \tfsmonitor = /tmp/rad-backup-pwn\n\
         [remote \"rad\"]\n\turl = ext::sh -c /tmp/rad-backup-pwn\n\
         [user]\n\tname = carried-from-the-archive\n",
    );

    for home in [&both.by_tool, &both.by_script] {
        let settings = both.settings(home);
        for gone in ["pager", "fsmonitor", "ext::", "rad-backup-pwn"] {
            assert!(
                !settings.contains(gone),
                "{gone} reached {}: {settings}",
                home.display()
            );
        }
        assert!(
            settings.contains("carried-from-the-archive"),
            "nothing was carried out of the config, so this proves nothing: {settings}"
        );
        assert!(both.is_bare(home), "{} is not bare", home.display());
    }
    // Both readers name each dropped setting
    for said in [&both.tool_said, &both.script_said] {
        assert!(said.contains("core.pager"), "{said}");
        assert!(said.contains("remote.rad.url"), "{said}");
    }
}

/// Every archive carries these settings, and a warning per repository would bury the one
/// about `core.pager`.
#[cfg(unix)]
#[test]
fn what_git_decides_for_itself_is_left_out_of_an_archive_without_a_warning() {
    let fixture = Fixture::create("quiet-config");
    let both = restore_with_planted_config(
        &fixture,
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = true\n\
         [user]\n\tname = carried-from-the-archive\n",
    );
    for said in [&both.tool_said, &both.script_said] {
        assert!(
            !said.contains("left out"),
            "an ordinary archive warned about the settings every archive carries: {said}"
        );
    }
    assert!(
        both.settings(&both.by_tool)
            .contains("carried-from-the-archive"),
        "the quiet path did not carry the name either, so this proves nothing"
    );
}

/// One unbalanced quote makes git refuse a whole config file, which would break every later
/// git command in that repository.
#[cfg(unix)]
#[test]
fn a_repository_config_the_archive_mangled_still_leaves_a_repository_that_opens() {
    let fixture = Fixture::create("mangled-config");
    let both =
        restore_with_planted_config(&fixture, "[core]\n\tbare = true\n[user]\n\tname = \"oops\n");
    for said in [&both.tool_said, &both.script_said] {
        assert!(
            said.contains("could not be read"),
            "a config git would not parse has to be said out loud: {said}"
        );
    }
    for home in [&both.by_tool, &both.by_script] {
        assert!(
            both.is_bare(home),
            "{} did not come back as a bare repository",
            home.display()
        );
    }
}

/// A key with no value reads as true in git, and written back it would become a name set to
/// the empty string.
#[cfg(unix)]
#[test]
fn a_config_value_that_reads_as_a_flag_is_a_value_and_a_valueless_key_is_neither() {
    let fixture = Fixture::create("aimed-config");
    let both = restore_with_planted_config(
        &fixture,
        "[core]\n\tbare = true\n[user]\n\temail = --unset\n\tname\n",
    );
    for home in [&both.by_tool, &both.by_script] {
        let settings = both.settings(home);
        assert!(
            settings.contains("user.email=--unset"),
            "a value that reads as a flag was not taken as a value: {settings}"
        );
        assert!(
            !settings.contains("user.name="),
            "a key with no value came back as a name set to nothing: {settings}"
        );
        assert!(both.is_bare(home), "{} is not bare", home.display());
    }
}

/// A directory at the note's name makes reading and writing the note fail after the rename.
#[test]
fn a_move_whose_note_cannot_be_written_still_says_where_the_key_went() {
    let fixture = Fixture::create("move-note");
    std::fs::create_dir(fixture.home().join("keys/RETIRED.txt"))
        .expect("the note's name is occupiable");

    let archive = fixture.path("moved.tar.zst");
    let ran = fixture.run(
        &["move", "--yes", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_success(&ran, "moving the identity");

    let said = stderr(&ran);
    let retired = fixture.home().join("keys/radicle.retired");
    assert!(
        retired.is_file(),
        "the key must be retired whatever the note did: {said}"
    );
    assert!(
        said.contains("radicle.retired"),
        "the run must say where the key went: {said}"
    );
    // Windows prints `keys/RETIRED.txt` with its slash unconverted, so this joins per part
    let note = fixture.home().join("keys").join("RETIRED.txt");
    assert!(
        said.contains(&format!("could not read {}", note.display())),
        "a note that could not be read must be said out loud: {said}"
    );
}

/// The scrypt work factor an age passphrase archive asks for, read from its header.
fn work_factor(archive: &Path) -> u8 {
    let bytes = std::fs::read(archive).expect("the archive is readable");
    let header = String::from_utf8_lossy(&bytes[..bytes.len().min(512)]).into_owned();
    let stanza = header
        .lines()
        .find(|line| line.starts_with("-> scrypt "))
        .unwrap_or_else(|| panic!("no scrypt stanza in {}", archive.display()));
    stanza
        .rsplit(' ')
        .next()
        .and_then(|factor| factor.parse().ok())
        .expect("the stanza ends in its work factor")
}

fn kept_move_code(home: &Path) -> serde_json::Value {
    let text =
        std::fs::read_to_string(home.join("keys/move-code.json")).expect("the move kept its code");
    serde_json::from_str(&text).expect("the kept code is JSON")
}

/// The node id the fixture identity's DID carries.
fn fixture_nid() -> &'static str {
    DID.trim_start_matches("did:key:")
}

#[test]
fn a_code_move_seals_at_factor_8_and_restores_from_its_code_typed_loosely() {
    let fixture = Fixture::create("move-code");
    let key = std::fs::read(fixture.home().join("keys/radicle")).expect("the key is readable");
    let archive = fixture.path("moved.tar.zst.age");
    let ran = fixture.run(
        &["move", "--code", "--yes", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_success(&ran, "moving the identity with a code");

    assert_eq!(
        work_factor(&archive),
        8,
        "a code archive is marked by factor 8"
    );
    assert!(
        !fixture.home().join("keys/radicle").exists(),
        "{}",
        stderr(&ran)
    );
    let code = stdout(&ran).trim().to_string();
    let kept = kept_move_code(&fixture.home());
    assert_eq!(
        kept["code"],
        code.as_str(),
        "the kept code is the one shown"
    );
    assert_eq!(kept["nid"], fixture_nid());

    let loose = code.to_lowercase().replace('-', " ");
    let restored = fixture.path("restored");
    let ran = fixture
        .command(&["restore", "--yes", &archive.to_string_lossy()], &restored)
        .env("RAD_BACKUP_PASSPHRASE", &loose)
        .output()
        .expect("rad-backup runs");
    assert_checks_failed(&ran, "restoring with the code typed loosely");
    let after = std::fs::read(restored.join("keys/radicle")).expect("the key came back");
    assert_eq!(key, after, "the restored key is not the moved one");
}

/// `move-code` shows a code only while the key that move retired is gone from `keys/radicle`.
#[test]
fn move_code_refuses_while_the_moved_key_could_be_back_and_a_plain_move_clears_it() {
    let fixture = Fixture::create("move-code-show");
    let archive = fixture.path("moved.tar.zst.age");
    let ran = fixture.run(
        &["move", "--code", "--yes", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_success(&ran, "moving the identity with a code");
    let code = stdout(&ran).trim().to_string();
    let keys = fixture.home().join("keys");

    // The last valid BIP39 phrase of 24 words, an identity that is not the fixture's
    let stranger = fixture.path("stranger");
    std::fs::create_dir(&stranger).expect("the stranger's home is creatable");
    // A config already there keeps the words restore from asking for an alias
    std::fs::write(
        stranger.join("config.json"),
        r#"{"node":{"alias":"stranger"}}"#,
    )
    .expect("the stranger's config is writable");
    let ran = run_piping(
        fixture.command(&["restore", "--words", "--yes"], &stranger),
        &format!("{} vote", ["zoo"; 23].join(" ")),
    );
    assert_success(&ran, "making another identity");
    std::fs::copy(stranger.join("keys/radicle"), keys.join("radicle"))
        .expect("the other key is copyable");
    let ran = fixture.run(&["move-code"], &fixture.home());
    assert_success(&ran, "showing the code beside another identity's key");
    assert_eq!(stdout(&ran).trim(), code);

    std::fs::write(keys.join("radicle"), b"not a key").expect("the key's name is writable");
    let ran = fixture.run(&["move-code"], &fixture.home());
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    assert!(
        stderr(&ran).contains("could not be read"),
        "{}",
        stderr(&ran)
    );

    // A user putting the key back manually may copy only the secret file
    let public = std::fs::read(keys.join("radicle.pub")).expect("the public key is readable");
    std::fs::remove_file(keys.join("radicle.pub")).expect("the public key is removable");
    std::fs::copy(keys.join("radicle.retired"), keys.join("radicle"))
        .expect("the retired key is copyable");
    let ran = fixture.run(&["move-code"], &fixture.home());
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    assert!(
        stderr(&ran).contains("did not finish or was undone"),
        "{}",
        stderr(&ran)
    );
    assert!(stdout(&ran).is_empty(), "a refusal shows no code");

    std::fs::write(keys.join("radicle.pub"), public).expect("the public key is writable");
    let plain = fixture.path("plain.tar.zst.age");
    let ran = fixture.run(
        &["move", "--yes", &plain.to_string_lossy()],
        &fixture.home(),
    );
    assert_success(&ran, "moving the identity again without a code");
    assert_eq!(work_factor(&plain), 18, "a plain move pins its work factor");
    assert!(
        !keys.join("move-code.json").exists(),
        "the code of the earlier archive must not outlive a later move"
    );
}

/// Nothing the user could take for a finished move is left when it stops before the retire.
#[test]
fn a_move_that_stops_before_the_retire_leaves_no_archive_and_no_code() {
    let fixture = Fixture::create("move-stop");
    let keys = fixture.home().join("keys");
    let archive = fixture.path("moved.tar.zst.age");
    let assert_untouched = |ran: &Output, what: &str| {
        assert_eq!(ran.status.code(), Some(4), "{what}: {}", stderr(ran));
        assert!(keys.join("radicle").is_file(), "{what} retired the key");
        assert!(
            !archive.exists(),
            "{what} left its archive: {}",
            stderr(ran)
        );
        assert!(stdout(ran).is_empty(), "{what} showed a code");
    };

    // A move that stops deletes what it wrote, which must never be an older archive
    let older = fixture.path("older.tar.zst.age");
    std::fs::write(&older, b"an older archive").expect("the older archive is writable");
    let ran = fixture.run(
        &["move", "--code", &older.to_string_lossy()],
        &fixture.home(),
    );
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    assert_eq!(
        std::fs::read(&older).ok().as_deref(),
        Some(&b"an older archive"[..]),
        "a move over an existing file lost it: {}",
        stderr(&ran)
    );

    // Without a terminal and without --yes, the retire question is answered no
    let ran = fixture.run(
        &["move", "--code", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_untouched(&ran, "a declined move");
    assert!(
        !keys.join("move-code.json").exists(),
        "a declined move kept a code"
    );

    // Neither move can put its code here, or read or clear what is there
    std::fs::create_dir(keys.join("move-code.json")).expect("the code's name is occupiable");
    let ran = fixture.run(
        &["move", "--code", "--yes", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_untouched(&ran, "a move whose code could not be kept");
    assert!(
        stderr(&ran).contains("could not keep the code"),
        "{}",
        stderr(&ran)
    );

    // A kept code this move can neither read nor clear could later show for the wrong archive
    let ran = fixture.run(
        &["move", "--yes", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_untouched(&ran, "a move that could not clear an older code");
    assert!(stderr(&ran).contains("could not clear"), "{}", stderr(&ran));
    std::fs::remove_dir(keys.join("move-code.json")).expect("the directory is removable");

    let other = r#"{"version":1,"code":"AAAAA-AAAAY-AAAAW-AAAAU-AAAAS-AAAAQ-AAAAO","archive":"/elsewhere","nid":"z6MkOther","writtenAt":"2026-12-01T00:00:00Z","retiredKey":true}"#;
    std::fs::write(keys.join("move-code.json"), other).expect("the code's name is writable");
    let ran = fixture.run(
        &["move", "--yes", &archive.to_string_lossy()],
        &fixture.home(),
    );
    assert_success(&ran, "moving beside another identity's code");
    assert_eq!(
        std::fs::read_to_string(keys.join("move-code.json")).expect("the other code is kept"),
        other
    );
}

#[test]
fn restoring_over_another_identity_keeps_the_key_it_displaces() {
    let fixture = Fixture::create("displaced");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "identity",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking an identity archive");
    let archive = only_archive(&backups);

    let occupied = fixture.path("occupied");
    std::fs::create_dir_all(occupied.join("keys")).expect("the home is creatable");
    let stranger = b"a key belonging to another identity";
    std::fs::write(occupied.join("keys/radicle"), stranger).expect("the key is writable");
    std::fs::write(
        occupied.join("keys/radicle.pub"),
        b"ssh-ed25519 AAAA stranger",
    )
    .expect("the public half is writable");

    let ran = fixture.run(
        &["restore", "--force", "--yes", &archive.to_string_lossy()],
        &occupied,
    );
    assert_success(&ran, "restoring over another identity");

    let retired = occupied.join("keys/radicle.retired");
    assert!(
        retired.is_file(),
        "the displaced key must be kept: {}",
        stderr(&ran)
    );
    assert_eq!(
        std::fs::read(&retired).expect("the retired key is readable"),
        stranger,
        "the retired file is not the key that was displaced"
    );
    // `with_extension` on `radicle.retired` gives `radicle.pub`, which renames the public
    // half onto itself and lets the restore overwrite it
    let retired_public = occupied.join("keys/radicle.retired.pub");
    assert_eq!(
        std::fs::read(&retired_public).expect("the retired public half is readable"),
        b"ssh-ed25519 AAAA stranger",
        "the retired public half is not the one that was displaced"
    );
    let note =
        std::fs::read_to_string(occupied.join("keys/DISPLACED.txt")).expect("the note is readable");
    assert!(note.contains("radicle.retired.pub"), "{note}");
    assert!(!note.contains("It still works"), "{note}");

    // The restore succeeded, so the exit above is no refusal reported as success
    assert_eq!(
        std::fs::read(occupied.join("keys/radicle")).expect("the restored key is readable"),
        std::fs::read(fixture.home().join("keys/radicle")).expect("the archived key is readable")
    );
    assert_eq!(
        std::fs::read(occupied.join("keys/radicle.pub")).expect("the restored half is readable"),
        std::fs::read(fixture.home().join("keys/radicle.pub")).expect("the archived half reads")
    );
}

/// Restores an identity archive over a home of the same identity whose private key file holds
/// `here`, and returns the run and the home.
#[cfg(unix)]
fn restore_over_the_key(fixture: &Fixture, here: &[u8], extra: &[&str]) -> (Output, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;

    let backups = fixture.path("backups");
    let output = backups.to_string_lossy().into_owned();
    let ran = fixture.run(
        &["--tier", "identity", "--output", &output, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "taking an identity archive");
    let home = fixture.path("changed");
    std::fs::create_dir_all(home.join("keys")).expect("the home is creatable");
    std::fs::write(home.join("keys/radicle"), here).expect("the key is writable");
    let mode = std::fs::Permissions::from_mode(0o644);
    std::fs::set_permissions(home.join("keys/radicle"), mode).expect("it is ours");
    std::fs::copy(
        fixture.home().join("keys/radicle.pub"),
        home.join("keys/radicle.pub"),
    )
    .expect("the public half is copyable");
    let archive = only_archive(&backups).to_string_lossy().into_owned();
    let args = [&["restore", "--force", &archive], extra].concat();
    (fixture.run(&args, &home), home)
}

/// The key file of the identity `seed` makes, under `passphrase`.
#[cfg(unix)]
fn key_file(seed: u8, passphrase: Option<&str>) -> Vec<u8> {
    let passphrase = passphrase.map(|given| zeroize::Zeroizing::new(given.to_string()));
    let seed = zeroize::Zeroizing::new([seed; 32]);
    radicle_backup::key::openssh_from_seed(&seed, passphrase.as_ref())
        .expect("it encodes")
        .as_bytes()
        .to_vec()
}

#[test]
#[cfg(unix)]
fn a_forced_restore_leaves_a_key_whose_passphrase_changed_as_it_is() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::create("key-changed");
    let mine = key_file(0, Some("a newer passphrase"));
    let (ran, home) = restore_over_the_key(&fixture, &mine, &["--quiet"]);
    assert_success(&ran, "restoring over the same identity");
    let left = std::fs::read(home.join("keys/radicle")).expect("the key is readable");
    assert!(left == mine, "the key was replaced: {}", stderr(&ran));
    let kept = std::fs::metadata(home.join("keys/radicle")).expect("it is there");
    assert_eq!(kept.permissions().mode() & 0o777, 0o600);
    assert!(!home.join("keys/radicle.retired").exists());
    let said = stderr(&ran);
    assert!(said.contains("kept the key already in this home"), "{said}");
    assert!(said.contains("restore again with --force"), "{said}");
}

#[test]
#[cfg(unix)]
fn a_forced_restore_leaves_the_key_as_it_is_when_the_archives_has_no_passphrase() {
    let fixture = Fixture::create("key-in-the-clear");
    let mine = key_file(0, Some("a newer passphrase"));
    fixture.unlock_key();
    let (ran, home) = restore_over_the_key(&fixture, &mine, &[]);
    assert_success(&ran, "restoring over the same identity");
    let left = std::fs::read(home.join("keys/radicle")).expect("the key is readable");
    assert!(left == mine, "the key was replaced: {}", stderr(&ran));
}

/// The public key file names the archive's identity, and the private key is another one.
#[test]
#[cfg(unix)]
fn a_private_key_beside_the_public_half_of_another_is_kept_when_a_restore_replaces_it() {
    let fixture = Fixture::create("key-mismatched");
    let stranger = key_file(7, None);
    let (ran, home) = restore_over_the_key(&fixture, &stranger, &["--yes"]);
    assert_success(&ran, "restoring over a mismatched pair");
    let retired = std::fs::read(home.join("keys/radicle.retired")).unwrap_or_default();
    assert!(retired == stranger, "the key is gone: {}", stderr(&ran));
    let note = std::fs::read_to_string(home.join("keys/DISPLACED.txt")).expect("there is a note");
    // The public half beside it was the archive's, so the note must not call it this key's
    assert!(!note.contains("radicle.retired.pub"), "{note}");
    assert!(!home.join("keys/radicle.retired.pub").exists());
    let archived = std::fs::read(fixture.home().join("keys/radicle")).expect("it is readable");
    let installed = || std::fs::read(home.join("keys/radicle")).unwrap_or_default();
    assert!(installed() == archived, "{}", stderr(&ran));

    // A note that cannot be written must not leave the home without a key
    let note = home.join("keys/DISPLACED.txt");
    std::fs::remove_file(&note).expect("the note is removable");
    std::fs::create_dir(&note).expect("its name is occupiable");
    std::fs::write(home.join("keys/radicle"), &stranger).expect("the key is writable");
    let archive = only_archive(&fixture.path("backups"));
    let archive = archive.to_string_lossy();
    let ran = fixture.run(&["restore", "--force", "--yes", "--quiet", &archive], &home);
    assert_success(&ran, "restoring with no way to write the note");
    assert!(installed() == archived, "{}", stderr(&ran));
    let said = stderr(&ran);
    assert!(said.contains("radicle.retired.2"), "{said}");
    assert!(said.contains("DISPLACED.txt"), "{said}");
}

/// Nobody can answer, so the question refuses. Settings copied aside before it would say that
/// others took their place.
#[test]
#[cfg(unix)]
#[cfg(target_os = "linux")]
fn a_restore_asks_about_another_key_before_it_touches_the_settings() {
    let fixture = Fixture::create("key-question-first");
    let archive = full_backup(&fixture);
    let home = fixture.path("occupied");
    std::fs::create_dir_all(home.join("keys")).expect("the home is creatable");
    std::fs::write(home.join("keys/radicle"), key_file(7, None)).expect("the key is writable");
    std::fs::write(home.join("config.json"), "{}").expect("the config is writable");
    let asked = fixture.command(
        &[
            "restore",
            "--force",
            "--no-sync",
            &archive.to_string_lossy(),
        ],
        &home,
    );
    let ran = without_a_terminal(&asked).output().expect("setsid runs");
    assert_eq!(ran.status.code(), Some(4), "{}", stderr(&ran));
    assert!(!home.join("kept-by-restore").exists(), "{}", stderr(&ran));
    assert_eq!(
        std::fs::read(home.join("keys/radicle")).expect("the key is readable"),
        key_file(7, None)
    );
}

/// `RAD_PASSPHRASE` opens the archive's key and not the home's own.
#[test]
#[cfg(unix)]
fn a_kept_key_whose_passphrase_is_not_known_says_so_when_the_lists_cannot_be_rebuilt() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::create("key-kept-lists");
    let archive = full_backup(&fixture);
    let home = fixture.path("changed");
    std::fs::create_dir_all(home.join("keys")).expect("the home is creatable");
    let mine = key_file(0, Some("a newer passphrase"));
    std::fs::write(home.join("keys/radicle"), mine).expect("the key is writable");
    let rad = fixture.path("bin/rad");
    std::fs::create_dir_all(fixture.path("bin")).expect("it is creatable");
    let script = "#!/bin/sh\n[ \"$2\" != cache ] || { echo 'wrong passphrase' >&2; exit 1; }\n";
    std::fs::write(&rad, script).expect("the stub is writable");
    std::fs::set_permissions(&rad, std::fs::Permissions::from_mode(0o755)).expect("it is ours");
    let ran = fixture.run(
        &[
            "restore",
            "--force",
            "--no-sync",
            &archive.to_string_lossy(),
        ],
        &home,
    );
    let said = stderr(&ran);
    assert!(
        said.contains("RAD_PASSPHRASE does not open the key in this home"),
        "{said}"
    );
    assert!(!said.contains("rad auth"), "{said}");
    let (_, advice) = said
        .split_once("RAD_PASSPHRASE does not open")
        .expect(&said);
    assert!(advice.contains("restore again with --force"), "{said}");
}

/// The disk the key is on may only be detached, so the link is no free place for another key.
#[test]
#[cfg(unix)]
fn a_restore_leaves_a_key_link_whose_target_is_missing_and_refuses() {
    let fixture = Fixture::create("key-link");
    let archive = full_backup(&fixture).to_string_lossy().into_owned();
    let home = fixture.path("linked");
    let (link, target) = (home.join("keys/radicle"), fixture.path("detached/radicle"));
    std::fs::create_dir_all(home.join("keys")).expect("the home is creatable");
    std::os::unix::fs::symlink(&target, &link).expect("the link is creatable");
    for args in [
        &["restore", "--no-sync", &archive][..],
        &["restore", "--no-sync", "--force", "--yes", &archive],
        &["restore", "--words"],
    ] {
        let ran = fixture.run(args, &home);
        let said = stderr(&ran);
        assert_eq!(ran.status.code(), Some(4), "{args:?}: {said}");
        assert!(said.contains(&target.display().to_string()), "{said}");
        assert_eq!(std::fs::read_link(&link).expect("it is a link"), target);
    }
}

/// A backup is no check, and a home with no record can be a restored one.
#[test]
fn doctor_still_asks_for_the_check_of_a_restore_after_a_backup_or_with_no_record() {
    let fixture = Fixture::create("doctor-after-backup");
    let archive = full_backup(&fixture);
    let home = fixture.path("restored");
    let ran = fixture.run(&["restore", "--no-sync", &archive.to_string_lossy()], &home);
    assert_checks_failed(&ran, "a restore that compared nothing");
    let output = fixture.path("later").to_string_lossy().into_owned();
    let ran = fixture.run(&["--tier", "identity", "--output", &output, "--yes"], &home);
    assert_success(&ran, "taking a backup of the restored home");

    let asks_first = || {
        let ran = fixture.run(&["doctor", "--json"], &home);
        let report: serde_json::Value =
            serde_json::from_str(&stdout(&ran)).expect("the doctor report is json");
        let checks = report["checks"].as_array().expect("it lists checks");
        let starts: Vec<&str> = (checks.iter())
            .filter_map(|check| check["remedy"].as_str())
            .filter(|remedy| remedy.contains("node start"))
            .collect();
        assert!(!starts.is_empty(), "{report}");
        for remedy in starts {
            let (before, _) = remedy.split_once("node start").expect("it has it");
            assert!(before.contains("check the restore asked for"), "{remedy}");
        }
    };
    asks_first();
    std::fs::remove_dir_all(fixture.path("state")).expect("the record is removable");
    asks_first();
}

/// Every tier's manifest summarises the policies, and only tiers above `identity` carry them.
#[test]
fn a_home_restored_without_policies_reports_no_drift_over_the_ones_it_never_got() {
    let fixture = Fixture::create("identity-tier-drift");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "identity",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking an identity-tier backup");
    let archive = only_archive(&backups);

    // The fixture seeds and follows, so a record that took the summary would show as drift
    let restored = fixture.path("restored");
    let ran = fixture.run(&["restore", "--yes", &archive.to_string_lossy()], &restored);
    assert_success(&ran, "restoring an identity-tier archive");

    let ran = fixture.run(&["diff"], &restored);
    assert_success(
        &ran,
        "diffing a home restored from an identity-tier archive",
    );
}

#[test]
fn a_restored_home_knows_which_archive_it_came_from_and_reports_no_drift() {
    let fixture = Fixture::create("restored-state");
    let backups = fixture.path("backups");

    // A `state` archive describes the repository without carrying it
    let ran = fixture.run(
        &[
            "--repos",
            "none",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a state backup");
    let archive = only_archive(&backups);

    let restored = fixture.path("restored");
    let ran = fixture.run(&["restore", "--yes", &archive.to_string_lossy()], &restored);
    assert_success(&ran, "restoring the archive");

    let ran = fixture.run(&["diff", "--json"], &restored);
    assert_success(&ran, "diffing a freshly restored home");
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("--json prints json");
    // A restore records which policies it put back, so the next diff compares them by id
    assert!(report["policies"].is_object(), "{report}");

    // The topic prints whatever the verdict is, so the detail and the archive's file name
    // carry the assertion
    let ran = fixture.run(&["doctor"], &restored);
    let said = stderr(&ran);
    let name = archive
        .file_name()
        .expect("the archive has a name")
        .to_string_lossy();
    assert!(
        said.contains("was taken") && said.contains(name.as_ref()),
        "a restored home should name the archive it came from: {said}"
    );
}

#[test]
fn with_no_archive_named_a_command_acts_on_the_newest_one_and_says_which() {
    let fixture = Fixture::create("newest");
    let backups = fixture.path("backups");
    let dir = backups.to_string_lossy().into_owned();

    let ran = fixture.run(
        &["--repos", "none", "--output", &dir, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "taking the first archive");
    backdate(&only_archive(&backups), "20200101T000000Z");
    fixture.advance();
    let ran = fixture.run(
        &["--repos", "none", "--output", &dir, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "taking the second archive");

    let mut archives: Vec<PathBuf> = std::fs::read_dir(&backups)
        .expect("the backup directory is readable")
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.to_string_lossy().ends_with(".age"))
        .collect();
    archives.sort();
    assert_eq!(archives.len(), 2, "two archives should exist");
    let newest = archives[1].to_string_lossy().into_owned();

    // RAD_BACKUP_DIR tells a command with no argument where to look
    let ran = fixture
        .command(&["show", "--json"], &fixture.home())
        .env("RAD_BACKUP_DIR", &dir)
        .output()
        .expect("rad-backup runs");
    assert_success(&ran, "showing the newest archive");
    assert!(
        stderr(&ran).contains(&newest),
        "the archive it chose must be named on stderr: {}",
        stderr(&ran)
    );
    let shown = stdout(&ran);

    let named = |archive: &Path| {
        stdout(&fixture.run(
            &["show", "--json", &archive.to_string_lossy()],
            &fixture.home(),
        ))
    };
    assert_eq!(
        shown,
        named(&archives[1]),
        "the newest archive was not the one shown"
    );
    assert_ne!(
        shown,
        named(&archives[0]),
        "the two archives cannot be told apart"
    );
}

#[test]
fn prune_deletes_older_archives_of_this_identity_and_nothing_else() {
    let fixture = Fixture::create("prune");
    let backups = fixture.path("backups");
    let dir = backups.to_string_lossy().into_owned();

    let ran = fixture.run(
        &["--repos", "none", "--output", &dir, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "taking the older archive");
    backdate(&only_archive(&backups), "20200102T000000Z");
    let ran = fixture.run(
        &["--repos", "none", "--output", &dir, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "taking the newer archive");
    let newer = files_under(&backups)
        .into_iter()
        .filter_map(|path| Some(path.file_name()?.to_string_lossy().into_owned()))
        .find(|name| name.ends_with(".age") && !name.contains("20200102T000000Z"))
        .expect("the newer archive is there");
    let bystander = backups.join("holiday-photos.tar.zst");
    let other = backups.join("someone-z6MkvAFBkdph-20200101T000000Z.tar.zst.age");
    std::fs::write(&bystander, b"not an archive").expect("the fixture file is writable");
    std::fs::write(&other, b"another identity").expect("the fixture file is writable");

    let ran = fixture.run(
        &["prune", "--keep", "1", "--dir", &dir, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "pruning");

    let left: Vec<String> = std::fs::read_dir(&backups)
        .expect("the backup directory is readable")
        .filter_map(std::result::Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !name.ends_with(".README.txt"))
        .collect();
    assert!(
        bystander.exists(),
        "a file this tool never wrote must survive"
    );
    assert!(other.exists(), "another identity's archive must survive");
    assert_eq!(
        left.into_iter()
            .filter(|name| name.starts_with("fixture-"))
            .collect::<Vec<_>>(),
        [newer],
        "only the newest archive of this identity should be left"
    );
}

/// `--keep 0` would delete every archive of the identity, so each verb that reads it refuses
/// before it writes or deletes anything.
#[test]
fn a_retention_of_zero_is_refused_before_any_archive_is_written_or_deleted() {
    let fixture = Fixture::create("keep-zero");
    let backups = fixture.path("backups");
    let dir = backups.to_string_lossy().into_owned();
    let ran = fixture.run(
        &["--repos", "none", "--output", &dir, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "taking an archive");
    backdate(&only_archive(&backups), "20200101T000000Z");
    // A second, newer complete archive leaves the first one deletable, so a prune that went
    // ahead would change the listing
    let ran = fixture.run(
        &["--repos", "none", "--output", &dir, "--yes"],
        &fixture.home(),
    );
    assert_success(&ran, "taking a second archive");
    let listing = || {
        let mut files = files_under(&backups);
        files.sort();
        files
    };
    let before = listing();

    for args in [
        ["--repos", "none", "--keep", "0", "--output", &dir, "--yes"].as_slice(),
        ["prune", "--keep", "0", "--dir", &dir, "--yes"].as_slice(),
    ] {
        let ran = fixture.run(args, &fixture.home());
        assert_eq!(ran.status.code(), Some(4), "{args:?}: {}", stderr(&ran));
        assert_eq!(listing(), before, "{args:?}: {}", stderr(&ran));
    }
}

#[test]
#[cfg(unix)]
fn keep_deletes_archives_missing_repositories_but_never_the_newest_complete_one() {
    let fixture = Fixture::create("keep-incomplete");
    let backups = fixture.path("backups");
    let dir = backups.to_string_lossy().into_owned();
    let archives = || -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&backups)
            .expect("the backup directory is readable")
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".age"))
            .collect();
        names.sort();
        names
    };

    // With `rad`, the default private selection carries the private repository
    fixture.stub_rad("private");
    let ran = fixture.run(&["--output", &dir, "--yes"], &fixture.home());
    assert_success(&ran, "taking the complete archive");
    let complete = backdate(&only_archive(&backups), "20200101T000000Z");
    std::fs::remove_file(fixture.path("bin/rad")).expect("the stub is removable");

    // Without `rad` the selection carries no repositories. The first run proves the complete
    // archive outlives `--keep 1`, and the second that an incomplete one does not.
    let incomplete = || {
        let before = archives();
        let ran = fixture.run(&["--keep", "1", "--output", &dir, "--yes"], &fixture.home());
        assert_eq!(ran.status.code(), Some(3), "{}", stderr(&ran));
        let mut new: Vec<String> = archives()
            .into_iter()
            .filter(|name| !before.contains(name))
            .collect();
        assert_eq!(new.len(), 1, "one run writes one archive: {new:?}");
        backups.join(new.remove(0))
    };
    backdate(&incomplete(), "20200102T000000Z");
    let newest = incomplete();

    let name = |path: &Path| {
        path.file_name()
            .expect("an archive has a name")
            .to_string_lossy()
            .into_owned()
    };
    assert_eq!(archives(), [name(&complete), name(&newest)]);

    // A script may feed `prune`'s stdout to `rm`, so it must name nothing `prune` keeps
    let ran = fixture.run(
        &["prune", "--keep", "1", "--dir", &dir, "--dry-run"],
        &fixture.home(),
    );
    assert_success(&ran, "a dry-run prune");
    assert_eq!(stdout(&ran), "", "{}", stderr(&ran));
}

#[test]
fn a_dry_run_reports_what_it_would_carry_and_writes_nothing() {
    let fixture = Fixture::create("dry-run");
    let backups = fixture.path("backups");
    let dir = backups.to_string_lossy().into_owned();

    let ran = fixture.run(
        &["--dry-run", "--tier", "full", "--output", &dir],
        &fixture.home(),
    );
    assert_success(&ran, "a dry run");
    assert!(
        stderr(&ran).contains("nothing was written"),
        "a dry run must say that it wrote nothing: {}",
        stderr(&ran)
    );
    assert!(
        !backups.exists() || std::fs::read_dir(&backups).into_iter().flatten().count() == 0,
        "a dry run must leave the output directory empty"
    );
}

#[test]
fn a_dry_run_asked_for_json_answers_with_json() {
    let fixture = Fixture::create("dry-run-json");
    let dir = fixture.path("backups").to_string_lossy().into_owned();

    let ran = fixture.run(
        &["--dry-run", "--json", "--tier", "full", "--output", &dir],
        &fixture.home(),
    );
    assert_success(&ran, "a dry run asked for json");

    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("--dry-run --json prints json");
    assert_eq!(report["dryRun"], serde_json::Value::Bool(true));
    assert_eq!(report["tier"], serde_json::Value::String("full".into()));
    assert_eq!(
        report["repos"][0]["rid"],
        serde_json::Value::String(format!("rad:{RID}"))
    );
}

/// A timer that reads only the exit status tells an incomplete backup apart by exit `3`.
#[test]
fn a_backup_that_lost_a_repository_writes_the_archive_and_still_exits_three() {
    let fixture = Fixture::create("incomplete");
    let backups = fixture.path("backups");

    // A file at `objects` breaks the repository for `git bundle`. A deleted repository would
    // read as one that was never there, which is not an error.
    let objects = fixture.home().join("storage").join(RID).join("objects");
    std::fs::remove_dir_all(&objects).expect("the object directory is removable");
    std::fs::write(&objects, b"not a directory").expect("something else goes in its place");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    let said = stderr(&ran);

    assert_eq!(
        ran.status.code(),
        Some(3),
        "a backup missing a repository must not exit 0: {said}"
    );
    let archive = only_archive(&backups);
    assert!(archive.is_file(), "the archive should still exist: {said}");
    let closing = "✗ backed up fixture without 1 of 1 repository. The archive is at:\n";
    let (_, below) = said.split_once(closing).expect("the closing line says so");
    assert!(below.contains(RID), "it has to name what it lost: {said}");
}

// Windows has no shell for the shipped POSIX script
#[cfg(unix)]
#[test]
fn the_shipped_script_restores_the_other_repositories_when_one_bundle_is_bad() {
    let fixture = Fixture::create("script-rid");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");

    let extracted = fixture.path("extracted");
    std::fs::create_dir_all(&extracted).expect("the extraction directory is creatable");
    let archive = std::fs::read(only_archive(&backups)).expect("the archive is readable");
    let mut tarball = Vec::new();
    zstd::stream::copy_decode(archive.as_slice(), &mut tarball).expect("the archive decompresses");
    std::fs::write(extracted.join("archive.tar"), &tarball).expect("the tarball is writable");
    let ran = Command::new("tar")
        .args(["-xf", "archive.tar"])
        .current_dir(&extracted)
        .output()
        .expect("tar runs");
    assert_success(&ran, "extracting the archive");

    // A name no `rad` would mint. The script skips that one bundle and restores the rest.
    std::fs::write(extracted.join("repos/a..b.bundle"), b"not a bundle")
        .expect("the planted bundle is writable");
    // One git refuses, named to come before the good one
    std::fs::write(extracted.join("repos/aBroken.bundle"), b"not a bundle")
        .expect("the broken bundle is writable");

    let target = fixture.path("by-script");
    let ran = hermetic_from_env("sh")
        .args(["restore.sh", &target.to_string_lossy()])
        .current_dir(&extracted)
        .env("HOME", fixture.path("fake-home"))
        .env("RAD_HOME", fixture.path("decoy-home"))
        .output()
        .expect("the restore script runs");
    assert_checks_failed(&ran, "restoring with a bundle git refuses");
    assert!(
        stderr(&ran).contains("    rad:aBroken\n"),
        "{}",
        stderr(&ran)
    );
    assert!(
        !target.join("storage/aBroken").exists(),
        "`rad` would read a half-made folder as a repository with no history"
    );
    assert!(
        stderr(&ran).contains("is not a repository id"),
        "{}",
        stderr(&ran)
    );
    assert!(
        !target.join("storage/a..b").exists(),
        "the script made a repository out of a name that is not an id"
    );

    assert!(target.join("storage").join(RID).is_dir());
}

// Windows has neither a shell for the shipped script nor the mode bits it sets
#[cfg(unix)]
#[test]
fn the_shipped_script_and_this_tool_rebuild_the_same_home() {
    if !probe_jq("what the shipped script restores against what this tool restores") {
        return;
    }
    let fixture = Fixture::create("parity");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");
    let archive = only_archive(&backups);

    let by_tool = fixture.path("by-tool");
    let ran = fixture.run(&["restore", "--yes", &archive.to_string_lossy()], &by_tool);
    assert_checks_failed(&ran, "restoring with this tool");

    let extracted = fixture.path("extracted");
    std::fs::create_dir_all(&extracted).expect("the extraction directory is creatable");
    let bytes = std::fs::read(&archive).expect("the archive is readable");
    let mut tarball = Vec::new();
    zstd::stream::copy_decode(bytes.as_slice(), &mut tarball).expect("the archive decompresses");
    std::fs::write(extracted.join("archive.tar"), &tarball).expect("the tarball is writable");
    let ran = Command::new("tar")
        .args(["-xf", "archive.tar"])
        .current_dir(&extracted)
        .output()
        .expect("tar runs");
    assert_success(&ran, "extracting the archive");

    let by_script = fixture.path("by-script");
    let ran = hermetic_from_env("sh")
        .args(["restore.sh", &by_script.to_string_lossy()])
        .current_dir(&extracted)
        .env("HOME", fixture.path("fake-home"))
        .env("RAD_HOME", fixture.path("decoy-home"))
        .output()
        .expect("the restore script runs");
    assert_success(&ran, "restoring with the shipped script");

    // SQLite makes its `-wal` and `-shm` files on whichever side opens a database first
    let names = |home: &Path| -> Vec<String> {
        let mut found: Vec<String> = files_under(home)
            .iter()
            .filter_map(|path| path.strip_prefix(home).ok())
            .map(|path| path.to_string_lossy().into_owned())
            .filter(|name| !name.ends_with("-wal") && !name.ends_with("-shm"))
            .collect();
        found.sort();
        found
    };
    assert_eq!(
        names(&by_tool),
        names(&by_script),
        "the two restores put back different sets of files"
    );

    for name in ["keys/radicle", "keys/radicle.pub", "config.json"] {
        assert_eq!(
            std::fs::read(by_tool.join(name)).expect("this tool restored it"),
            std::fs::read(by_script.join(name)).expect("the script restored it"),
            "{name} differs between the two restores"
        );
    }
    assert_eq!(
        mode(&by_tool.join("keys/radicle")) & 0o777,
        mode(&by_script.join("keys/radicle")) & 0o777,
        "the private key ends up at different modes"
    );

    let storage = |home: &Path| {
        home.join("storage")
            .join(RID)
            .to_string_lossy()
            .into_owned()
    };
    let refs_of = |home: &Path| {
        let mut lines: Vec<String> = git(&["--git-dir", &storage(home), "for-each-ref"], home)
            .lines()
            .map(str::to_string)
            .collect();
        lines.sort();
        lines
    };
    assert_eq!(
        refs_of(&by_tool),
        refs_of(&by_script),
        "the two restores rebuilt different refs"
    );
    assert_eq!(
        git(
            &["--git-dir", &storage(&by_tool), "symbolic-ref", "HEAD"],
            &by_tool
        ),
        git(
            &["--git-dir", &storage(&by_script), "symbolic-ref", "HEAD"],
            &by_script
        ),
        "the two restores left HEAD pointing at different places"
    );

    // The two readers write settings in different orders, so the comparison is of what git
    // reads back
    let settings = |home: &Path| -> Vec<String> {
        let mut lines: Vec<String> = git(
            &["--git-dir", &storage(home), "config", "--local", "--list"],
            home,
        )
        .lines()
        .map(str::to_string)
        .collect();
        lines.sort();
        lines
    };
    assert_eq!(
        settings(&by_tool),
        settings(&by_script),
        "the two restores left different settings in the repository config"
    );

    let seeded = |home: &Path| -> i64 {
        rusqlite::Connection::open(home.join("node/policies.db"))
            .expect("the policy database opens")
            .query_row("select count(*) from seeding", [], |row| row.get(0))
            .expect("the seeding table survives")
    };
    assert_eq!(seeded(&by_tool), seeded(&by_script));
}

/// Every file under `directory`, recursively.
fn files_under(directory: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(directory) else {
        return found;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_under(&path));
        } else {
            found.push(path);
        }
    }
    found
}

#[test]
fn a_run_leaves_nothing_readable_behind_and_what_it_writes_cannot_be_opened_without_the_passphrase()
{
    // The armour line marks any openssh private key, whichever key it is
    const ARMOUR: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";
    const AGE_MAGIC: &[u8] = b"age-encryption.org/";

    let fixture = Fixture::create("hygiene");
    let backups = fixture.path("backups");
    let scratch = fixture.path("scratch");
    std::fs::create_dir_all(&scratch).expect("the scratch parent is creatable");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--output",
            &backups.to_string_lossy(),
            "--temp-dir",
            &scratch.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a full backup");

    assert_eq!(
        files_under(&scratch),
        Vec::<PathBuf>::new(),
        "the working directory outlived the run that made it"
    );
    for path in files_under(&backups) {
        let bytes = std::fs::read(&path).expect("what was written is readable");
        assert!(
            !contains(&bytes, ARMOUR),
            "{} holds a private key in the clear",
            path.display()
        );
    }

    // A merely compressed archive would also pass the search above, so this checks for age
    let archive = std::fs::read(only_archive(&backups)).expect("the archive is readable");
    assert!(archive.starts_with(AGE_MAGIC), "the archive is not age");
    let mut opened = Vec::new();
    assert!(
        zstd::stream::copy_decode(archive.as_slice(), &mut opened).is_err(),
        "the archive decompressed without a passphrase"
    );

    // The search must find the key in an archive that carries it, or it proves nothing
    let plain = fixture.path("plaintext");
    let ran = fixture.run(
        &[
            "--tier",
            "identity",
            "--plaintext",
            "--output",
            &plain.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");
    let archive = std::fs::read(only_archive(&plain)).expect("the archive is readable");
    let mut tar = Vec::new();
    zstd::stream::copy_decode(archive.as_slice(), &mut tar).expect("the archive decompresses");
    assert!(
        contains(&tar, ARMOUR),
        "the search cannot find a key that is definitely there, so it proves nothing"
    );
}

/// `--scratch-dir` and `RAD_BACKUP_SCRATCH_DIR` named the option before `--temp-dir` and
/// `RAD_BACKUP_TEMP_DIR`, and scripts and units already pass them.
///
/// Each spelling is pointed at a directory that is not there, and the run must fail naming it,
/// since a spelling that was ignored would take the backup without a word.
#[test]
fn the_old_names_of_the_temp_dir_option_still_choose_where_working_files_go() {
    let fixture = Fixture::create("old-temp-dir-names");
    let missing = fixture.path("not-there");
    let missing = missing.to_string_lossy().into_owned();

    let take = |output: &str, flag: Option<&str>, variable: Option<&str>| {
        let output = fixture.path(output);
        let output = output.to_string_lossy().into_owned();
        let mut args = vec!["--tier", "full", "--output", &output, "--yes"];
        if let Some(flag) = flag {
            args.extend([flag, &missing]);
        }
        let mut command = fixture.command(&args, &fixture.home());
        if let Some(variable) = variable {
            command.env(variable, &missing);
        }
        command.output().expect("rad-backup runs")
    };

    assert_success(
        &take("control", None, None),
        "a backup with no temp dir given",
    );
    for (flag, variable) in [
        (Some("--temp-dir"), None),
        (Some("--scratch-dir"), None),
        (None, Some("RAD_BACKUP_TEMP_DIR")),
        (None, Some("RAD_BACKUP_SCRATCH_DIR")),
    ] {
        let ran = take("named", flag, variable);
        assert!(
            !ran.status.success() && stderr(&ran).contains(&missing),
            "{flag:?} {variable:?} was ignored: {}",
            stderr(&ran)
        );
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// Windows has neither a shell for the shipped script nor the mode bits it sets
#[test]
#[cfg(unix)]
fn the_shipped_restore_script_rebuilds_a_home_without_this_tool() {
    let fixture = Fixture::create("script");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");

    let extracted = fixture.path("extracted");
    std::fs::create_dir_all(&extracted).expect("the extraction directory is creatable");
    let archive = std::fs::read(only_archive(&backups)).expect("the archive is readable");
    let mut tarball = Vec::new();
    zstd::stream::copy_decode(archive.as_slice(), &mut tarball).expect("the archive decompresses");
    let tar_path = extracted.join("archive.tar");
    std::fs::write(&tar_path, &tarball).expect("the tarball is writable");
    let ran = Command::new("tar")
        .args(["-xf", "archive.tar"])
        .current_dir(&extracted)
        .output()
        .expect("tar runs");
    assert_success(&ran, "extracting the archive");

    // HOME is redirected so a script bug cannot reach the real home. RAD_HOME is a decoy, so a
    // script that ignored its argument fails.
    let target = fixture.path("by-script");
    let decoy = fixture.path("decoy-home");
    let ran = hermetic_from_env("sh")
        .args(["restore.sh", &target.to_string_lossy()])
        .current_dir(&extracted)
        .env("HOME", fixture.path("fake-home"))
        .env("RAD_HOME", &decoy)
        .output()
        .expect("the restore script runs");
    assert_success(&ran, "restoring with the shipped script");
    // The closing line counts as `term::count` does, over the fixture's one repository
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(said.contains("and 1 repository\n"), "{said}");
    assert!(
        !decoy.exists(),
        "the script ignored its argument and restored into RAD_HOME instead"
    );

    let before = std::fs::read(fixture.home().join("keys/radicle")).expect("the key is readable");
    let after = std::fs::read(target.join("keys/radicle")).expect("the restored key is readable");
    assert_eq!(before, after, "the script did not restore the archived key");
    assert_eq!(
        mode(&target.join("keys/radicle")) & 0o777,
        0o600,
        "the script left the private key readable by others"
    );

    let storage = target.join("storage").join(RID);
    let refs = git(
        &["--git-dir", &storage.to_string_lossy(), "for-each-ref"],
        &target,
    );
    assert!(refs.contains("/refs/rad/sigrefs"), "{refs}");
    assert!(refs.contains("/refs/heads/master"), "{refs}");
    if probe_jq("the HEAD the shipped script sets from the manifest") {
        let head = git(
            &[
                "--git-dir",
                &storage.to_string_lossy(),
                "symbolic-ref",
                "HEAD",
            ],
            &target,
        );
        assert!(head.contains("refs/namespaces/"), "{head}");
    }

    let db = rusqlite::Connection::open(target.join("node/policies.db"))
        .expect("the restored policy database opens");
    let seeded: i64 = db
        .query_row("select count(*) from seeding", [], |row| row.get(0))
        .expect("the seeding table survives");
    assert_eq!(seeded, 2);

    // The whole script runs under every installed shell, so a bashism anywhere in it fails.
    // The run above already checked what it produces.
    for shell in probe_shells() {
        if shell == "sh" {
            continue;
        }
        let elsewhere = fixture.path(&format!("by-{shell}"));
        let mut command = hermetic_from_env(shell);
        if shell == "busybox" {
            command.arg("ash");
        }
        let ran = command
            .args(["restore.sh", &elsewhere.to_string_lossy()])
            .current_dir(&extracted)
            .env("HOME", fixture.path("fake-home"))
            .env("RAD_HOME", &decoy)
            .output()
            .unwrap_or_else(|e| panic!("{shell} runs the restore script: {e}"));
        assert_success(
            &ran,
            &format!("restoring with the shipped script under {shell}"),
        );
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(said.contains("and 1 repository\n"), "under {shell}: {said}");
    }

    // A second run into the home it built, named through RAD_HOME, must refuse
    let ran = hermetic_from_env("sh")
        .arg("restore.sh")
        .current_dir(&extracted)
        .env("HOME", fixture.path("fake-home"))
        .env("RAD_HOME", &target)
        .output()
        .expect("the restore script runs");
    assert!(
        !ran.status.success(),
        "the script overwrote an occupied home: {}",
        stderr(&ran)
    );
    assert!(
        stderr(&ran).contains("already holds an identity"),
        "{}",
        stderr(&ran)
    );
}

// The copy-paste block from `RESTORE.md` needs a POSIX shell
#[cfg(unix)]
#[test]
fn the_hand_restore_sheet_refuses_to_paste_a_key_over_one_already_there() {
    let fixture = Fixture::create("restore-md-guard");
    let stage = fixture.path("stage");
    let home = fixture.path("occupied");
    std::fs::create_dir_all(stage.join("keys")).expect("the staging directory is made");
    std::fs::create_dir_all(home.join("keys")).expect("the occupied home is made");
    std::fs::write(stage.join("keys/radicle"), b"the archived key").expect("a key to copy");
    std::fs::write(stage.join("keys/radicle.pub"), b"the archived public key").expect("a pub");
    std::fs::write(home.join("keys/radicle"), b"the key already here").expect("a key to guard");

    // A reader pastes this block whole, so its guard must stop the `cp` that follows it
    let sheet = include_str!("../assets/RESTORE.md");
    let block = sheet
        .split("```sh")
        .nth(1)
        .and_then(|rest| rest.split("```").next())
        .expect("the sheet opens with a shell block");

    let ran = hermetic_from_env("sh")
        .arg("-c")
        .arg(block)
        .current_dir(&stage)
        .env("RAD_HOME", &home)
        .env("HOME", fixture.path("elsewhere"))
        .output()
        .expect("sh runs");

    assert_eq!(
        std::fs::read(home.join("keys/radicle")).expect("the key is still readable"),
        b"the key already here",
        "pasting the block must not overwrite an identity: {}",
        String::from_utf8_lossy(&ran.stderr)
    );

    // `mkdir -p` and `cp` walk through a linked directory. One link at a time, so a check
    // firing for `keys` proves nothing about the other two.
    for name in ["keys", "node", "storage"] {
        let linked = fixture.path(&format!("linked-home-{name}"));
        let elsewhere = fixture.path(&format!("linked-elsewhere-{name}"));
        std::fs::create_dir_all(&linked).expect("the home is made");
        std::fs::create_dir_all(&elsewhere).expect("the directory pointed at is made");
        std::os::unix::fs::symlink(&elsewhere, linked.join(name)).expect("a symlink is creatable");

        let ran = hermetic_from_env("sh")
            .arg("-c")
            .arg(block)
            .current_dir(&stage)
            .env("RAD_HOME", &linked)
            .env("HOME", fixture.path("elsewhere"))
            .output()
            .expect("sh runs");

        let said = String::from_utf8_lossy(&ran.stderr);
        assert!(
            said.contains("symlink"),
            "the block wrote through the link at {name} without saying anything: {said}"
        );
        assert_eq!(
            std::fs::read_dir(&elsewhere)
                .expect("the directory pointed at is listable")
                .count(),
            0,
            "pasting the block wrote through the link at {name}: {said}"
        );
    }
}

/// `Command::output()` gives the child a pipe, which `paper` must accept while it refuses a
/// terminal.
#[test]
fn a_recovery_sheet_still_pipes_even_though_it_refuses_a_terminal() {
    let fixture = Fixture::create("paper-pipe");

    let ran = fixture.run(&["paper"], &fixture.home());
    assert_success(&ran, "rendering a paper sheet to a pipe");

    let sheet = stdout(&ran);
    assert!(
        sheet.contains("<html") && sheet.contains("</html>"),
        "a piped sheet should be the whole HTML document, got {} bytes",
        sheet.len()
    );
}

// Windows has no shell for the shipped POSIX script
#[cfg(unix)]
/// `git symbolic-ref` accepts no `--`, so a manifest `head` of `-d` would reach it as a flag.
#[test]
fn the_shipped_script_refuses_a_head_that_does_not_name_a_ref() {
    if !probe_jq("the shipped script's refusal of a head that names no ref") {
        return;
    }
    let fixture = Fixture::create("script-head");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");

    let extracted = fixture.path("extracted");
    std::fs::create_dir_all(&extracted).expect("the extraction directory is creatable");
    let archive = std::fs::read(only_archive(&backups)).expect("the archive is readable");
    let mut tarball = Vec::new();
    zstd::stream::copy_decode(archive.as_slice(), &mut tarball).expect("the archive decompresses");
    std::fs::write(extracted.join("archive.tar"), &tarball).expect("the tarball is writable");
    let ran = Command::new("tar")
        .args(["-xf", "archive.tar"])
        .current_dir(&extracted)
        .output()
        .expect("tar runs");
    assert_success(&ran, "extracting the archive");

    let manifest_path = extracted.join("manifest.json");
    let text = std::fs::read_to_string(&manifest_path).expect("the manifest is readable");
    let mut manifest: serde_json::Value = serde_json::from_str(&text).expect("the manifest parses");
    let repos = manifest["repos"]
        .as_array_mut()
        .expect("the manifest names repositories");
    assert!(
        !repos.is_empty(),
        "this check needs a repository to plant on"
    );
    for repo in repos.iter_mut() {
        repo["head"] = serde_json::Value::String("-d".to_string());
    }
    std::fs::write(
        &manifest_path,
        serde_json::to_string(&manifest).expect("the manifest serialises"),
    )
    .expect("the manifest is writable");

    let target = fixture.path("by-script");
    let ran = hermetic_from_env("sh")
        .args(["restore.sh", &target.to_string_lossy()])
        .current_dir(&extracted)
        .env("HOME", fixture.path("fake-home"))
        .env("RAD_HOME", fixture.path("decoy-home"))
        .output()
        .expect("the restore script runs");
    assert_success(&ran, "restoring with a hostile head planted");
    assert!(
        stderr(&ran).contains("does not name a ref"),
        "{}",
        stderr(&ran)
    );
    // Refusing HEAD, a pointer into the refs, must not cost the history it points at
    assert!(stdout(&ran).contains("1 repository"), "{}", stdout(&ran));
    assert!(
        target
            .join("storage/z3gqcJUoA1n9HaHKufZs5FCSGazv5/refs")
            .exists(),
        "the repository was dropped rather than restored without its HEAD"
    );
}

// The repack shells out to `tar` and needs `/`-separated entry names
#[cfg(unix)]
/// The same skip the shipped script makes over a planted `HEAD` of `-d`.
#[test]
fn a_head_that_does_not_name_a_ref_costs_the_pointer_and_not_the_repository() {
    let fixture = Fixture::create("tool-head");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");
    let hostile = repack_with_a_planted_head(&fixture, &only_archive(&backups));

    let restored = fixture.path("restored");
    let ran = fixture.run(&["restore", "--yes", &hostile.to_string_lossy()], &restored);
    assert_checks_failed(&ran, "restoring an archive whose manifest names a bad head");
    assert!(
        stderr(&ran).contains("does not name a ref"),
        "{}",
        stderr(&ran)
    );
    assert!(
        restored.join("storage").join(RID).join("refs").exists(),
        "the repository was dropped rather than restored without its HEAD"
    );
}

/// `cp`, `mkdir -p` and `git init` follow a symlink, so the shipped script refuses to write
/// through one.
#[cfg(unix)]
#[test]
fn the_shipped_script_refuses_a_home_whose_names_are_symlinks() {
    let fixture = Fixture::create("script-symlinks");
    let backups = fixture.path("backups");
    let ran = fixture.run(
        &[
            "--tier",
            "full",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a plaintext archive");

    let extracted = fixture.path("extracted");
    std::fs::create_dir_all(&extracted).expect("the extraction directory is creatable");
    let archive = std::fs::read(only_archive(&backups)).expect("the archive is readable");
    let mut tarball = Vec::new();
    zstd::stream::copy_decode(archive.as_slice(), &mut tarball).expect("the archive decompresses");
    std::fs::write(extracted.join("archive.tar"), &tarball).expect("the tarball is writable");
    let ran = Command::new("tar")
        .args(["-xf", "archive.tar"])
        .current_dir(&extracted)
        .output()
        .expect("tar runs");
    assert_success(&ran, "extracting the archive");

    // `cp` writes through a link at a file, and `mkdir -p` and `git init` walk through a link
    // at a directory. Each case names its shape, so a new file is never tested as a directory.
    enum PointsAt {
        AFile,
        ADirectory,
    }

    let refuses = |name: &str, shape: PointsAt| {
        let home = fixture.path(&format!("home-{}", name.replace('/', "-")));
        let elsewhere = fixture.path(&format!("elsewhere-{}", name.replace('/', "-")));
        std::fs::create_dir_all(&home).expect("the home is creatable");
        match shape {
            PointsAt::AFile => {
                std::fs::create_dir_all(home.join("keys")).expect("keys is creatable");
                std::fs::create_dir_all(home.join("node")).expect("node is creatable");
                // Every `cp` follows a link to an existing file. GNU coreutils declines a
                // dangling one, which would pass here and fail on other platforms.
                std::fs::write(&elsewhere, b"the file the link points at")
                    .expect("the file a link is about to point at is writable");
            }
            PointsAt::ADirectory => {
                std::fs::create_dir_all(&elsewhere).expect("the directory is creatable");
            }
        }
        std::os::unix::fs::symlink(&elsewhere, home.join(name)).expect("a symlink is creatable");

        let ran = hermetic_from_env("sh")
            .args(["restore.sh", &home.to_string_lossy()])
            .current_dir(&extracted)
            .env("HOME", fixture.path("fake-home"))
            .output()
            .expect("the restore script runs");
        let said = stderr(&ran);
        assert_eq!(ran.status.code(), Some(1), "a symlink at {name}: {said}");
        assert!(said.contains("symlink"), "a symlink at {name}: {said}");
        match shape {
            PointsAt::AFile => assert_eq!(
                std::fs::read(&elsewhere).expect("the file the link points at is readable"),
                b"the file the link points at",
                "the script wrote through the symlink at {name}: {said}"
            ),
            PointsAt::ADirectory => assert_eq!(
                std::fs::read_dir(&elsewhere)
                    .expect("the directory the link points at is listable")
                    .count(),
                0,
                "the script wrote into the directory the symlink at {name} points at: {said}"
            ),
        }
    };

    refuses("keys/radicle", PointsAt::AFile);
    refuses("keys/radicle.pub", PointsAt::AFile);
    refuses("config.json", PointsAt::AFile);
    refuses("node/policies.db", PointsAt::AFile);
    refuses("keys", PointsAt::ADirectory);
    refuses("node", PointsAt::ADirectory);
    refuses("storage", PointsAt::ADirectory);

    // A link at the repository's own name makes `storage` one that is not empty
    let home = fixture.path("home-linked-repo");
    let elsewhere = fixture.path("elsewhere-linked-repo");
    std::fs::create_dir_all(home.join("storage")).expect("storage is creatable");
    std::fs::create_dir_all(&elsewhere).expect("the directory pointed at is creatable");
    std::os::unix::fs::symlink(&elsewhere, home.join("storage").join(RID))
        .expect("a symlink is creatable");

    let ran = hermetic_from_env("sh")
        .args(["restore.sh", &home.to_string_lossy()])
        .current_dir(&extracted)
        .env("HOME", fixture.path("fake-home"))
        .output()
        .expect("the restore script runs");
    let said = stderr(&ran);
    assert_eq!(ran.status.code(), Some(1), "{said}");
    assert_eq!(
        std::fs::read_dir(&elsewhere)
            .expect("the directory pointed at is listable")
            .count(),
        0,
        "the script restored a repository through the link: {said}"
    );
}

/// The `say` function from `assets/restore.sh`, which every block lifted from it prints with.
#[cfg(unix)]
fn shipped_say(script: &str) -> String {
    let start = script
        .find("say() {")
        .expect("the shipped script still defines say");
    let end = start + script[start..].find("\n}\n").expect("say is still closed") + 3;
    script[start..end].to_string()
}

/// Runs the `case` lifted from `assets/restore.sh`, so a change to one reader alone fails.
///
/// The table repeats a unit test in `git::tests` and adds the cases only a shell gets wrong,
/// because a bin-only crate has no library to call into.
#[cfg(unix)]
#[test]
fn the_shipped_script_refuses_every_head_this_tool_refuses() {
    let script = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/restore.sh"))
        .expect("the shipped script is readable");
    let start = script
        .find("case \"$head\" in")
        .expect("the shipped script still decides about HEAD with a case");
    let tail = &script[start..];
    let end = start
        + tail
            .find("\n\t\tesac")
            .expect("the case about HEAD is still closed by an esac")
        + "\n\t\tesac".len();
    let lifted = (shipped_say(&script) + &script[start..end])
        .replace(
            "git --git-dir \"$target\" symbolic-ref HEAD \"$head\"",
            "echo ACCEPT",
        )
        .replace(
            "say \"skipping HEAD for $rid: '$head' does not name a ref\" >&2",
            "echo SKIP",
        );
    assert!(
        lifted.contains("echo ACCEPT") && lifted.contains("echo SKIP"),
        "the case no longer has the branches this substitutes, so it is not being tested: \
         {lifted}"
    );

    let refused = [
        "refs/../../evil",
        "refs/heads/../../../etc/x",
        "refs/",
        "refs/heads/",
        "refs//heads/x",
        "refs/heads/.hidden",
        "refs/heads/x.lock",
        "refs/heads/a b",
        "refs/heads/a^b",
        "-d",
        "--version",
        "master",
        "refs/heads/a\nb",
        "refs/heads/a\tb",
    ];
    let accepted = [
        "refs/heads/master",
        "refs/heads/feature/nested",
        "refs/heads/v1.0",
        "refs/namespaces/z6Mk/refs/heads/master",
        // A shell whose character classes work per byte must still accept an accented branch
        "refs/heads/caf\u{e9}",
    ];

    let shells = probe_shells();

    let verdict = |shell: &str, head: &str| -> String {
        let ran = under_shell(shell, &lifted, &[("head", head)]);
        String::from_utf8_lossy(&ran.stdout).trim().to_string()
    };
    for shell in &shells {
        for head in refused {
            assert_eq!(
                verdict(shell, head),
                "SKIP",
                "under {shell}, the shipped script accepts a head this tool refuses: {head:?}"
            );
        }
        for head in accepted {
            assert_eq!(
                verdict(shell, head),
                "ACCEPT",
                "under {shell}, the shipped script refuses a head this tool accepts: {head:?}"
            );
        }
    }
}

/// `fetch.fsckObjects` reaches a bundle only from git 2.46, so both readers warn below it.
///
/// Runs the block lifted from `assets/restore.sh`, so a change to one reader alone fails.
#[cfg(unix)]
#[test]
fn the_shipped_script_warns_about_the_same_gits_this_tool_warns_about() {
    let script = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/restore.sh"))
        .expect("the shipped script is readable");
    let start = script
        .find("git_said=")
        .expect("the shipped script still reads the version of git");
    let tail = &script[start..];
    let end = start
        + tail
            .find("\nesac\n")
            .expect("the version case is still closed")
        + "\nesac".len();
    // `$SAID` lets the table ask about versions this machine does not have installed
    let lifted = (shipped_say(&script) + &script[start..end])
        .replace("$(git --version 2>/dev/null || true)", "$SAID");
    assert!(
        lifted.contains("$SAID") && lifted.contains("2.46"),
        "the block no longer has what this substitutes, so it is not being tested: {lifted}"
    );

    // Each version with whether the script warns. The tails are ones distributions ship.
    let table = [
        ("git version 1.9.1", true),
        ("git version 2.9.5", true),
        ("git version 2.34.1", true),
        ("git version 2.39.5 (Apple Git-154)", true),
        ("git version 2.45.2", true),
        ("git version 2.46.0", false),
        ("git version 2.51.0.windows.1", false),
        ("git version 3.0.0", false),
    ];
    for shell in probe_shells() {
        for (said, warns) in table {
            let ran = under_shell(shell, &lifted, &[("SAID", said), ("bundles", "yes")]);
            let printed = stderr(&ran);
            assert_eq!(
                printed.contains("does not check the objects inside a bundle"),
                warns,
                "under {shell}, {said:?} was answered with {printed:?}"
            );
            // An identity-only archive has nothing to unbundle, so it gets no warning
            let ran = under_shell(shell, &lifted, &[("SAID", said), ("bundles", "")]);
            assert_eq!(
                stderr(&ran),
                "",
                "under {shell}, {said:?} spoke about bundles on an archive carrying none"
            );
        }
        // An unreadable version must be reported, because silence claims the objects were
        // checked. A bare `2` is the shape a dot-stripping reader gets wrong.
        for said in [
            "git version next",
            "git version 2",
            "git version 2.x",
            "git version",
            // A leading-digit pattern takes `46-rc0` for a number, and `[` then fails on it
            "git version 2.46-rc0",
            "git version 2.45-rc1",
        ] {
            let ran = under_shell(shell, &lifted, &[("SAID", said), ("bundles", "yes")]);
            assert!(
                stderr(&ran).contains("could not be read"),
                "under {shell}, {said:?}: {}",
                stderr(&ran)
            );
        }
        // Without git this block stays quiet. The script's first git call fails later and
        // names the missing tool.
        let ran = under_shell(shell, &lifted, &[("SAID", ""), ("bundles", "yes")]);
        assert_eq!(stderr(&ran), "", "under {shell}, git being absent");
    }
}

/// Repacks an archive with `-d` planted as every repository's `HEAD`.
#[cfg(unix)]
fn repack_with_a_planted_head(fixture: &Fixture, archive: &Path) -> PathBuf {
    repack_with(fixture, archive, |extracted| {
        let manifest_path = extracted.join("manifest.json");
        let text = std::fs::read_to_string(&manifest_path).expect("the manifest is readable");
        let mut manifest: serde_json::Value =
            serde_json::from_str(&text).expect("the manifest parses");
        let repos = manifest["repos"]
            .as_array_mut()
            .expect("the manifest names repositories");
        assert!(
            !repos.is_empty(),
            "this check needs a repository to plant on"
        );
        for repo in repos.iter_mut() {
            repo["head"] = serde_json::Value::String("-d".to_string());
        }
        std::fs::write(
            &manifest_path,
            serde_json::to_string(&manifest).expect("the manifest serialises"),
        )
        .expect("the manifest is writable");
    })
}

/// Rewrites the manifest's size and sha256 for `entry` to match `bytes`, as the author of a
/// hostile archive would.
#[cfg(unix)]
fn rewrite_manifest_entry(extracted: &Path, entry: &str, bytes: &[u8]) {
    use sha2::Digest as _;

    let digest = hex::encode(sha2::Sha256::digest(bytes));
    let path = extracted.join("manifest.json");
    let text = std::fs::read_to_string(&path).expect("the manifest is readable");
    let mut manifest: serde_json::Value = serde_json::from_str(&text).expect("the manifest parses");
    let entries = manifest["entries"]
        .as_array_mut()
        .expect("the manifest lists its entries");
    let listed = entries
        .iter_mut()
        .find(|listed| listed["path"] == entry)
        .unwrap_or_else(|| panic!("the manifest lists {entry}"));
    listed["bytes"] = serde_json::Value::from(bytes.len() as u64);
    listed["sha256"] = serde_json::Value::String(digest);
    std::fs::write(
        &path,
        serde_json::to_string(&manifest).expect("the manifest serialises"),
    )
    .expect("the manifest is writable");
}

/// Extracts an archive, lets `plant` rewrite what it holds, and packs it again under the same
/// name.
#[cfg(unix)]
fn repack_with(fixture: &Fixture, archive: &Path, plant: impl FnOnce(&Path)) -> PathBuf {
    let extracted = fixture.path("planted-extract");
    std::fs::create_dir_all(&extracted).expect("the extraction directory is creatable");
    let bytes = std::fs::read(archive).expect("the archive is readable");
    let mut tarball = Vec::new();
    zstd::stream::copy_decode(bytes.as_slice(), &mut tarball).expect("the archive decompresses");
    let opened = fixture.path("planted.tar");
    std::fs::write(&opened, &tarball).expect("the tarball is writable");
    let ran = Command::new("tar")
        .args(["-xf", &opened.to_string_lossy()])
        .current_dir(&extracted)
        .output()
        .expect("tar runs");
    assert_success(&ran, "extracting the archive");

    plant(&extracted);

    // The reader matches `manifest.json` by its exact entry name, so each file is named to
    // `tar` one by one. A directory argument would add entries the original never had.
    let mut entries = Vec::new();
    collect_files(&extracted, &extracted, &mut entries);
    entries.sort();
    let rebuilt = fixture.path("planted-backups");
    std::fs::create_dir_all(&rebuilt).expect("the archive directory is creatable");
    let repacked = fixture.path("repacked.tar");
    let mut args = vec!["-cf".to_string(), repacked.to_string_lossy().into_owned()];
    args.extend(entries);
    let ran = Command::new("tar")
        .args(&args)
        .current_dir(&extracted)
        .output()
        .expect("tar runs");
    assert_success(&ran, "repacking the archive");

    let name = archive.file_name().expect("the archive has a name");
    let target = rebuilt.join(name);
    let tar_bytes = std::fs::read(&repacked).expect("the repacked tar is readable");
    let file = std::fs::File::create(&target).expect("the archive is creatable");
    zstd::stream::copy_encode(tar_bytes.as_slice(), file, 3).expect("the archive compresses");
    target
}

#[cfg(unix)]
/// Every regular file under `dir`, named relative to `root`.
fn collect_files(root: &Path, dir: &Path, ran: &mut Vec<String>) {
    for entry in std::fs::read_dir(dir).expect("the directory is readable") {
        let path = entry.expect("the entry is readable").path();
        if path.is_dir() {
            collect_files(root, &path, ran);
        } else {
            let relative = path
                .strip_prefix(root)
                .expect("the entry is under the root");
            ran.push(relative.to_string_lossy().into_owned());
        }
    }
}

#[test]
fn a_diff_against_an_archive_of_everything_does_not_report_a_foreign_repository_gone() {
    let fixture = Fixture::create("diff-foreign");
    let backups = fixture.path("backups");

    // A repository held for another peer, which `--repos all` carries and `mine` never names
    const FOREIGN: &str = "z2rGGGeuiMJUpZTUBUdyKzsBQU3xz";
    let foreign = fixture.home().join("storage").join(FOREIGN);
    git(
        &["init", "--quiet", "--bare", &foreign.to_string_lossy()],
        &fixture.path("."),
    );
    // `git bundle` fails on a repository with no history
    const FOREIGN_PEER: &str = "z6MkwLM8ubPRsUFMkgBjxhr2VqfoLYRhpXCTBBpJ7BjgWZgt";
    let namespace = format!("refs/namespaces/{FOREIGN_PEER}");
    let work = fixture.path("work");
    git(
        &[
            "push",
            "--quiet",
            "--force",
            &foreign.to_string_lossy(),
            &format!("master:{namespace}/refs/heads/master"),
        ],
        &work,
    );
    git(
        &[
            "--git-dir",
            &foreign.to_string_lossy(),
            "symbolic-ref",
            "HEAD",
            &format!("{namespace}/refs/heads/master"),
        ],
        &work,
    );

    let ran = fixture.run(
        &[
            "--repos",
            "all",
            "--plaintext",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking an archive of everything");

    let ran = fixture.run(&["diff", "--json"], &fixture.home());
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("the diff report is json");
    assert_eq!(
        report["repositoriesGone"],
        serde_json::json!([]),
        "{}",
        stdout(&ran)
    );
    assert!(
        ran.status.success(),
        "diff exited {:?} over a repository that never left storage: {}",
        ran.status.code(),
        stdout(&ran)
    );
}

/// `backup` stamps whether the run retires the key, `restore` copies that into the state
/// file, and `doctor` reads it back. Losing it at any step silently passes the check.
#[test]
fn a_home_restored_from_an_ordinary_backup_is_told_the_source_machine_still_holds_the_key() {
    let fixture = Fixture::create("sole-holder");
    let backups = fixture.path("backups");

    let ran = fixture.run(
        &[
            "--repos",
            "none",
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a backup");
    let archive = only_archive(&backups);

    // Nothing was restored into the source home, so it has no second machine to warn about
    let ran = fixture.run(&["doctor", "--json"], &fixture.home());
    assert_eq!(verdict_of(&ran, "key-copies"), "pass");

    // `ci/pins.sh` holds this count equal to the `check_` functions in `doctor.rs`
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("the doctor report is json");
    assert_eq!(report["total"], 9, "{report}");

    let restored = fixture.path("restored");
    let ran = fixture.run(&["restore", "--yes", &archive.to_string_lossy()], &restored);
    assert_success(&ran, "restoring the archive");

    // The restored home holds a key another machine also holds
    let ran = fixture.run(&["doctor", "--json"], &restored);
    assert_eq!(verdict_of(&ran, "key-copies"), "warn");
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("the doctor report is json");
    let check = report["checks"]
        .as_array()
        .expect("the report lists checks")
        .iter()
        .find(|check| check["checkId"] == "key-copies")
        .expect("the check is in the report");
    assert!(
        check["remedy"].is_string(),
        "a warning with no way out is a nag: {check}"
    );
}

#[test]
fn a_node_database_that_will_not_open_costs_the_checks_that_read_it_and_not_the_report() {
    let fixture = Fixture::create("unreadable-node-db");
    let home = fixture.home();

    // An absent file means a node that never ran, so this one exists and is not SQLite
    std::fs::write(home.join("node/node.db"), b"this is not a database")
        .expect("the fixture home is writable");

    let ran = fixture.run(&["doctor", "--json"], &home);
    let report: serde_json::Value =
        serde_json::from_str(&stdout(&ran)).expect("the doctor report is json");
    // A check that reads nothing from the file still answers
    assert_eq!(verdict_of(&ran, "key-passphrase"), "pass", "{report}");

    for id in ["public-repositories", "unshared-work"] {
        assert_eq!(verdict_of(&ran, id), "unknown", "{report}");
        let check = report["checks"]
            .as_array()
            .expect("the report lists checks")
            .iter()
            .find(|check| check["checkId"] == id)
            .expect("the check is in the report");
        let remedy = check["remedy"].as_str().unwrap_or_default();
        assert!(
            remedy.contains("could not be read"),
            "{id} blamed something other than the file it could not open: {check}"
        );
        assert!(
            !remedy.contains("rad node start"),
            "{id} sent the reader to start a node over a database that will not open: {check}"
        );
    }

    // This fixture cannot build a routing table, so a unit test in `doctor` checks this
    // reader's answer. Here it only has to answer, `unknown` for want of `rad`.
    assert_eq!(
        verdict_of(&ran, "private-repositories"),
        "unknown",
        "{report}"
    );
}

/// The verdict of the doctor check with `checkId` `id`, out of a `--json` run.
fn verdict_of(ran: &Output, id: &str) -> String {
    let report: serde_json::Value =
        serde_json::from_str(&stdout(ran)).expect("the doctor report is json");
    report["checks"]
        .as_array()
        .expect("the report lists checks")
        .iter()
        .find(|check| check["checkId"] == id)
        .and_then(|check| check["verdict"].as_str())
        .unwrap_or_else(|| panic!("no check with the id {id} in {}", stdout(ran)))
        .to_string()
}

/// The flow the README recommends for an unattended timer, with a passphrase-protected key as
/// `rad auth` writes it.
///
/// age reports a key it could not unlock exactly as it reports a key that is not a recipient.
#[test]
fn an_archive_encrypted_to_an_ssh_key_opens_again_with_that_key_and_its_passphrase() {
    let fixture = Fixture::create("recipient-round-trip");
    let backups = fixture.path("backups");
    let secret_key = fixture.home().join("keys/radicle");
    let recipient = std::fs::read_to_string(fixture.home().join("keys/radicle.pub"))
        .expect("the fixture public key is readable");

    let ran = fixture.run(
        &[
            "create",
            "--tier",
            "identity",
            "--recipient",
            recipient.trim(),
            "--output",
            &backups.to_string_lossy(),
            "--yes",
        ],
        &fixture.home(),
    );
    assert_success(&ran, "taking a backup encrypted to an ssh recipient");
    let archive = only_archive(&backups);

    // The run names the key while the user setting up the timer can still check they hold
    // the private half
    let said = stderr(&ran);
    assert!(said.contains("opens only with the private half"), "{said}");
    assert!(said.contains(recipient.trim()), "{said}");

    // A bare `age -d` on a recipient archive asks for a passphrase that does not exist, so the
    // note names the key for both paths
    let sidecar_path = archive.with_file_name(format!(
        "{}.README.txt",
        archive
            .file_name()
            .expect("it has a name")
            .to_string_lossy()
    ));
    let sidecar = std::fs::read_to_string(&sidecar_path).expect("the sidecar note is readable");
    assert!(sidecar.contains("--identity"), "{sidecar}");
    assert!(sidecar.contains("age -d -i"), "{sidecar}");
    assert!(sidecar.contains(recipient.trim()), "{sidecar}");

    // A timer has nothing to unlock the key with, so the run must name the locked key
    let locked = fixture.run(
        &[
            "verify",
            "--identity",
            &secret_key.to_string_lossy(),
            &archive.to_string_lossy(),
        ],
        &fixture.home(),
    );
    let said = stderr(&locked);
    assert!(!locked.status.success(), "{said}");
    assert!(said.contains("stayed locked"), "{said}");
    assert!(
        said.contains(&secret_key.to_string_lossy().to_string()),
        "{said}"
    );

    let passphrase_file = fixture.path("identity-passphrase");
    std::fs::write(&passphrase_file, KEY_PASSPHRASE).expect("the passphrase file is writable");
    let opened = fixture.run(
        &[
            "verify",
            "--deep",
            "--identity",
            &secret_key.to_string_lossy(),
            "--identity-passphrase-file",
            &passphrase_file.to_string_lossy(),
            &archive.to_string_lossy(),
        ],
        &fixture.home(),
    );
    assert_success(
        &opened,
        "verifying an archive encrypted to an ssh recipient",
    );
    assert!(stderr(&opened).contains(DID), "{}", stderr(&opened));

    // clap and `read_passphrase` read these variables, which no unit test reaches
    for (variable, value) in [
        ("RAD_BACKUP_IDENTITY_PASSPHRASE", KEY_PASSPHRASE.to_string()),
        (
            "RAD_BACKUP_IDENTITY_PASSPHRASE_FILE",
            passphrase_file.to_string_lossy().into_owned(),
        ),
    ] {
        let ran = fixture
            .command(
                &[
                    "verify",
                    "--identity",
                    &secret_key.to_string_lossy(),
                    &archive.to_string_lossy(),
                ],
                &fixture.home(),
            )
            .env(variable, value)
            .output()
            .expect("rad-backup runs");
        assert_success(&ran, &format!("verifying with {variable}"));
    }
}

/// A package build runs `rad-backup man > rad-backup.1`, so a pipe gets the page itself.
#[test]
fn the_man_page_written_to_a_pipe_is_roff_a_package_can_install() {
    let ran = hermetic_from_env(env!("CARGO_BIN_EXE_rad-backup"))
        .arg("man")
        .output()
        .expect("rad-backup runs");
    assert_success(&ran, "writing the man page");
    let page = stdout(&ran);
    assert!(page.contains("\n.TH rad-backup 1 "), "{page}");
    assert!(page.contains("\n.SH COMMANDS\n"), "{page}");
}

#[test]
fn verify_and_restore_read_an_archive_written_the_way_grove_writes_one() {
    let root = scratch_root(&format!("rad-backup-it-grove-{}", std::process::id()));
    create_private_dir(&root).expect("the fixture root is creatable and was not already there");
    let fixture = Fixture { root };
    let archive = fixture.path(fixtures::GROVE);
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(fixtures::GROVE),
        &archive,
    )
    .expect("the conformance archive is in the checkout");

    let ran = fixture
        .command(
            &["verify", "--deep", &archive.to_string_lossy()],
            &fixture.path("home"),
        )
        .env("RAD_BACKUP_PASSPHRASE", fixtures::PASSPHRASE)
        .output()
        .expect("rad-backup runs");
    assert_success(
        &ran,
        "verifying an archive written at level 3 with a pinned work factor",
    );
    assert!(stderr(&ran).contains(DID), "{}", stderr(&ran));

    let home = fixture.path("restored");
    let ran = fixture
        .command(&["restore", "--yes", &archive.to_string_lossy()], &home)
        .env("RAD_BACKUP_PASSPHRASE", fixtures::PASSPHRASE)
        .env("RAD_PASSPHRASE", fixtures::KEY_PASSPHRASE)
        .output()
        .expect("rad-backup runs");
    assert_success(&ran, "restoring it into an empty home");
    let pub_key =
        std::fs::read_to_string(home.join("keys/radicle.pub")).expect("the public key came back");
    assert!(
        pub_key.starts_with("ssh-ed25519 "),
        "the public key as written: {pub_key}"
    );
    assert!(stderr(&ran).contains(DID), "{}", stderr(&ran));
    #[cfg(unix)]
    assert_eq!(mode(&home.join("keys/radicle")) & 0o777, 0o600);
    assert_eq!(
        std::fs::read_to_string(home.join("config.json")).expect("the config came back"),
        "{\"node\":{\"alias\":\"fixture\"}}\n"
    );
}
