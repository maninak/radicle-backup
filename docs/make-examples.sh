#!/usr/bin/env bash
# Draws the README's example output as a terminal shows it, in colour. It runs the real
# rad-backup in a throwaway home, so the pictures are what rad-backup prints. No node starts and
# nothing leaves the machine: a stand-in for `rad` answers the restore for two made-up nodes.
# Writes example-backup and example-restore, each as .txt (no colour) and .svg, into docs/.
# Needs rad, git 2.46, script (util-linux) and python3. The keys and dates differ on every run.
set -euo pipefail
export LC_ALL=C.UTF-8
here=$(cd "$(dirname "$0")" && pwd)
tool=${1:-$here/../target/debug/rad-backup}
# An older git makes a restore print a warning of its own
if ! printf '2.46\n%s\n' "$(git --version | cut -d' ' -f3)" | sort -CV; then
  echo "git 2.46 or newer is needed, and this is $(git --version)" >&2
  exit 1
fi
tool=$(cd "$(dirname "$tool")" && pwd)/$(basename "$tool")

# Under /tmp, because the path of a node's socket may be no longer than 104 bytes
root=$(mktemp -d /tmp/rbx.XXXXXX)
listener=
trap '[ -z "$listener" ] || kill "$listener" 2>/dev/null || true; rm -rf "$root"' EXIT
real_rad=$(command -v rad)
export HOME=$root/alice RAD_HOME=$root/alice/.radicle GIT_CONFIG_GLOBAL=$root/gitconfig
export RAD_PASSPHRASE=example RAD_BACKUP_PASSPHRASE=an-example-passphrase SSH_AUTH_SOCK=
# A socket from the user's shell would reach the real node
unset RAD_SOCKET RAD_KEYGEN_SEED XDG_STATE_HOME NO_COLOR CLICOLOR_FORCE
unset RAD_BACKUP_DIR RAD_BACKUP_TIER RAD_BACKUP_PASSPHRASE_FILE
mkdir -p "$HOME/backups" "$root/bin" "$root/seeds"
git config --file "$GIT_CONFIG_GLOBAL" user.name alice
git config --file "$GIT_CONFIG_GLOBAL" user.email alice@example.com

# A key's NID, from a home made only for it
new_nid() {
  RAD_HOME=$root/key-$1 rad auth --alias "$1" </dev/null >/dev/null 2>&1 || true
  RAD_HOME=$root/key-$1 rad self --did | sed 's/did:key://'
}
first=$(new_nid first) second=$(new_nid second)

rad auth --alias alice </dev/null >/dev/null 2>&1 || true   # fails only to reach an ssh-agent
python3 - "$RAD_HOME/config.json" "$first" "$second" <<'PY'
import json, sys
path, *seeds = sys.argv[1:]
config = json.load(open(path))
config["preferredSeeds"] = [f"{nid}@127.0.0.1:1" for nid in seeds]
config["node"].update(connect=[], peers={"type": "static"})
json.dump(config, open(path, "w"))
PY
rad follow "$first" --alias bob >/dev/null
for repo in example-app:--private example-tool:--private notes:--public website:--public; do
  name=${repo%%:*}
  git init -q -b master "$root/$name"
  git -C "$root/$name" commit -q --allow-empty -m "feat: begin"
  (cd "$root/$name" && rad init --name "$name" --description "An example" \
    --default-branch master "${repo##*:}" --no-confirm </dev/null >/dev/null 2>&1)
  rid=$(rad inspect --rid "$root/$name")
  z=${rid#rad:}
  if [ "${repo##*:}" = --private ]; then
    rad id update --repo "$rid" --title "Share it" --description "With two nodes" \
      --allow "did:key:$first" --allow "did:key:$second" --no-confirm </dev/null >/dev/null
  fi
  rad inspect --identity "$rid" >"$root/identity-$z"
  for nid in "$first" "$second"; do
    mkdir -p "$root/seeds/$nid"
    cp -R "$RAD_HOME/storage/$z" "$root/seeds/$nid/$z"
  done
done

# The restore's network. tests/end_to_end.rs has the same stand-in, with every way to fail.
cat >"$root/bin/rad" <<SH
#!/bin/sh
root=$root
case "\$1 \$2" in
"node start") touch "\$root/up"; until [ -S "\$root/s" ]; do sleep 0.01; done ;;
"node stop") rm -f "\$root/up" ;;
"node status") grep -o 'z6Mk[A-Za-z0-9]*@' "\$RAD_HOME/config.json" | sort -u | sed 's/\(.*\)@/│ \1 ✓/' ;;
"node routing") for nid in $first $second; do echo "{\"rid\":\"\$4\",\"nid\":\"\$nid\"}"; done ;;
"seed rad:"*) ;;
"inspect rad:"*) cat "\$root/identity-\${2#rad:}" ;;
"sync rad:"*)
  z=\${2#rad:}
  [ -e "\$RAD_HOME/storage/\$z" ] || cp -R "\$root/seeds/\$5/\$z" "\$RAD_HOME/storage/\$z"
  echo "🌱 Fetched from \$5" ;;
*) exec $real_rad "\$@" ;;
esac
SH
chmod +x "$root/bin/rad"
python3 - "$root/up" "$root/s" <<'PY' &
import os, socket, sys, time
up, path = sys.argv[1:]
listening = None
while True:
    if os.path.exists(up) != (listening is not None):
        if listening:
            listening.close()
            os.unlink(path)
            listening = None
        else:
            listening = socket.socket(socket.AF_UNIX)
            listening.bind(path)
            listening.listen()
    time.sleep(0.01)
PY
listener=$!

# Runs a command on a terminal of its own, since rad-backup prints colour only there. Without
# RAD_HOME, which the user's own shell seldom sets and the printed commands would then repeat.
on_a_terminal() { env -u RAD_HOME script -qec "$1" /dev/null </dev/null; }

draw() {
  local name=$1 esc
  esc=$(printf '\033')
  # The throwaway home reads as ~, as it would in the user's own
  sed -e 's/\r$//' -e "s#$HOME#~#g" "$root/$name.ansi" >"$root/$name.clean"
  sed "s/${esc}\[[0-9;]*[mK]//g" "$root/$name.clean" >"$here/example-$name.txt"
  # Bytes, not characters, so mawk and gawk draw the same picture
  LC_ALL=C awk -v wrap=100 -v indent=2 -f "$here/ansi-to-svg.awk" "$root/$name.clean" \
    >"$here/example-$name.svg"
  echo "wrote docs/example-$name.svg"
}

# With the node up, as on most machines
touch "$root/up"
until [ -S "$root/s" ]; do sleep 0.01; done
RAD_SOCKET=$root/s on_a_terminal "'$tool' --output '$HOME/backups/'" >"$root/backup.ansi"
rm "$root/up"
draw backup
archive=$(ls "$HOME"/backups/*.age)
mv "$RAD_HOME" "$root/old-machine"
RAD=$root/bin/rad PATH=$root/bin:$PATH RAD_SOCKET=$root/s \
  on_a_terminal "'$tool' restore '$archive'" >"$root/restore.ansi" || { cat "$root/restore.ansi"; exit 1; }
draw restore
