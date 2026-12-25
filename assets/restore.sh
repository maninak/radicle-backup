#!/bin/sh
#
# Restore a Radicle home from the extracted contents of a rad-backup archive.
#
# Run it from the directory this file is in, after extracting the archive:
#
#     sh restore.sh [target-home]
#
# The target home defaults to $RAD_HOME, then to $HOME/.radicle. It needs `git` and a POSIX
# shell, and uses `jq` when present to restore each repository's HEAD.
#
# `rad-backup restore` does the same and also checks your restored repositories against the
# network, which this script cannot do.

set -eu

# `echo` in dash and some other shells turns a backslash in a path or value into an escape
say() {
	printf '%s\n' "$*"
}

RAD_HOME="${1:-${RAD_HOME:-$HOME/.radicle}}"

if [ ! -f manifest.json ]; then
	say "run this from the directory the archive was extracted into" >&2
	exit 1
fi

# `-L` as well, because a dangling symlink at the key's name fails `-e`, and the `cp` below
# would follow it and write the private key outside the home
if [ -e "$RAD_HOME/keys/radicle" ] || [ -L "$RAD_HOME/keys/radicle" ]; then
	say "$RAD_HOME already holds an identity; move it aside first" >&2
	exit 1
fi

# `cp` and `mkdir -p` follow a symlink, so a link at any name this writes would redirect the
# archive, private key included, outside the home. A link is refused and never removed.
# `$RAD_HOME` itself may be a link, because pointing it at another disk is deliberate.
for name in keys node storage keys/radicle.pub config.json \
	node/policies.db node/notifications.db node/node.db; do
	if [ -L "$RAD_HOME/$name" ]; then
		say "$RAD_HOME/$name is a symlink, so restoring would write through it;" \
			"move it aside first" >&2
		exit 1
	fi
done

# The rule `rad-backup restore` applies. A home without its key still holds repositories and
# policies, and an archive written over them takes away whatever is newer there. A folder that
# cannot be listed counts as full.
holds=""
for name in storage node; do
	if [ -e "$RAD_HOME/$name" ] && [ -n "$(ls -A "$RAD_HOME/$name" 2>&1)" ]; then
		holds="$holds $name"
	fi
done
for name in config.json keys/radicle.retired*; do
	# Without a match the pattern itself comes back, and no file has that name
	for path in "$RAD_HOME"/$name; do
		if [ -e "$path" ] || [ -L "$path" ]; then
			holds="$holds ${path#"$RAD_HOME"/}"
		fi
	done
done
if [ -n "$holds" ]; then
	say "$RAD_HOME is not empty, and restoring would write over what is there:$holds" >&2
	say "restore into a new folder instead: sh restore.sh <new-folder>" >&2
	exit 1
fi

say "restoring into $RAD_HOME"
mkdir -p "$RAD_HOME/keys" "$RAD_HOME/node" "$RAD_HOME/storage"

# The identity. The umask applies before the bytes are written, so the key is never readable by
# anyone else.
(umask 077 && cp keys/radicle "$RAD_HOME/keys/radicle")
cp keys/radicle.pub "$RAD_HOME/keys/radicle.pub"
chmod 644 "$RAD_HOME/keys/radicle.pub"
# An archive may include no config.json, and under `set -e` a bare `cp` would abort the
# restore after the key had been written
[ -f config.json ] && cp config.json "$RAD_HOME/config.json"

[ -f node/policies.db ] && cp node/policies.db "$RAD_HOME/node/policies.db"
[ -f node/notifications.db ] && cp node/notifications.db "$RAD_HOME/node/notifications.db"
[ -f node/node.db ] && cp node/node.db "$RAD_HOME/node/node.db"

# Whether the archive includes any repositories, so an identity-only restore skips the git
# warning below
bundles=""
for bundle in repos/*.bundle; do
	[ -e "$bundle" ] || break
	bundles=yes
	break
done

# The `fetch.fsckObjects` below reaches a bundle only from git 2.46. An older git ignores it
# and stores the objects unchecked, so this warns once, as `rad-backup restore` does.
#
# The version is the first word starting with a digit, because distributions append their own
# tails (`2.51.0.windows.1`, `2.39.5 (Apple Git-154)`).
git_said=$(git --version 2>/dev/null || true)
git_version=""
for word in $git_said; do
	case "$word" in
	[0-9]*)
		git_version=$word
		break
		;;
	esac
done
# A number with no dot is unreadable, because `${v#*.}` returns the whole value when there is
# nothing to strip and a bare `2` would read as 2.2
git_major=""
git_minor=""
if [ "$git_version" != "${git_version#*.}" ]; then
	git_major=${git_version%%.*}
	git_minor=${git_version#*.}
	git_minor=${git_minor%%.*}
fi
# The unreadable arm matches any character a number may not hold, because a release
# candidate's `46-rc0` would make `-lt` fail with "Illegal number". Neither half holds a
# colon, so the separator is exempt.
case "$git_major:$git_minor" in
*[!0-9:]* | :* | *:)
	# Git printing nothing means git is missing, and the next git call reports that clearly
	if [ -n "$bundles" ] && [ -n "$git_said" ]; then
		say "the version of git could not be read, so it is not known whether the objects" >&2
		say "inside each bundle were checked on the way in" >&2
	fi
	;;
*)
	if [ -n "$bundles" ] && { [ "$git_major" -lt 2 ] ||
		{ [ "$git_major" -eq 2 ] && [ "$git_minor" -lt 46 ]; }; }; then
		say "this git does not check the objects inside a bundle it fetches from, so the" >&2
		say "repositories below are written without that check; git 2.46 or newer runs it" >&2
	fi
	;;
esac

# `fetch.fsckObjects`, as `rad-backup restore` does, because nothing else validates a bundle and
# one can carry a tree entry named `.git`. Old imported history carries the faults named here
# and no git acts on them, so they only warn.
set -- -c fetch.fsckObjects=true
for id in badDate badDateOverflow badEmail badName badTimezone missingEmail \
	missingNameBeforeEmail missingSpaceBeforeDate missingSpaceBeforeEmail multipleAuthors \
	zeroPaddedDate zeroPaddedFilemode; do
	set -- "$@" -c "fetch.fsck.$id=warn"
done

restored=0
failed=""
for bundle in repos/*.bundle; do
	[ -e "$bundle" ] || break
	rid=$(basename "$bundle" .bundle)
	# An id is letters and digits and nothing else, as `rad-backup` also enforces. The glob
	# already keeps `..` out, and this check keeps it out if ids are ever read from manifest.json.
	case "$rid" in
	'' | *[!A-Za-z0-9]*)
		say "skipping $bundle: '$rid' is not a repository id" >&2
		continue
		;;
	esac
	target="$RAD_HOME/storage/$rid"
	# One bad repository must not cost the ones after it. A half-made folder goes, because `rad`
	# would read it as a repository with no history.
	if ! git init --bare --quiet "$target" ||
		! git --git-dir "$target" "$@" \
			fetch --quiet --force "$(pwd)/$bundle" 'refs/*:refs/*'; then
		say "$rid could not be restored, and git says why above" >&2
		rm -rf "$target"
		failed="$failed $rid"
		continue
	fi
	# Only the node's name and DID come back, the allowlist `rad-backup restore` applies. Git
	# RUNS some config values (`core.pager`, `core.fsmonitor`, `ext::` urls), and an archive
	# is a file somebody handed you. `--no-includes` stops `include.path` reaching elsewhere.
	if [ -f "repos/$rid.config" ]; then
		if git config --no-includes --file "repos/$rid.config" --list >/dev/null 2>&1; then
			for key in user.email user.name; do
				value=$(git config --no-includes --file "repos/$rid.config" \
					--get "$key" 2>/dev/null) || continue
				# A key with no value prints nothing, and would come back as an empty name
				[ -n "$value" ] || continue
				git --git-dir "$target" config "$key" "$value" 2>/dev/null ||
					say "skipping $key for $rid: git would not take that value" >&2
			done
			# Names every key left out, except those a fresh repository writes about this
			# disk. `--name-only` needs git 2.19, and an older git reports nothing here.
			init_writes='core\.(bare|filemode|ignorecase|logallrefupdates'
			init_writes="$init_writes|precomposeunicode|repositoryformatversion|symlinks)"
			left_out=$(git config --no-includes --file "repos/$rid.config" \
				--list --name-only 2>/dev/null |
				grep -vxE "user\.(name|email)|$init_writes|extensions\.(compat)?objectformat" ||
				[ $? -eq 1 ])
			if [ -n "$left_out" ]; then
				say "$rid: git runs what a repository config tells it to, and this" \
					"archive is vouched for by nobody, so these were left out:" >&2
				say "$left_out" | sed 's/^/  /' >&2
			fi
		else
			say "the config in the archive for $rid could not be read, so it came back" \
				"without its name and DID" >&2
		fi
	fi

	if ! command -v jq >/dev/null 2>&1; then
		say "jq is not installed, so $rid came back without its HEAD" >&2
	else
		head=$(jq -r --arg rid "rad:$rid" \
			'.repos[] | select(.rid==$rid) | .head // empty' manifest.json)
		# `symbolic-ref` takes no `--` and stores what it is handed, so `-d` reaches git as
		# a flag and `refs/../../evil` writes outside the repository. A HEAD needs `refs/`
		# and a valid refname, the same set `rad-backup` refuses.
		case "$head" in
		'') ;;
		*[[:cntrl:]]* | *..* | */.* | *//* | */ | *.lock | *.lock/* \
		| *' '* | *'~'* | *'^'* | *':'* | *'?'* | *'*'* | *'['* | *\\*)
			say "skipping HEAD for $rid: '$head' does not name a ref" >&2 ;;
		refs/?*) git --git-dir "$target" symbolic-ref HEAD "$head" ;;
		*) say "skipping HEAD for $rid: '$head' does not name a ref" >&2 ;;
		esac
	fi

	restored=$((restored + 1))
done

case "$restored" in
1) counted="1 repository" ;;
*) counted="$restored repositories" ;;
esac
# The home as one shell word, so a pasted command survives a `'` in the path
home_word="RAD_HOME='$(printf '%s' "$RAD_HOME" | sed "s/'/'\\\\''/g")'"
if [ -f node/policies.db ]; then
	say "restored the identity, its policies and $counted"
elif grep -q '"policy"' policies.json 2>/dev/null; then
	say "restored the identity and $counted"
	say "its policies are not restored yet, because this archive has them only in policies.json." \
		"Run \`export $home_word\`, then follow step 2 of RESTORE.md" >&2
else
	say "restored the identity and $counted. This archive included no policies"
fi
if [ "$restored" -gt 0 ]; then
	say
	say "to see your issues and patches again, run this once:"
	say "    $home_word rad cob migrate"
	say "and then this for each repository:"
	say "    $home_word rad issue cache --repo <rid>"
	say "    $home_word rad patch cache --repo <rid>"
fi
if [ "$restored" -gt 0 ]; then
	say
	say "before you start the node or write in a repository, clone it into a new, empty home"
	say "and compare. Step 4 of RESTORE.md shows how. If the network has newer work of yours,"
	say "starting the node on this copy can make your sigrefs, the signed list of what you"
	say "publish, diverge for good."
fi
say
say "never run two nodes with this key at once."
say
say "when you are done, delete the folder this script is in. Your private key is in it."
if [ -n "$failed" ]; then
	say >&2
	say "these repositories could not be restored. The archive still has them:" >&2
	for rid in $failed; do
		say "    rad:$rid" >&2
	done
	exit 3
fi
