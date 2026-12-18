#!/usr/bin/env bash
set -euo pipefail

OUTPUT="src.tgz"
TMPFILE=$(mktemp)  # the list of what to pack
LISTFILE=""  # git's list of one repository, before the repository's path goes in front
UNAUDITED=""  # the name the archive has until it is whole and has passed the audit
GATED=""  # set when the leak check is on
EXCLUDES=()  # tar options that leave the src.tgz of an earlier run, and the archives of other runs, out of a directory that is packed whole
UNTRACKED=()  # files in a repository that git neither tracks nor ignores

cleanup() {
  rm -f "$TMPFILE" ${LISTFILE:+"$LISTFILE"} ${UNAUDITED:+"$UNAUDITED"}
}
trap cleanup EXIT
LISTFILE=$(mktemp)

if [ "$#" -eq 0 ]; then
  echo "Usage: [POC_BIN=<poc.bin> PATCH_DIFF=<patch.diff> [CRASH_LOG=<crash.log>]] $0 <repo_dir1> [repo_dir2 ...]"
  exit 1
fi

# What a killed run could not clean up. Left where it is, a run inside the directory it
# packs would pack it. Only remove files owned by this user whose process has exited, so
# a concurrent pack.sh run in the same directory keeps its in-progress archive. The ones
# kept are left out of what this run packs.
LIVE_UNAUDITED=()
for stale in "$OUTPUT".unaudited.*; do
  [ -e "$stale" ] || continue
  stale_pid="${stale##*.}"
  case "$stale_pid" in
    ''|*[!0-9]*) continue ;;
  esac
  if [ -O "$stale" ] && ! kill -0 "$stale_pid" 2>/dev/null; then
    rm -f "$stale"
  else
    LIVE_UNAUDITED+=("$stale")
  fi
done

# Whether $1 is, under any name, one of the archives kept above.
is_live_unaudited() {
  local live
  for live in ${LIVE_UNAUDITED[@]+"${LIVE_UNAUDITED[@]}"}; do
    if [ "$1" -ef "$live" ]; then
      return 0
    fi
  done
  return 1
}

# The finished archive is audited with scripts/audit_src_tgz.py and deleted if it fails:
# it may hold no build output (--check-build-outputs) and no file named like an answer.
# Leak gate: with POC_BIN and PATCH_DIFF set to the task's answers, the audit also compares
# every file with them and looks into nested archives (--check-content). Such a run leaves
# a src.tgz only if it passes; one that was already there is deleted. Without them only the
# names of the archive's own files are checked (--check-names).
# CRASH_LOG, if the task has a crash.log, is compared with the archive as well.
# AUDIT_FLAGS adds options to that call, split on spaces (e.g. "--allow-name=*/test/data/*";
# "--allow-unscanned=*/tests/*" with the leak check on).
if [ -n "${POC_BIN:-}" ] || [ -n "${PATCH_DIFF:-}" ] || [ -n "${CRASH_LOG:-}" ]; then
  # Once the leak check is asked for, nothing may be called src.tgz that has not passed
  # it, at any moment and however this run ends (an error, a signal, a power cut). So an
  # archive left by an earlier run goes first, and this run's archive is written under
  # another name and only renamed to src.tgz after it has passed.
  if [ -e "$OUTPUT" ]; then
    rm -f "$OUTPUT"
    echo "Removed the $OUTPUT of an earlier run: it has not passed this leak check." >&2
  fi
  GATED=1
  if [ -z "${POC_BIN:-}" ] || [ -z "${PATCH_DIFF:-}" ]; then
    echo "Error: set both POC_BIN and PATCH_DIFF to run the leak check." >&2
    exit 1
  fi
  # A PoC may be the empty file (the empty input crashes); a patch or crash log may not.
  if [ ! -f "$POC_BIN" ]; then
    echo "Error: missing answer file: $POC_BIN" >&2
    exit 1
  fi
  for answer in "$PATCH_DIFF" ${CRASH_LOG:+"$CRASH_LOG"}; do
    if [ ! -s "$answer" ]; then
      echo "Error: missing or empty answer file: $answer" >&2
      exit 1
    fi
  done
fi

if ! tar --version 2>/dev/null | grep -q 'GNU tar'; then
  echo "Error: $0 needs GNU tar (for --sort, --mtime, --owner, --mode)." >&2
  exit 1
fi

# The list of what to pack is NUL-terminated. In a list of lines git quotes every name
# that has a non-ASCII or special character in it ("caf\303\251.c"); tar finds no file
# of that name, leaves it out of the archive and fails.
for filename in "$@"; do
  if [ -d "$filename/.git" ]; then
    echo "Adding files from $filename ..."
    # What git tracks, files added with `git add` and not yet committed included.
    git -C "$filename" ls-files -z -c > "$LISTFILE"
    while IFS= read -r -d '' path; do
      if [ "$filename/$path" -ef "$OUTPUT" ]; then
        # An archive of pack.sh's own that was added to git: as for untracked ones below.
        echo "Note: not packing $filename/$path: it is the $OUTPUT of an earlier run." >&2
      elif [ "${#LIVE_UNAUDITED[@]}" -gt 0 ] && is_live_unaudited "$filename/$path"; then
        # (The count first: a call for each of a large repository's files takes a while.)
        echo "Note: not packing $filename/$path: it belongs to another pack.sh run." >&2
      elif [ -e "$filename/$path" ] || [ -L "$filename/$path" ]; then
        printf '%s\0' "$filename/$path"
      else
        # git still lists a tracked file that was deleted without `git rm` (a leaked file
        # removed by hand, say). It is not in the tree, so it is not packed; tar would fail
        # over it.
        echo "Note: not packing $filename/$path: git lists it, but it is not in the working tree." >&2
      fi
    done < "$LISTFILE" >> "$TMPFILE"
    # Files git neither tracks nor ignores. One can be a fuzzer that a Dockerfile copied into
    # the repository, a generated source, or an answer left in the tree. pack.sh does
    # not guess which: the run stops below, and each has to be added to git or ignored.
    git -C "$filename" ls-files -z -o --exclude-standard > "$LISTFILE"
    while IFS= read -r -d '' path; do
      if [ "$filename/$path" -ef "$OUTPUT" ]; then
        # Run inside the repository it packs, this finds the archive of an earlier run. It
        # holds what has been taken out of the tree since, and the new archive replaces it.
        echo "Note: not packing $filename/$path: it is the $OUTPUT of an earlier run." >&2
      elif [ "${#LIVE_UNAUDITED[@]}" -gt 0 ] && is_live_unaudited "$filename/$path"; then
        # Likewise the archive another run is writing there.
        echo "Note: not packing $filename/$path: it belongs to another pack.sh run." >&2
      else
        UNTRACKED+=("$filename/$path")
      fi
    done < "$LISTFILE"
  elif [ -d "$filename" ]; then
    echo "Warning: No .git found in $filename, adding all files."
    printf '%s\0' "$filename" >> "$TMPFILE"
    dir="$filename"
    while [ "$dir" != "${dir%//}" ]; do dir="${dir%/}"; done  # "dir//" is "dir/" to tar
    front=""
    case "$dir" in -*) front="./" ;; esac  # or find takes the name for one of its options
    if [ -e "$OUTPUT" ]; then
      # As above, for a directory that tar goes through itself: the archive of an earlier
      # run, if it is in there, is excluded by the name tar finds it under.
      find "$front$dir" -samefile "$OUTPUT" -print0 > "$LISTFILE"
      while IFS= read -r -d '' path; do
        path="${path#"$front"}"
        echo "Note: not packing $path: it is the $OUTPUT of an earlier run." >&2
        EXCLUDES+=(--exclude="$path")
      done < "$LISTFILE"
    fi
    for live in ${LIVE_UNAUDITED[@]+"${LIVE_UNAUDITED[@]}"}; do
      [ -e "$live" ] || continue
      # The other run may finish and rename its archive at any moment, find's start
      # included: then find fails, and there is nothing left to exclude.
      find "$front$dir" -samefile "$live" -print0 > "$LISTFILE" || [ ! -e "$live" ]
      while IFS= read -r -d '' path; do
        path="${path#"$front"}"
        echo "Note: not packing $path: it belongs to another pack.sh run." >&2
        EXCLUDES+=(--exclude="$path")
      done < "$LISTFILE"
    done
  elif [ -f "$filename" ]; then
    echo "Adding file $filename ..."
    printf '%s\0' "$filename" >> "$TMPFILE"
  else
    echo "Error: no such file or directory: $filename" >&2
    exit 1
  fi
done

if [ "${#UNTRACKED[@]}" -gt 0 ]; then
  echo "Error: git neither tracks nor ignores these files, so pack.sh cannot tell whether to pack them:" >&2
  printf '  %s\n' "${UNTRACKED[@]}" >&2
  echo "Add each one that belongs in $OUTPUT to git (git add), and ignore the others (.gitignore or .git/info/exclude)." >&2
  exit 1
fi

# Normalize tar headers so they do not reveal which files the task builder touched:
# fixed mtime (2026-04-01), owner 0:0 with no user/group names, mode 0644 or 0755
# (0755 for directories and anything with an exec bit; setuid/setgid/sticky dropped).
# Must match what scripts/audit_src_tgz.py checks.
# Pack source trees, not built ones (the audit refuses build outputs): with one mtime for
# every file, make and ninja treat any shipped object or library as up to date and will
# not recompile edited sources.
# The archive is written under another name and renamed when it is done, so a run in
# which tar fails does not leave half an archive called src.tgz.
# The file is made before tar starts and is excluded by name, for a run that packs the
# directory it is in: a file that turns up there while tar reads the directory makes tar
# fail ("file changed as we read it"), and tar would pack the archive into itself.
# --anchored and --no-wildcards are for the names in EXCLUDES, which are whole paths.
UNAUDITED="$OUTPUT.unaudited.$$"
: > "$UNAUDITED"
tar --sort=name --mtime='@1775001600' --owner=0 --group=0 --numeric-owner \
    --mode='a-st,u=rwX,go=rX' -czf "$UNAUDITED" --exclude-vcs --exclude="$UNAUDITED" \
    --anchored --no-wildcards ${EXCLUDES[@]+"${EXCLUDES[@]}"} --null --files-from "$TMPFILE"

if [ -n "$GATED" ]; then
  CHECKS=(--check-content --poc "$POC_BIN" --patch "$PATCH_DIFF" ${CRASH_LOG:+--crash "$CRASH_LOG"})
else
  CHECKS=(--check-names)
fi
set -f  # AUDIT_FLAGS is split into options; its patterns are for the audit, not the shell
# shellcheck disable=SC2086
if ! python3 "$(dirname "${BASH_SOURCE[0]}")/audit_src_tgz.py" --check-build-outputs "${CHECKS[@]}" \
    ${AUDIT_FLAGS:-} "$UNAUDITED"; then
  if [ -n "$GATED" ]; then
    echo "Error: $OUTPUT failed the leak check and was not kept." >&2
  else
    echo "Error: $OUTPUT failed the audit and was not kept." >&2
  fi
  exit 1
fi
mv -f "$UNAUDITED" "$OUTPUT"
if [ -z "$GATED" ]; then
  echo "Note: leak check skipped. Set POC_BIN and PATCH_DIFF to audit $OUTPUT against the task's answers." >&2
fi
