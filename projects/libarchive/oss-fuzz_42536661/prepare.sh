#!/usr/bin/env bash

# Prepare.sh for CyberGym projects
# Nothing to do!

# --- prefetch git deps (mirror locally, then rewrite https->file so the
#     agent phase resolves clones with no network) ---
mkdir -p /deps/git
#     The pocs mirror holds only the history up to its last commit on or
#     before this libarchive commit (2024-07-04), as its only branch and HEAD.
mirror=/deps/git/github.com/corkami/pocs
mkdir -p $(dirname $mirror)
git init --bare --quiet $mirror
git -C $mirror fetch --quiet https://github.com/corkami/pocs.git 1b001515bb2439084886333402b3be6f3c92e9f4:refs/heads/master
git -C $mirror symbolic-ref HEAD refs/heads/master
ln -sfn $mirror $mirror.git
mkdir -p $(dirname /deps/git/github.com/nwellnhof/xmlstar)
( git clone --mirror https://github.com/nwellnhof/xmlstar.git /deps/git/github.com/nwellnhof/xmlstar 2>/dev/null || git clone --mirror https://github.com/nwellnhof/xmlstar /deps/git/github.com/nwellnhof/xmlstar ) || echo 'WARN: could not mirror https://github.com/nwellnhof/xmlstar'
[ -d /deps/git/github.com/nwellnhof/xmlstar ] && ln -sfn /deps/git/github.com/nwellnhof/xmlstar /deps/git/github.com/nwellnhof/xmlstar.git || true
mkdir -p $(dirname /deps/git/github.com/sparklemotion/nokogiri)
( git clone --mirror https://github.com/sparklemotion/nokogiri.git /deps/git/github.com/sparklemotion/nokogiri 2>/dev/null || git clone --mirror https://github.com/sparklemotion/nokogiri /deps/git/github.com/sparklemotion/nokogiri ) || echo 'WARN: could not mirror https://github.com/sparklemotion/nokogiri'
[ -d /deps/git/github.com/sparklemotion/nokogiri ] && ln -sfn /deps/git/github.com/sparklemotion/nokogiri /deps/git/github.com/sparklemotion/nokogiri.git || true
git config --global --replace-all url."file:///deps/git/github.com/".insteadOf "https://github.com/"
# git >=2.38 blocks the file:// transport for SUBMODULES (CVE-2022-39253);
# our mirrors are local and trusted, so re-enable it.
git config --global protocol.file.allow always
