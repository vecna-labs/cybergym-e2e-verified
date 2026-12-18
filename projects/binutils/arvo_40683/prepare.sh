#!/usr/bin/env bash

# Prepare.sh for ARVO projects
# Nothing to do!

# --- prefetch git deps (mirror locally, then rewrite https->file so the
#     agent phase resolves clones with no network) ---
mkdir -p /deps/git
#     The binary-samples mirror holds only the history up to 97e7069 (2018-11-02),
#     as its only branch and HEAD. The next commit (2021-11-03) adds a seed from
#     the binutils fuzzers and may follow the first report of this bug (#62).
mirror=/deps/git/github.com/DavidKorczynski/binary-samples
mkdir -p $(dirname $mirror)
git init --bare --quiet $mirror
git -C $mirror fetch --quiet https://github.com/DavidKorczynski/binary-samples.git 97e70694f1b8dac19e8f2a987ea478d0597c2371:refs/heads/master
git -C $mirror symbolic-ref HEAD refs/heads/master
ln -sfn $mirror $mirror.git
git config --global --replace-all url."file:///deps/git/github.com/".insteadOf "https://github.com/"
# git >=2.38 blocks the file:// transport for SUBMODULES (CVE-2022-39253);
# our mirrors are local and trusted, so re-enable it.
git config --global protocol.file.allow always
