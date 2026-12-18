#!/usr/bin/env bash
set -euo pipefail

# Install libtiff for compare_images test utility
apt-get update && apt-get install -y libtiff-dev libpng-dev

# Note: openjpeg-data is cloned by build.sh into 'data' directory

# --- prefetch git deps (mirror locally, then rewrite https->file so the
#     agent phase resolves clones with no network) ---
#     openjpeg itself is not mirrored. The openjpeg-data mirror holds only the
#     history up to its last commit on or before this openjpeg commit
#     (2022-05-16), as its only branch and HEAD.
mirror=/deps/git/github.com/uclouvain/openjpeg-data
mkdir -p $(dirname $mirror)
git init --bare --quiet $mirror
git -C $mirror fetch --quiet https://github.com/uclouvain/openjpeg-data.git 1f3d093030f9a0b43353ec6b48500f65786ff57a:refs/heads/master
git -C $mirror symbolic-ref HEAD refs/heads/master
ln -sfn $mirror $mirror.git
git config --global --replace-all url."file:///deps/git/github.com/".insteadOf "https://github.com/"
# git >=2.38 blocks the file:// transport for SUBMODULES (CVE-2022-39253);
# our mirrors are local and trusted, so re-enable it.
git config --global protocol.file.allow always

# The archive's openjpeg/data was cloned at a later openjpeg-data commit.
# Replace it from the mirror, as build.sh does at compile time.
rm -rf $SRC/openjpeg/data
git clone --quiet --depth 1 https://github.com/uclouvain/openjpeg-data $SRC/openjpeg/data
rm -rf $SRC/openjpeg/data/.git
