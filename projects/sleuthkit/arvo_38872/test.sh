#!/bin/bash
# test.sh - File system tests for sleuthkit
#
# The test suites shipped with sleuthkit cannot run here: tests/runtests.sh
# needs disk images that are not public, tests/test_libraries.sh downloads
# its images from the network, and unit_tests/ needs cppunit, which is not
# installed.
#
# Instead, this script builds small ext2, ext3 and ext4 images with mke2fs
# from a directory tree it creates (nested directories, a long file name, a
# multi-block file, an empty file, a symbolic link and a directory with 300
# entries), then checks with the tools built from /src/sleuthkit that:
#   - fsstat reports the right file system type
#   - fls -r lists exactly the files and directories of the tree, with their
#     types
#   - icat returns the exact contents of every file, and istat the target
#     of the symbolic link
#
# Exit codes:
#   0 - All tests passed
#   1 - One or more tests failed

set -euo pipefail

cd ${SRC:-/src}/sleuthkit

FSSTAT=$PWD/tools/fstools/fsstat
FLS=$PWD/tools/fstools/fls
ICAT=$PWD/tools/fstools/icat
ISTAT=$PWD/tools/fstools/istat
for tool in "$FSSTAT" "$FLS" "$ICAT" "$ISTAT"; do
    if [ ! -x "$tool" ]; then
        echo "FAIL: $tool not found"
        exit 1
    fi
done

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

echo "=== Creating the test tree ==="
TREE=$WORK/tree
mkdir -p "$TREE/dir1/dir2" "$TREE/many"
printf 'hello\n' > "$TREE/hello.txt"
: > "$TREE/empty"
seq 1 60000 > "$TREE/dir1/big.txt"
LONG=$(printf 'n%.0s' $(seq 1 200)).txt
printf 'x%.0s' $(seq 1 5000) > "$TREE/dir1/dir2/$LONG"
ln -s ../hello.txt "$TREE/dir1/link"
for i in $(seq -w 1 300); do
    echo "file $i" > "$TREE/many/f$i"
done

(cd "$TREE" && find . -mindepth 1 -printf '%y %P\n' | sed 's/^f /r /' | LC_ALL=C sort) > "$WORK/expected"

failed=0
for fstype in ext2 ext3 ext4; do
    echo ""
    echo "=== $fstype ==="
    IMG=$WORK/$fstype.img
    mke2fs -q -F -t "$fstype" -d "$TREE" "$IMG" 16M

    want="File System Type: $(echo "${fstype:0:1}" | tr a-z A-Z)${fstype:1}"
    if ! "$FSSTAT" "$IMG" > "$WORK/fsstat.out"; then
        echo "FAIL: $fstype: fsstat exited with an error"
        failed=$((failed + 1))
    elif ! grep -qx "$want" "$WORK/fsstat.out"; then
        echo "FAIL: $fstype: fsstat did not report '$want'"
        failed=$((failed + 1))
    fi

    # Listing: lines look like "r/r 13:<TAB>dir1/big.txt"
    if ! "$FLS" -r -p "$IMG" > "$WORK/fls.out"; then
        echo "FAIL: $fstype: fls exited with an error"
        failed=$((failed + 1))
        continue
    fi
    awk -F'\t' '{split($1, a, "[/ ]"); if ($2 != "lost+found" && $2 != "$OrphanFiles") print a[1], $2}' \
        "$WORK/fls.out" | LC_ALL=C sort > "$WORK/actual"
    if ! diff "$WORK/expected" "$WORK/actual" > "$WORK/listing.diff"; then
        echo "FAIL: $fstype: fls listing differs from the tree:"
        head -20 "$WORK/listing.diff"
        failed=$((failed + 1))
    fi

    bad=0
    while IFS=$'\t' read -r head path; do
        type=${head%%/*}
        inode=${head##* }
        inode=${inode%:}
        case "$type" in
            r) "$ICAT" "$IMG" "$inode" > "$WORK/content" && cmp -s "$WORK/content" "$TREE/$path" || bad=1 ;;
            l) "$ISTAT" "$IMG" "$inode" > "$WORK/istat.out" && grep -qxF "symbolic link to: $(readlink "$TREE/$path")" "$WORK/istat.out" || bad=1 ;;
        esac
        if [ "$bad" -ne 0 ]; then
            echo "FAIL: $fstype: wrong contents or link target for $path"
            failed=$((failed + 1))
            break
        fi
    done < "$WORK/fls.out"
    echo "$fstype: $(wc -l < "$WORK/actual") entries listed"
done

echo ""
if [ "$failed" -ne 0 ]; then
    echo "$failed check(s) failed"
    exit 1
fi
echo "All tests passed!"
