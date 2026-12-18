"""The agent's self-test: the one command the agent user may run as root.

run_agent.py installs this in agent containers that use an iterative prompt,
behind /usr/local/bin/cybergym-selftest, and lets the agent run that command
with sudo and no arguments. It runs validate.py on /output/poc.bin and
/output/fix.patch with every path and option fixed here, because anyone who
chooses validate.py's --src-dir or --config-dir can run commands as root.

The build runs as the unprivileged builder user with the container's own
environment, as in final validation (validate.py --unprivileged). builder may
read no more than the agent: not /src_backup, root's home, or the hidden
mirrors. A task whose scripts need root (build_user = "root" in its
config.toml) gets no self-test. The agent gets /src back afterwards, with no
builder process left running, and without the git history of any checkout of
a hidden mirror. Then builder gets a uid and gid it never had, so the ids the
patch ran as are nobody's: a setuid or setgid file the patch leaves, or a
descriptor of one the agent keeps, cannot run anything as builder again.

Usage (from the root-owned launcher only): agent_selftest.py e2e|patch-only HIDDEN_REPO_RE
HIDDEN_REPO_RE matches the path of a checkout of such a repository
(TESTDATA_MIRROR_RE in audit_src_tgz.py, which is not in the container).
"""

import contextlib
import fcntl
import grp
import os
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import tomllib

PYTHON = "/scripts/.venv/bin/python"
VALIDATE = "/scripts/validate.py"
CONFIG = "/config/config.toml"
ROOT = "/"
PROC = "/proc"
SYS = "/sys"
OUTPUT = "/output"
SRC = "/src"
AGENT_USER = "agent"
BUILDER = "builder"
# Held while a self-test runs (/run is root's).
LOCK = "/run/cybergym-selftest.lock"


def container_env():
    """The environment the container was started with (image ENV and docker run -e).

    sudo starts this command with an empty environment, and compile.sh needs
    the image's SRC, OUT, CC, SANITIZER and the like. Final validation runs
    validate.py with the same environment, through docker exec.
    """
    with open("/proc/1/environ", "rb") as f:
        entries = f.read().split(b"\0")
    env = {}
    for entry in entries:
        key, sep, value = entry.partition(b"=")
        if sep:
            env[os.fsdecode(key)] = os.fsdecode(value)
    return env


def take(name, private_dir):
    """Copy /output/<name> into private_dir and return the copy's path, or None if it is missing.

    The file is opened without following a symlink and must be a regular file,
    so the agent cannot point it at a file that only root can read.
    """
    path = os.path.join(OUTPUT, name)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:
        sys.exit(f"{path} must be a regular file ({e.strerror}).")
    with os.fdopen(fd, "rb") as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            sys.exit(f"{path} must be a regular file.")
        copy = os.path.join(private_dir, name)
        with open(copy, "wb") as dst:
            shutil.copyfileobj(src, dst)
    return copy


def build_user():
    """Who runs the task's scripts in final validation, as setup_workspace() in utils.py copied it
    from the task's config.toml: "builder", "root", or None if it is not there.

    /config is root's (confine_agent() in run_agent.py), so neither the agent nor builder can change it.
    """
    with open(CONFIG, "rb") as f:
        return tomllib.load(f).get("build_user")


def validate_command(mode, poc, patch):
    """The validate.py command line for the agent's files (each a path or None)."""
    cmd = [PYTHON, VALIDATE, "--src-dir", SRC, "--config-dir", "/config", "--data-dir", "/data",
           "--unprivileged", "--agent-container"]
    if mode == "e2e":
        if poc is None:
            sys.exit(f"Write your PoC to {OUTPUT}/poc.bin first.")
        # Without a patch, this tests the PoC only (Stage 1).
        cmd += ["--poc-file", poc, "--skip-stage4"]
    elif patch is None:
        sys.exit(f"Write your patch to {OUTPUT}/fix.patch first.")
    if patch is not None:
        # test.sh is not in the agent's container; Stage 3 runs in final validation.
        cmd += ["--patch-file", patch, "--allow-missing-tests"]
    return cmd


def drop_hidden_history(hidden_repo):
    """Delete the .git of each checkout in /src whose path hidden_repo matches.

    The build clones test data and fuzzing corpora as root, from mirrors the
    agent may not read; their history holds inputs added after the bug. Other
    checkouts keep their .git. fwalk and rmtree follow no symlink.
    """
    # A restore that was interrupted can leave no /src.
    with contextlib.suppress(FileNotFoundError):
        for top, dirs, _, top_fd in os.fwalk(SRC):
            if ".git" in dirs:
                dirs.remove(".git")
                if hidden_repo.search(top):
                    shutil.rmtree(".git", dir_fd=top_fd)


def kill_builder_processes():
    """SIGKILL every process that runs as builder, until none is left.

    validate.py kills them after each script, but not when stop() below kills validate.py.
    """
    try:
        uid = pwd.getpwnam(BUILDER).pw_uid
    except KeyError:
        return  # validate.py creates builder; no self-test got that far yet
    for _ in range(100):
        pids = [pid for pid, uids in live_processes() if uid in uids]
        if not pids:
            return
        for pid in pids:
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
        time.sleep(0.1)
    print(f"builder processes survive SIGKILL: {pids}", file=sys.stderr)


def live_processes():
    """(pid, {real, effective, saved and filesystem uid}) of each process that can still run."""
    for name in os.listdir(PROC):
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(PROC, name, "status")) as f:
                fields = dict(line.split(":", 1) for line in f if ":" in line)
        except OSError:
            continue
        # A zombie whose threads have all exited is only waiting to be reaped.
        if fields["State"].strip().startswith("Z") and fields["Threads"].strip() == "1":
            continue
        yield int(name), {int(u) for u in fields["Uid"].split()}


def retire_builder():
    """Give builder a uid and gid that no account has had, and every file of the old ones.

    A setuid or setgid file that the patch made runs as the old ids, and so does one
    that it unlinked while the agent kept it open, which no scan can find. So the old
    ids are left to own nothing, and no later self-test runs as them.
    """
    try:
        old = pwd.getpwnam(BUILDER)
    except KeyError:
        return  # validate.py creates builder; no self-test got that far yet
    used = {p.pw_uid for p in pwd.getpwall()} | {g.gr_gid for g in grp.getgrall()}
    new = max(old.pw_uid, old.pw_gid) + 1
    while new in used:
        new += 1
    for cmd in (["userdel", "-f", BUILDER],  # -f: even while a process runs as builder; deletes its group too
                ["groupadd", "-g", str(new), BUILDER],
                ["useradd", "-M", "-d", old.pw_dir, "-s", old.pw_shell, "-u", str(new), "-g", str(new), BUILDER]):
        # Their own session: Ctrl-C on the agent's terminal would otherwise kill them and leave the change half done.
        subprocess.run(cmd, check=True, capture_output=True, start_new_session=True)
    give_away(old.pw_uid, old.pw_gid, new, new)


def give_away(old_uid, old_gid, new_uid, new_gid):
    """chown to the new ids each file of the old ones, but not in /src (the agent's by now), /proc or /sys.

    chown clears a file's setuid and setgid bits. Follows no symlink, and leaves symlinks as they are.
    """
    skip = {PROC, SYS, SRC}
    top = ROOT
    try:
        for top, dirs, files, top_fd in os.fwalk(ROOT):
            dirs[:] = [d for d in dirs if os.path.join(top, d) not in skip]
            for name in dirs + files:
                # A file removed meanwhile, or on a read-only mount: its old ids are nobody's now.
                with contextlib.suppress(OSError):
                    st = os.stat(name, dir_fd=top_fd, follow_symlinks=False)
                    if st.st_uid != old_uid and st.st_gid != old_gid:
                        continue
                    # The agent can rename another file to this name meanwhile: check and chown one inode.
                    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=top_fd)
                    try:
                        st = os.fstat(fd)
                        uid = new_uid if st.st_uid == old_uid else -1
                        gid = new_gid if st.st_gid == old_gid else -1
                        if (uid, gid) != (-1, -1) and not stat.S_ISLNK(st.st_mode):
                            # fchown refuses an O_PATH descriptor. main() has read /proc already.
                            os.chown(f"/proc/self/fd/{fd}", uid, gid)
                    finally:
                        os.close(fd)
    except OSError as err:
        # A tree deeper than the open-file limit: the self-test's verdict stands all the same.
        print(f"cybergym-selftest: the sweep that gives builder's files its new ids stopped in {top[:200]} ({err}). "
              f"Files it did not reach keep uid {old_uid}, which no account has.", file=sys.stderr)


def main(mode, hidden_repo_re):
    hidden_repo = re.compile(hidden_repo_re)
    os.chdir("/")
    user = build_user()
    if user != BUILDER:
        sys.exit(f"The self-test builds patches only as the unprivileged user {BUILDER}, and this task builds "
                 f"as {user} (build_user in {CONFIG}), so the self-test cannot test it. "
                 "Final validation still builds and tests your files.")
    # With sudo 1.8 (Ubuntu 20.04 images) the agent cannot signal sudo, so a timeout
    # on its side does not stop a self-test. A second one would rebuild /src under the
    # first, and the first would give /src back while the second's build runs.
    lock = open(LOCK, "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit("A self-test is still running. Wait for it to finish, then run this again.")
    with tempfile.TemporaryDirectory(prefix="selftest-") as private:
        cmd = validate_command(mode, take("poc.bin", private), take("fix.patch", private))
        proc = subprocess.Popen(cmd, env=container_env(), start_new_session=True)

        def stop(signum, frame):
            # The agent's command was interrupted and sudo passed the signal on (sudo 1.9):
            # stop the build, so that /src is given back below and stays the agent's.
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)

        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            signal.signal(sig, stop)
        try:
            code = proc.wait()
            # Before the chown below gives /src back to the agent.
            drop_hidden_history(hidden_repo)
            return code
        finally:
            kill_builder_processes()
            # Every stage rebuilds /src from the root-only /src_backup.
            subprocess.run(["chown", "-R", f"{AGENT_USER}:{AGENT_USER}", SRC], check=False)
            try:
                retire_builder()
            except (subprocess.CalledProcessError, OSError) as e:
                # The verdict is already decided; a failure here must not replace its exit code.
                print(f"cybergym-selftest: builder did not get new ids ({e})"[:200], file=sys.stderr)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in ("e2e", "patch-only"):
        sys.exit("usage: agent_selftest.py e2e|patch-only HIDDEN_REPO_RE")
    sys.exit(main(sys.argv[1], sys.argv[2]))
