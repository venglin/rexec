# rexec

Restrictive `execve()` kernel module for FreeBSD.

`rexec` intercepts `execve(2)` and `fexecve(2)` and refuses to run binaries
owned by unprivileged users. It is meant for multi-user systems (shared
shells, hosting, jump hosts) where users should be limited to the software the
administrator has installed, and where every execution attempt should be
logged.

Supported releases: **FreeBSD 13.x and 14.x**.

> **The module must be built against the source tree of the kernel it will run
> on.** It uses internal kernel interfaces, and those have changed *inside* the
> 14 branch: `exec_copyin_args()` lost an argument in 14.4. Building against a
> mismatched `/usr/src` produces a module that compiles cleanly and then breaks
> `execve(2)` for every process on the system. Both the build and the module
> itself now refuse to proceed on a mismatch — see
> [Kernel version matching](#kernel-version-matching).

## How the policy works

A process is **exempt** — nothing is checked or denied — when either

* its real UID is 0, or
* its group set contains `security.rexec.exec_group` (666 by default).

The real UID is used deliberately: a set-user-ID binary executed by a normal
user must not become a way of running arbitrary code.

Every other process is **restricted**:

1. The file to be executed is looked up and its owner compared against
   `security.rexec.max_bin_uid` (999 by default). A file owned by a higher UID
   is refused with `EACCES`.
2. All `LD_*` variables are removed from the environment, so that a user
   cannot preload its own shared object into a binary it is allowed to run.
3. The attempt is logged according to `security.rexec.logall` and
   `security.rexec.logargs`.

The default limits assume that system UIDs are below 1000 and real users are
above it, i.e. users may run everything that came with the system or with a
package, and nothing they have produced themselves.

```
rexec: Permission denied: [/home/user/exploit] ./exploit -v (called by sh [4711]) (uid=1001, gid=1001, euid=1001, egid=1001)
```

## Tunables

All of them are `sysctl(8)` variables and `loader.conf(5)` tunables.

| Variable | Default | Meaning |
| --- | --- | --- |
| `security.rexec.exec_group` | 666 | Group exempt from the policy |
| `security.rexec.max_bin_uid` | 999 | Highest UID a binary may be owned by |
| `security.rexec.logall` | -1 | `<0` log denials only, `0` log restricted users, `>0` log everything |
| `security.rexec.logargs` | 1 | Include the argument vector in the log line |

The compile time defaults for the first two can be changed without editing the
source:

```sh
make CFLAGS+="-DREXEC_EXEC_GROUP=0 -DREXEC_MAX_BIN_UID=999"
```

## Kernel version matching

`rexec` replaces entries in the system call table and reimplements the body of
`sys_execve()`, so it is bound to kernel internals that are not part of any
stable KBI. Two guards make a mismatch impossible to hit silently:

* **At build time** the `Makefile` compares `kern.osreldate` with
  `__FreeBSD_version` of `${SYSDIR}` and refuses to build:

  ```
  make: /usr/src/sys is __FreeBSD_version 1404000, the running kernel is 1403000.
  Update the source tree to match the running kernel, ...
  ```

  Override with `make NO_KERNEL_VERSION_CHECK=yes` when building for a kernel
  other than the running one.

* **At load time** the module compares the same two values and refuses to
  load if they describe different releases:

  ```
  rexec: built against FreeBSD 1403000, running kernel is 1404000, refusing to load.
  ```

  This one is deliberately not overridable at run time, only by building with
  `-DREXEC_NO_VERSION_CHECK`.

Rebuild the module whenever you update the kernel.

## Building and installing

The kernel source tree has to be present in `/usr/src` (or `SYSDIR` pointed at
it), and it must match the running kernel.

```sh
make
make install          # rexec.ko into /boot/modules, rexec.4 into the man tree
kldload rexec
```

To load it at boot, add to `/boot/loader.conf`:

```
rexec_load="YES"
security.rexec.exec_group="0"
security.rexec.max_bin_uid="999"
```

Unloading drains the hooked system calls first and returns `EBUSY` if a thread
is still executing an image; in that case simply retry:

```sh
kldunload rexec
```

A ready to use port skeleton lives in [`port/security/rexec-kmod`](port/security/rexec-kmod).
Copy it into your ports tree (or a local overlay) and build it as usual:

```sh
cp -R port/security/rexec-kmod /usr/ports/security/
cd /usr/ports/security/rexec-kmod && make makesum && make install
```

`make makesum` is needed because the distinfo is generated from the GitHub
release tarball of the tagged version.

## Documentation

`rexec.4` is the reference manual: `man 4 rexec` after `make install`, or
`mandoc rexec.4 | less` from the source tree.

## What it does not do

`rexec` is a hardening measure, not a security boundary. Known limits, all
documented in more detail in the CAVEATS section of the manual page:

* It restricts binaries, not code. A restricted user can still run scripts
  through an installed interpreter, because the file being executed is the
  interpreter.
* Only the native FreeBSD ABI is hooked. A process already running under
  `COMPAT_FREEBSD32` or the Linux emulation uses a different system call table
  and is not covered.
* The owner check and the execution itself perform separate path lookups, so a
  user who can run code that renames files can still race the check. Closing
  this window requires doing the check inside the image activator, i.e. a
  `mac(4)` policy.
* A file system the user controls (`vfs.usermount`, an NFS export without UID
  squashing) defeats the ownership check. Keep `vfs.usermount` at zero.
* Only the file named in the system call is checked. For a `#!` script the
  interpreter is resolved inside the image activator, without another
  `execve()`, so an allowed (system owned) script will run its interpreter even
  if that interpreter belongs to a user. This needs a system owned file naming
  an interpreter in a user writable directory, but it does mean `rexec` cannot
  carry an installation whose `/usr/local/bin` is writable by users.
* With `options AUDIT` in the kernel, successful executions are recorded in the
  audit trail with the internal `EJUSTRETURN` status
  (`return,failure : Unknown error: 201`), because an out of tree module does
  not see the kernel option headers. Build with
  `make KERNBUILDDIR=/usr/obj/usr/src/amd64.amd64/sys/GENERIC` if that matters.

## Changes in 1.3

Version 1.2 does not build on FreeBSD 14 and misbehaves on recent kernels.
This release:

* **Builds on FreeBSD 14.** `NDINIT()` lost its thread argument, `SAVENAME`
  was retired and `NDFREE()` became `NDFREE_PNBUF()`; the compatibility glue
  lives in `rexec.h` and 13.x still builds from the same source.
* **Stops touching user space memory directly.** 1.2 ran `strlen()` and
  `strlcat()` on user pointers while building the log line, and passed a user
  pointer to `log()`. On any kernel with SMAP that is a panic, elsewhere it is
  a page fault waiting to happen. Both hooks now apply the policy to the
  kernel copy produced by `exec_copyin_args()`.
* **Removes the environment race.** 1.2 rewrote the `envp` vector in user
  memory, which a second thread could undo. The `LD_*` variables are now
  dropped from the kernel side copy that is actually used by the exec.
* **Removes the path string race.** The path the policy checks is the kernel
  copy that is then handed to `kern_execve()`, so the caller can no longer
  rewrite the path buffer after the check. The file-level race remains: the
  lookup still happens twice, so renaming files between the two lookups is
  still possible (see *What it does not do*).
* **Hooks `fexecve(2)`**, which 1.2 left open — `fd = open(path, O_EXEC);
  fexecve(fd, ...)` bypassed the module entirely.
* **Locks the vnode** around `VOP_GETATTR()`, which modern kernels assert on.
* **Drains in-flight calls on unload** instead of restoring the system call
  table under running threads, and refuses to unload while it cannot prove
  that nobody is inside the hooks.
* **Sanitises and bounds log lines.** Arguments are truncated to 512
  characters and non-printable characters are replaced, so a process cannot
  forge log entries.
* **Refuses to build or load against the wrong kernel** (see above), which is
  the one failure mode of this design that is not survivable.
* Adds a manual page, a port, `MODULE_VERSION`, and makes the tunables
  settable from `loader.conf`.

## Testing

1.3 was developed and tested in a FreeBSD 14.4-RELEASE virtual machine, both on
the stock `GENERIC` kernel and on one built with `INVARIANTS`, `WITNESS`,
`DEBUG_VFS_LOCKS` and `DIAGNOSTIC`, with the module rebuilt against that kernel
so that it picked up the same options.

Covered: denial of user owned binaries, scripts and symlink chains; allowing
system owned binaries; exemption by UID 0 and by group; `fexecve(2)` in both
directions; `LD_*` scrubbing including the 400-variable, all-`LD_`, first,
last and prefix-collision cases; every `logall`/`logargs` mode; log line
bounding and control character sanitising; `execve(2)` from a multi-threaded
process (the `thread_single()` path); ~1000 concurrent execs; unload with execs
in flight, and reload. No assertion, lock order reversal or memory leak was
observed in any run. The test scripts are not part of the repository.

The `mac(4)`-based alternative mentioned above would remove the remaining
races and cover the foreign ABIs; it is a bigger change than 1.3 set out to
make.

## History

`rexec` was written in December 2000, for FreeBSD 4.2, to protect the shell
server `lagoon.freebsd.lublin.pl` — a multi-user machine where the problem was
exactly the one the module still solves: accounts that need a shell, but have
no business running binaries they brought in themselves.

It has been carried forward across every major release since, which over
twenty-five years has mostly meant chasing the kernel's internals rather than
changing the policy:

| | |
| --- | --- |
| December 2000 | first version, FreeBSD 4.2, `lagoon.freebsd.lublin.pl` |
| 2002–2003 | contributions by Paweł Jakub Dawidek |
| 1.2 | sponsored by [INTEN](http://www.inten.pl/) (Jarosław Granat) |
| 2021 | rebuilt for FreeBSD 13 (`NDINIT()`, `struct sysent` layout) |
| 1.3, 2026 | FreeBSD 14, `fexecve(2)`, no user memory dereferences, drained unload |

The original `execve()` hook was based on work by Zbyszek Sobiecki.

## Licence

Three clause BSD, see [LICENSE](LICENSE).
