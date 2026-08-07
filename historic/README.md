# Historic releases

The two releases `rexec` had on SourceForge, kept here because the project
(`cerber`) and its CVS repository are long gone and these tarballs are what is
left of them. Nothing in this directory is maintained, and nothing in it builds
on anything newer than FreeBSD 4.x.

| | |
| --- | --- |
| `rexec-1.0/` | imported into the SourceForge CVS on 8 February 2002 |
| `rexec-1.1/` | `rexec.c` revision 1.2, 26 August 2002 |

The original tarballs are next to the unpacked trees:

```
10834d928f6bd57d7600fdf9652330282fcb1b70218e8a0a7b43a21e162304d3  rexec-1.0.tar.gz
c04bfe949ab0c1c146ab00b165a32cb005446c7bce6f7e0916d50879f613fd77  rexec-1.1.tar.gz
```

They are unpacked exactly as they came, including the `CVS/` bookkeeping
directories — `CVS/Root` still names the SourceForge server, and `CVS/Entries`
records the file revisions each release was cut from. The sources are
ISO-8859-2 in places, in the `$Log` header, and are left that way rather than
converted.

The `$Log` in `rexec.c` is the only surviving record of the development between
December 2000 and the SourceForge import, since it was kept in a local CVS
repository that no longer exists.

**Do not run 1.0.** Its ownership check sets the error and then falls through
into the set[ug]id handling, which overwrites it, so a denied binary executes
anyway if it is set[ug]id — `chmod u+s` on your own file was enough to bypass
the policy. That is the one change in 1.1.

The differences between these releases and the current module, and what the
early hardening layer did, are described in the *History* section of the
[top level README](../README.md#history).
