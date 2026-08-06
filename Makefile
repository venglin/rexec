SRCS	= rexec.c vnode_if.h
KMOD	= rexec
KO	= ${KMOD}.ko
KLDMOD	= t
MAN	= rexec.4

KLDLOAD		= /sbin/kldload
KLDUNLOAD	= /sbin/kldunload

load: ${KO}
	${KLDLOAD} -v ./${KO}

unload: ${KO}
	${KLDUNLOAD} -v -n ${KMOD}

.include <bsd.kmod.mk>

#
# This module is built against internal exec KPIs that have changed between
# point releases of a stable branch, so a source tree that does not match the
# running kernel produces a module that compiles and then breaks execve(2) on
# every process.  Refuse to build in that case.  Set NO_KERNEL_VERSION_CHECK
# when building for a kernel other than the running one.
#
.if !defined(NO_KERNEL_VERSION_CHECK) && !defined(KERNBUILDDIR)
_RUNNING_OSRELDATE!=	/sbin/sysctl -n kern.osreldate 2>/dev/null || echo 0
_SRC_OSRELDATE!=	awk '/^\#define[[:space:]]*__FreeBSD_version/ {print $$3}' \
			${SYSDIR}/sys/param.h 2>/dev/null || echo 0
.if ${_RUNNING_OSRELDATE} != 0 && ${_SRC_OSRELDATE} != 0 && \
    ${_RUNNING_OSRELDATE} != ${_SRC_OSRELDATE}
.error ${SYSDIR} is __FreeBSD_version ${_SRC_OSRELDATE}, the running kernel is ${_RUNNING_OSRELDATE}. Update the source tree to match the running kernel, or set NO_KERNEL_VERSION_CHECK=yes to build anyway.
.endif
.endif
