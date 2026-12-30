/*
 * rexec 1.4
 * noexec mechanism and execve() logging
 *
 * (c) 2000-2026 Przemyslaw Frasunek <przemyslaw@frasunek.com>
 * Based on work by:
 *  (c) 2000 Zbyszek Sobiecki <kodzak@mtl.pl>
 *  (c) 2002-2003 Pawel Jakub Dawidek <nick@garage.freebsd.pl>
 *
 * Version 1.2 Sponsored by INTEN Jaroslaw Granat <http://www.inten.pl/>
 *
 * Version 1.3 targets FreeBSD 13.x and 14.x.  The policy is unchanged, but
 * the implementation no longer touches user space memory directly: both
 * hooks now let the kernel copy the path, the arguments and the environment
 * into kernel memory first (exec_copyin_args(9)) and only then inspect them,
 * which removes a class of races and page faults present in 1.2.  fexecve(2)
 * is intercepted as well, and unloading the module drains in-flight calls
 * instead of hoping for the best.
 *
 * Version 1.4 closes two ways around the policy that 1.3 left open:
 * __mac_execve(), and any of the calls with a NULL path.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/file.h>
#include <sys/imgact.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/syscall.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/syslog.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>
#include <sys/vnode.h>

#include <machine/atomic.h>

#include <security/audit/audit.h>

#include "rexec.h"

static MALLOC_DEFINE(M_REXEC, "rexec", "rexec logging buffers");

/*
 * exec_copyin_args() lost its uio_seg argument in FreeBSD 14.4, that is, in
 * the middle of a stable branch.  Testing __FreeBSD_version would therefore
 * be a trap of its own: the only thing that reliably describes the kernel
 * this module is being built for is the prototype in the tree it is compiled
 * against.  Getting this wrong is not survivable - the kernel reads the
 * segment flag as the argument vector, and every exec on the system fails
 * with EFAULT - so the arity is taken from the declaration itself and the
 * call is made through a matching prototype.
 */
#define	REXEC_COPYIN_ARGS_HAS_SEG					\
	__builtin_types_compatible_p(__typeof__(exec_copyin_args),	\
	    int (struct image_args *, const char *, enum uio_seg,	\
	    char **, char **))

typedef int rexec_copyin_seg_t(struct image_args *, const char *,
    enum uio_seg, char **, char **);
typedef int rexec_copyin_noseg_t(struct image_args *, const char *, char **,
    char **);

static int
rexec_copyin_args(struct image_args *args, const char *fname, char **argv,
    char **envv)
{

	if (REXEC_COPYIN_ARGS_HAS_SEG) {
		/*
		 * fname is NULL for fexecve(2), which is where the
		 * old sys_fexecve() passed UIO_SYSSPACE.
		 */
		return (((rexec_copyin_seg_t *)exec_copyin_args)(args, fname,
		    fname != NULL ? UIO_USERSPACE : UIO_SYSSPACE, argv, envv));
	}

	return (((rexec_copyin_noseg_t *)exec_copyin_args)(args, fname, argv,
	    envv));
}

static u_int	rexec_sysctl_logargs = 1;
static int	rexec_sysctl_logall = -1;
static u_int	rexec_sysctl_exec_group = REXEC_EXEC_GROUP;
static u_int	rexec_sysctl_max_bin_uid = REXEC_MAX_BIN_UID;

/* Saved system call table entries, valid while rexec_hooked is true. */
static sy_call_t	*rexec_orig_execve;
static sy_call_t	*rexec_orig_fexecve;
static sy_call_t	*rexec_orig_mac_execve;
static bool		 rexec_hooked;

/* Whether the running kernel has "options MAC", see rexec_mac_present(). */
static bool		 rexec_mac;

/* Number of threads currently executing inside one of the hooks. */
static volatile u_int	 rexec_busy;

/*
 * Replace every character that is not printable ASCII, so that a process can
 * not forge log lines by putting control characters into its arguments.
 */
static void
rexec_sanitize(char *str)
{
	u_char c;

	for (; *str != '\0'; str++) {
		c = (u_char)*str;
		if (c < 0x20 || c > 0x7e)
			*str = '?';
	}
}

/*
 * Returns true if the credential is subject to the policy.  Note that the
 * real UID is used on purpose: a setuid binary run by an unprivileged user
 * must not be able to hand out the right to execute arbitrary binaries.
 */
static bool
rexec_restricted(struct ucred *cred)
{

	if (cred->cr_ruid == 0)
		return (false);

	if (groupmember((gid_t)rexec_sysctl_exec_group, cred))
		return (false);

	return (true);
}

/*
 * Both of the following return true only when the binary must not be
 * executed.  A lookup failure is not an error here: the real system call is
 * allowed to run and report the condition with the proper errno.
 */
static bool
rexec_deny_path(struct thread *td, const char *path)
{
	struct nameidata nd;
	struct vattr va;
	bool denied;
	int error;

	if (path == NULL)
		return (false);

	REXEC_NDINIT(&nd, LOOKUP, REXEC_NDFLAGS, UIO_SYSSPACE, path, td);
	if (namei(&nd) != 0)
		return (false);

	error = VOP_GETATTR(nd.ni_vp, &va, td->td_ucred);
	denied = (error == 0 && va.va_uid > rexec_sysctl_max_bin_uid);

	REXEC_NDFREE(&nd);
	vput(nd.ni_vp);

	return (denied);
}

static bool
rexec_deny_fd(struct thread *td, int fd)
{
	struct vattr va;
	struct vnode *vp;
	bool denied;
	int error;

	if (fgetvp_exec(td, fd, &cap_fexecve_rights, &vp) != 0)
		return (false);

	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETATTR(vp, &va, td->td_ucred);
	denied = (error == 0 && va.va_uid > rexec_sysctl_max_bin_uid);
	VOP_UNLOCK(vp);
	vrele(vp);

	return (denied);
}

/*
 * Drop every LD_* variable from the environment of a restricted process, so
 * that it can not inject its own code into a binary it is allowed to run.
 * The strings already live in a kernel buffer at this point, which is what
 * makes this safe: rexec 1.2 rewrote the user space vector instead, and a
 * second thread of the calling process could put the variables back.
 */
static void
rexec_scrub_env(struct image_args *args)
{
	char *envp;
	size_t len;
	int i;

	if (args->envc == 0)
		return;

	envp = exec_args_get_begin_envv(args);
	i = 0;
	while (i < args->envc) {
		len = strlen(envp) + 1;
		if (strncmp(envp, "LD_", 3) != 0) {
			envp += len;
			i++;
			continue;
		}

		/*
		 * Squeeze the variable out of the string buffer.  endp and
		 * stringspace have to stay consistent with each other, both
		 * are used to size the copyout of the whole blob later on.
		 */
		memmove(envp, envp + len, args->endp - (envp + len));
		args->endp -= len;
		args->stringspace += len;
		args->envc--;
	}
}

static void
rexec_fmtcaller(struct thread *td, char *buf, size_t buflen)
{
	struct ucred *cred = td->td_ucred;
	struct proc *p = td->td_proc;

	PROC_LOCK(p);
	snprintf(buf, buflen,
	    "(called by %s [%d]) (uid=%d, gid=%d, euid=%d, egid=%d)",
	    p->p_comm, p->p_pid, cred->cr_ruid, cred->cr_rgid,
	    cred->cr_uid, cred->cr_gid);
	PROC_UNLOCK(p);
}

/*
 * Flatten the argument vector into a single, size limited string.
 */
static char *
rexec_fmtargs(const struct image_args *args)
{
	const char *argp;
	char *buf;
	size_t len;
	int i;

	buf = malloc(REXEC_LOG_ARGS_MAX, M_REXEC, M_WAITOK);
	buf[0] = '\0';

	argp = args->begin_argv;
	for (i = 0; i < args->argc; i++) {
		len = strlen(argp);
		if (strlcat(buf, argp, REXEC_LOG_ARGS_MAX) >=
		    REXEC_LOG_ARGS_MAX) {
			strlcpy(buf + REXEC_LOG_ARGS_MAX - 5, "... ", 5);
			break;
		}
		strlcat(buf, " ", REXEC_LOG_ARGS_MAX);
		argp += len + 1;
	}

	rexec_sanitize(buf);

	return (buf);
}

static void
rexec_log(struct thread *td, const struct image_args *args, const char *what,
    bool denied)
{
	char caller[REXEC_CALLER_MAX];
	char *argsbuf = NULL;
	char *path;

	path = malloc(MAXPATHLEN, M_REXEC, M_WAITOK);
	strlcpy(path, what, MAXPATHLEN);
	rexec_sanitize(path);

	if (rexec_sysctl_logargs != 0)
		argsbuf = rexec_fmtargs(args);

	rexec_fmtcaller(td, caller, sizeof(caller));

	log(LOG_INFO, "rexec: %s[%s] %s%s\n",
	    denied ? "Permission denied: " : "", path,
	    argsbuf != NULL ? argsbuf : "", caller);

	if (argsbuf != NULL)
		free(argsbuf, M_REXEC);
	free(path, M_REXEC);
}

/*
 * The policy itself.  Returns the errno the system call has to fail with, or
 * zero when the image is allowed to run.
 */
static int
rexec_policy(struct thread *td, struct image_args *args, bool byfd)
{
	char fdbuf[32];
	const char *what;
	bool denied;

	/*
	 * A NULL path is not an error to the kernel.  do_execve() runs the
	 * file open as args->fd then, which is descriptor zero unless
	 * fexecve(2) has set it, so that is the file to be checked.
	 */
	if (args->fname == NULL)
		byfd = true;

	denied = false;
	if (byfd) {
		snprintf(fdbuf, sizeof(fdbuf), "fd %d", args->fd);
		what = fdbuf;
	} else {
		what = args->fname != NULL ? args->fname : "";
	}

	if (rexec_restricted(td->td_ucred)) {
		denied = byfd ? rexec_deny_fd(td, args->fd) :
		    rexec_deny_path(td, args->fname);
		if (!denied)
			rexec_scrub_env(args);
	}

	if (rexec_sysctl_logall > 0 ||
	    (rexec_sysctl_logall == 0 && td->td_ucred->cr_ruid != 0) ||
	    (rexec_sysctl_logall < 0 && denied))
		rexec_log(td, args, what, denied);

	return (denied ? EACCES : 0);
}

/*
 * The hooks.  They mirror their counterparts in sys/kern/kern_exec.c, with
 * the policy inserted between exec_copyin_args() and kern_execve(), where
 * the path, the arguments and the environment are already in kernel memory
 * and can no longer be changed behind our back by another thread.
 */
static int
rexec_execve(struct thread *td, struct execve_args *uap)
{
	struct image_args args;
	struct vmspace *oldvmspace;
	int error;

	atomic_add_int(&rexec_busy, 1);

	error = pre_execve(td, &oldvmspace);
	if (error != 0) {
		atomic_subtract_int(&rexec_busy, 1);
		return (error);
	}

	error = rexec_copyin_args(&args, uap->fname, uap->argv, uap->envv);
	if (error == 0) {
		error = rexec_policy(td, &args, false);
		if (error == 0)
			error = kern_execve(td, &args, NULL, oldvmspace);
		else
			exec_free_args(&args);
	}

	post_execve(td, error, oldvmspace);
	AUDIT_SYSCALL_EXIT(error == EJUSTRETURN ? 0 : error, td);

	atomic_subtract_int(&rexec_busy, 1);

	return (error);
}

static int
rexec_fexecve(struct thread *td, struct fexecve_args *uap)
{
	struct image_args args;
	struct vmspace *oldvmspace;
	int error;

	atomic_add_int(&rexec_busy, 1);

	error = pre_execve(td, &oldvmspace);
	if (error != 0) {
		atomic_subtract_int(&rexec_busy, 1);
		return (error);
	}

	error = rexec_copyin_args(&args, NULL, uap->argv, uap->envv);
	if (error == 0) {
		args.fd = uap->fd;
		error = rexec_policy(td, &args, true);
		if (error == 0)
			error = kern_execve(td, &args, NULL, oldvmspace);
		else
			exec_free_args(&args);
	}

	post_execve(td, error, oldvmspace);
	AUDIT_SYSCALL_EXIT(error == EJUSTRETURN ? 0 : error, td);

	atomic_subtract_int(&rexec_busy, 1);

	return (error);
}

/*
 * With a NULL label this is a plain execve(2) under another number, which
 * needs no privilege, so it has to be subject to the very same policy.
 */
static int
rexec_mac_execve(struct thread *td, struct __mac_execve_args *uap)
{
	struct image_args args;
	struct vmspace *oldvmspace;
	int error;

	if (!rexec_mac)
		return (ENOSYS);

	atomic_add_int(&rexec_busy, 1);

	error = pre_execve(td, &oldvmspace);
	if (error != 0) {
		atomic_subtract_int(&rexec_busy, 1);
		return (error);
	}

	error = rexec_copyin_args(&args, uap->fname, uap->argv, uap->envv);
	if (error == 0) {
		error = rexec_policy(td, &args, false);
		if (error == 0)
			error = kern_execve(td, &args, uap->mac_p, oldvmspace);
		else
			exec_free_args(&args);
	}

	post_execve(td, error, oldvmspace);
	AUDIT_SYSCALL_EXIT(error == EJUSTRETURN ? 0 : error, td);

	atomic_subtract_int(&rexec_busy, 1);

	return (error);
}

/*
 * sys___mac_execve() is compiled down to ENOSYS in a kernel without "options
 * MAC", and the hook has to follow suit: kern_execve() of such a kernel would
 * silently ignore the label.  The MAC macro is of no use here, since a build
 * without KERNBUILDDIR defines it no matter what the kernel was configured with
 * (sys/conf/config.mk), so the running kernel is asked instead.
 */
static bool
rexec_mac_present(void)
{
	size_t len;
	u_int version;

	len = sizeof(version);

	return (kernel_sysctlbyname(curthread, "security.mac.version",
	    &version, &len, NULL, 0, NULL, 0) == 0);
}

/*
 * System call table surgery.
 *
 * All entries are made reference counted (SY_THR_STATIC is cleared) while
 * the module is loaded, which makes the kernel bracket every call with
 * syscall_thread_enter()/syscall_thread_exit().  Together with rexec_busy
 * that gives kldunload(8) a way to tell whether anybody is still inside the
 * module before its text is freed.  The flag is deliberately not restored on
 * unload: switching it back to static can only be done by draining the entry
 * through the SY_THR_ABSENT state, during which concurrent execve(2) calls
 * would fail with ENOSYS and a SIGSYS.  The reference counted entry costs
 * one atomic operation per exec and is otherwise indistinguishable.
 */
static void
rexec_sysent_call(int number, sy_call_t *fn)
{

	atomic_store_rel_ptr((volatile uintptr_t *)&sysent[number].sy_call,
	    (uintptr_t)fn);
}

static void
rexec_hook(void)
{
	struct sysent *se;
	int i;
	static const int calls[] = { SYS_execve, SYS_fexecve,
	    SYS___mac_execve };

	rexec_orig_execve = sysent[SYS_execve].sy_call;
	rexec_orig_fexecve = sysent[SYS_fexecve].sy_call;
	rexec_orig_mac_execve = sysent[SYS___mac_execve].sy_call;
	rexec_mac = rexec_mac_present();

	for (i = 0; i < nitems(calls); i++) {
		se = &sysent[calls[i]];
		atomic_store_rel_32(&se->sy_thrcnt,
		    se->sy_thrcnt & ~SY_THR_STATIC);
	}

	/*
	 * Give threads that have already sampled SY_THR_STATIC, and which are
	 * therefore not accounted for, time to reach the old sy_call.
	 */
	pause("rexhk", REXEC_DRAIN_WAIT);

	rexec_sysent_call(SYS_execve, (sy_call_t *)rexec_execve);
	rexec_sysent_call(SYS_fexecve, (sy_call_t *)rexec_fexecve);
	rexec_sysent_call(SYS___mac_execve, (sy_call_t *)rexec_mac_execve);
	rexec_hooked = true;
}

static bool
rexec_idle(void)
{
	int i;
	static const int calls[] = { SYS_execve, SYS_fexecve,
	    SYS___mac_execve };

	if (atomic_load_acq_int(&rexec_busy) != 0)
		return (false);

	for (i = 0; i < nitems(calls); i++) {
		if ((atomic_load_acq_32(&sysent[calls[i]].sy_thrcnt) &
		    ~SY_THR_FLAGMASK) != 0)
			return (false);
	}

	return (true);
}

static int
rexec_unhook(void)
{
	int i;

	rexec_sysent_call(SYS_execve, rexec_orig_execve);
	rexec_sysent_call(SYS_fexecve, rexec_orig_fexecve);
	rexec_sysent_call(SYS___mac_execve, rexec_orig_mac_execve);

	for (i = 0; i < REXEC_DRAIN_TRIES; i++) {
		if (rexec_idle()) {
			rexec_hooked = false;
			return (0);
		}
		pause("rexdrn", REXEC_DRAIN_WAIT);
	}

	/*
	 * Somebody is still executing an image.  Put the hooks back and let
	 * the administrator retry rather than risk running off into freed
	 * module text.
	 */
	rexec_sysent_call(SYS_execve, (sy_call_t *)rexec_execve);
	rexec_sysent_call(SYS_fexecve, (sy_call_t *)rexec_fexecve);
	rexec_sysent_call(SYS___mac_execve, (sy_call_t *)rexec_mac_execve);

	return (EBUSY);
}

/*
 * Refuse to patch the system call table of a kernel this module was not built
 * for.  The exec KPI this module rides on is internal and has changed between
 * point releases of a stable branch - exec_copyin_args() lost an argument in
 * 14.4 - and a mismatch there does not fail gracefully, it takes exec(3) down
 * for the whole system.  Failing to load is the only acceptable outcome.
 */
static bool
rexec_version_ok(void)
{

#ifdef REXEC_NO_VERSION_CHECK
	return (true);
#else
	if (osreldate / 1000 == __FreeBSD_version / 1000)
		return (true);

	log(LOG_ERR, "rexec: built against FreeBSD %d, running kernel is %d, "
	    "refusing to load. Rebuild the module against the source tree of "
	    "the running kernel.\n", __FreeBSD_version, osreldate);

	return (false);
#endif
}

static int
rexec_modevent(struct module *module __unused, int cmd, void *arg __unused)
{
	int error = 0;

	switch (cmd) {
	case MOD_LOAD:
		if (!rexec_version_ok()) {
			error = EINVAL;
			break;
		}
		rexec_hook();
		log(LOG_INFO, "rexec loaded.\n");
		break;

	case MOD_UNLOAD:
		if (!rexec_hooked)
			break;
		error = rexec_unhook();
		if (error != 0)
			log(LOG_INFO, "rexec: busy, unload again later.\n");
		else
			log(LOG_INFO, "rexec unloaded.\n");
		break;

	default:
		error = EOPNOTSUPP;
		break;
	}

	return (error);
}

static moduledata_t rexec_mod = {
	"rexec",
	&rexec_modevent,
	NULL
};

DECLARE_MODULE(rexec, rexec_mod, SI_SUB_EXEC, SI_ORDER_MIDDLE);
MODULE_VERSION(rexec, 1);

SYSCTL_NODE(_security, OID_AUTO, rexec, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "rexec configuration");

SYSCTL_UINT(_security_rexec, OID_AUTO, logargs, CTLFLAG_RWTUN,
    &rexec_sysctl_logargs, 0, "Log all arguments");

SYSCTL_INT(_security_rexec, OID_AUTO, logall, CTLFLAG_RWTUN,
    &rexec_sysctl_logall, 0, "Log all users (incl. root)");

SYSCTL_UINT(_security_rexec, OID_AUTO, exec_group, CTLFLAG_RWTUN,
    &rexec_sysctl_exec_group, 0, "Group allowed to exec binaries");

SYSCTL_UINT(_security_rexec, OID_AUTO, max_bin_uid, CTLFLAG_RWTUN,
    &rexec_sysctl_max_bin_uid, 0,
    "Last allowed UID for binaries called by user");
