/*
 * restricted execve()
 *
 * (c) 2000-2001 venglin@freebsd.lublin.pl
 * (c) 2000 kodzak@mtl.pl
 * (c) 2002 nick@garage.freebsd.pl
 *
 * $Log: rexec.c,v $
 * Revision 1.2  2002/08/26 13:20:05  dawidek
 * Fixed bug in noexec mechanism.
 *
 * Revision 1.1.1.1  2002/02/08 10:01:00  frasunek
 * Initial import into SF CVS
 *
 * Revision 1.12  2002/01/31 19:32:06  venglin
 * char sbuf -> static char sbuf
 * fixes "profiling timer expired" errors
 *
 * Revision 1.11  2002/01/23 16:47:12  venglin
 * added sysctl rexec.checkjail
 *
 * Revision 1.10  2002/01/11 09:10:56  venglin
 * kill #ifdef LOGARGS
 *
 * Revision 1.9  2002/01/11 08:21:55  venglin
 * Patch from Pawe³ Jakub Dawidek <nick@garage.freebsd.pl>:
 * 	- sysctl functionality
 * 	- selective logging
 * 	- selective discarding set[ug]id for external binaries
 *
 * venglin:
 * 	- suser() -> suser_xxx()
 * 	- fix of buffer overflow in above patch
 *
 * Revision 1.8  2001/09/17 12:02:20  venglin
 * The same bugfix in LD_ stripping routine.
 *
 * Revision 1.7  2001/09/17 11:35:24  venglin
 * Improvement of unsetting environment. Works like unsetenv() from libc.
 *
 * Revision 1.6  2001/05/29 19:17:30  venglin
 * IMPORTANT SECURITY UPDATE: check all pointers passed from userspace. This
 * fixes serious security hole, allowing to modify arbitrary chunk of kernel
 * memory.
 *
 * Revision 1.5  2001/05/20 21:48:50  venglin
 * Code cleanup.
 *
 * Revision 1.4  2001/05/20 13:31:45  venglin
 * Added checking for NULL arguments for execve(). This eliminates possible
 * page fault, when calling execve(NULL, NULL, NULL).
 *
 * Revision 1.3  2001/05/20 11:47:18  venglin
 * Major code cleanup, performance boost.
 *
 * Revision 1.1.1.1  2001/05/20 09:57:55  venglin
 * initial import into CVS
 *
 */

#define LOGALL				0
#define LOGARGS				1
#define EXTSUID				0

#define NOT_RESTRICTED_GROUP		666
#define MAX_BIN_UID			999

#define MAXARGLEN			512
#define MAXARGS				64
#define MAX_REMAP			32
#define MAXENVLEN			1024
#define BUFSIZ				1024

#define NA				'_'

#define	SYSCTL_SIZE			4096

#include <sys/types.h>
#include <sys/param.h>
#include <sys/proc.h>
#include <sys/module.h>
#include <sys/sysent.h>
#include <sys/kernel.h>
#include <sys/sysctl.h>
#include <sys/syscall.h>
#include <sys/systm.h>
#include <sys/sysproto.h>
#include <sys/malloc.h>
#include <sys/queue.h>
#include <sys/file.h>
#include <sys/namei.h>
#include <sys/vnode.h>
#include <sys/ucred.h>
#include <sys/syslog.h>

static const char rcsid[] =
	"$Id: rexec.c,v 1.2 2002/08/26 13:20:05 dawidek Exp $";

typedef struct tEnvInfo
{
	char *env; 
	int name_len;
	int max_len;
} TEnvInfo;

/* EDIT THIS */

static TEnvInfo env_profile [] =
{
	{ "PATH=", 5, 512 },
	{ "TERM=", 5, 16 },
	{ "USER=", 5, 24 },
	{ "LOGNAME=", 8, 24 },
	{ "ROWS=", 5, 4 },
	{ "COLUMNS=", 8, 4},
	{ "SHELL=", 6, 32 },
	{ "HOME=", 5, 32 },
	{ "HOST=", 5, 128 },
	{ "PAGER=", 6, 32 },
	{ "DISPLAY=", 8, 64 },
	{ NULL, 0, 0 }
};

/* sysctl */

#define	CTL_REXEC		11

SYSCTL_NODE(, CTL_REXEC, rexec, CTLFLAG_RW, 0, "rexec-level");

char rexecallow[SYSCTL_SIZE];
char *rexecbuf = rexecallow;

static int sysctl_rexec_allow(SYSCTL_HANDLER_ARGS)
{
	int error;

	error = sysctl_handle_string(oidp, rexecallow, sizeof rexecallow, req);
	return (error);
}

SYSCTL_PROC(_rexec, OID_AUTO, allow, CTLTYPE_STRING|CTLFLAG_RW,
	0, 0, sysctl_rexec_allow, "A", "External progs running by s[ug]ids.");

int rexec_logall = LOGALL;
SYSCTL_INT(_rexec, OID_AUTO, logall, CTLFLAG_RW,
	&rexec_logall, 0, "");

int rexec_logargs = LOGARGS;
SYSCTL_INT(_rexec, OID_AUTO, logargs, CTLFLAG_RW,
	&rexec_logargs, 0, "");

int rexec_extsuid = EXTSUID;
SYSCTL_INT(_rexec, OID_AUTO, extsuid, CTLFLAG_RW,
	&rexec_extsuid, 0, "");

int rexec_nrgroup = NOT_RESTRICTED_GROUP;
SYSCTL_INT(_rexec, OID_AUTO, nrgroup, CTLFLAG_RW,
	&rexec_nrgroup, 0, "");

int rexec_maxarglen = MAXARGLEN;
SYSCTL_INT(_rexec, OID_AUTO, maxarglen, CTLFLAG_RW,
	&rexec_maxarglen, 0, "");

int rexec_maxargs = MAXARGS;
SYSCTL_INT(_rexec, OID_AUTO, maxargs, CTLFLAG_RW,
	&rexec_maxargs, 0, "");

int rexec_maxremap = MAX_REMAP;
SYSCTL_INT(_rexec, OID_AUTO, maxremap, CTLFLAG_RW,
	&rexec_maxremap, 0, "");

int rexec_maxenvlen = MAXENVLEN;
SYSCTL_INT(_rexec, OID_AUTO, maxenvlen, CTLFLAG_RW,
	&rexec_maxenvlen, 0, "");

int rexec_checkargs = 1;
SYSCTL_INT(_rexec, OID_AUTO, checkargs, CTLFLAG_RW,
	&rexec_checkargs, 0, "");

int rexec_checkjail = 0;
SYSCTL_INT(_rexec, OID_AUTO, checkjail, CTLFLAG_RW,
	&rexec_checkjail, 0, "");

/* check if allowed to run own binaries */

static int
noexec(register struct proc *p)
{
	register int i;

	for (i=0;i<p->p_ucred->cr_ngroups;i++)
		if (p->p_ucred->cr_groups[i] == rexec_nrgroup) return 1;

	return 0;
}

/* logging function */

static int
logme(register struct proc *p, register struct execve_args *ea, char *buf)
{
	register char **bp, *argp;
	int stat = 0;

	if ((!ea->fname) || (((caddr_t)(intptr_t)fuword(ea->fname)) ==
		(caddr_t)-1))
	{
		log(LOG_INFO, "!!ERR!!: %s == %p?! (called by %s [%d]) "
			"(uid=%d, gid=%d, euid=%d, egid=%d)\n",
			"ea->fname",
			(void *)ea->fname,
			p->p_comm,
			p->p_pid, p->p_cred->p_ruid, p->p_cred->p_rgid,
			p->p_ucred->cr_uid, p->p_ucred->cr_gid);

		return EFAULT;
	}

	if ((!ea->argv) || (((caddr_t)(intptr_t)fuword(ea->argv)) ==
		(caddr_t)-1))
	{
		log(LOG_INFO, "!!ERR!!: %s == %p?! (called by %s [%d]) "
			"(uid=%d, gid=%d, euid=%d, egid=%d)\n",
			"ea->argv",
			(void *)ea->argv,
			p->p_comm,
			p->p_pid, p->p_cred->p_ruid, p->p_cred->p_rgid,
			p->p_ucred->cr_uid, p->p_ucred->cr_gid);

		return EFAULT;
	}

	if ((!ea->envv) || (((caddr_t)(intptr_t)fuword(ea->envv)) ==
		(caddr_t)-1))
	{
		log(LOG_INFO, "!!ERR!!: %s == %p?! (called by %s [%d]) "
			"(uid=%d, gid=%d, euid=%d, egid=%d)\n",
			"ea->envv",
			(void *)ea->envv,
			p->p_comm,
			p->p_pid, p->p_cred->p_ruid, p->p_cred->p_rgid,
			p->p_ucred->cr_uid, p->p_ucred->cr_gid);

		return EFAULT;
	}

	snprintf(buf, (BUFSIZ >> 1) - 1, "rexec: [%s] ", ea->fname);

	for (bp=ea->argv,argp = (caddr_t)(intptr_t)fuword(*bp);*bp;
		argp = (caddr_t)(intptr_t)fuword(*++bp))
	{
		if (argp == (caddr_t)-1)
		{
			log(LOG_INFO, "%s[bad argptr: %p]\n", buf, *bp);
			return EFAULT;
		}

		if (!stat && rexec_logargs)
		{
			if ((BUFSIZ >> 1) - strlen(buf) - 1 > 1)
				snprintf(buf + strlen(buf),
					(BUFSIZ>>1) - strlen(buf) - 1, "%s ",
					*bp);
			else
			{
				snprintf(buf + strlen(buf), BUFSIZ -
					strlen(buf) - 1, " [...] ", *bp);
				stat = 1;
			}
		}
	}

	snprintf(buf + strlen(buf), BUFSIZ - strlen(buf) - 1,
		"(called by %s [%d]) (uid=%d, gid=%d, euid=%d, egid=%d)", 
		p->p_comm,
		p->p_pid, p->p_cred->p_ruid, p->p_cred->p_rgid,
		p->p_ucred->cr_uid, p->p_ucred->cr_gid);
	
	return 0;
}

static int
validate(register char *p)
{
	register char remap, *q;
	int remap_count;

	/* remapping table */

	static char allowed_char[] =
	{
		0, NA, NA, NA, NA, NA, NA,'\a', '\b','\t','\n', NA,'\v','\r',
		NA, NA, NA, NA, NA, NA, NA, NA, NA, NA, NA, NA, NA, 27, NA, NA,
		NA, NA, ' ', '!', '"', '#', '$', '%', '&','\'', '(', ')', '*',
		'+', ',', '-', '.', '/', '0', '1', '2', '3', '4', '5', '6',
		'7', '8', '9', ':', ';', '<', '=', '>', '?', '@', 'A', 'B',
		'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N',
		'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z',
		'[','\\', ']', '^', '_', '`', 'a', 'b', 'c', 'd', 'e', 'f',
		'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r',
		's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '{', '|', '}', '~',
		NA, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 
		0, 0, 0
	};

	/* remap or deny suspicious characters */

	for(q = p,remap_count = 0;*q;q++)
	{
		remap=allowed_char[(*q) & 0xff];

		if (!remap)
		{
			*q = '\0';
			return 1;
		}

		if (remap != *q)
		{
			*q = remap;
			remap_count++;
		}
	}

	if ((remap_count > rexec_maxremap) && (rexec_maxremap > 0))
		return 1;

	return 0;
}

static int
sanity_sugid(register struct proc *p, register struct execve_args *ea,
	char *buf)
{
	int root;
	register char **bp, **q, *envp;
	register int i, k;
	int match;

	if (rexec_checkjail)
		root = suser_xxx(0, p, PRISON_ROOT);
	else
		root = suser(p);

	/* were arguments already checked by sanity()? */

	if (!root || (p->p_ucred->cr_uid != p->p_cred->p_ruid) ||
		(p->p_cred->p_rgid != p->p_ucred->cr_gid))
		return 0;

	/* if not, this is last chance to do it */

	for (bp = ea->argv,i = 1;*bp;bp++,i++)
	{
		if ((strlen(*bp) > rexec_maxarglen) && (rexec_maxarglen > 0))
		{
			log(LOG_INFO, "%s\nrexec: !!WARN!!: Argument too "
				"long: %d/%d.\n", buf, strlen(*bp),
				rexec_maxarglen);

			return EPERM;
		}

		if (validate(*bp) && rexec_checkargs)
		{
			log(LOG_INFO, "%s\nrexec: !!WARN!!: Suspicious "
				"argument.\n", buf);

			return EPERM;
		}
	}

	if ((i > rexec_maxargs) && (rexec_maxargs > 0))
	{
		log(LOG_INFO, "%s\nrexec: !!WARN!!: Too many arguments: "
			"%d/%d.\n", buf, i, rexec_maxargs);

		return EPERM;
	}

	for (bp=ea->envv,envp = (caddr_t)(intptr_t)fuword(*bp);*bp;
		envp = (caddr_t)(intptr_t)fuword(*++bp))
	{
		if (envp == (caddr_t)-1)
		{
			log(LOG_INFO, "[bad envptr: %p]\n", *bp);
			return EFAULT;
		}

		for (match=k=0;env_profile[k].env != NULL;k++)
		{
			if (0 != (match =! strncmp(*bp, env_profile[k].env,
				env_profile[k].name_len)))
				break;
		}

		if (match)
		{
			if (strlen(*bp) > env_profile[k].max_len)
			{
				log(LOG_INFO, "%s\nrexec: !!WARN!!: Envp too "
					"long: %.20s [...]\n", buf, *bp);

				return EPERM;
			}

			if (validate(*bp))
			{
				log(LOG_INFO, "%s\nrexec: !!WARN!!: "
					"Suspicious envp: %.20s [...]\n",
					buf, *bp);

				return EPERM;
			}
		}
		else
		{
			for(q=bp;;++q)
				if (!(*q = *(q + 1)))
					break;
			bp=ea->envv;
		}
	}
    
  return 0;
}

static int
sanity(register struct proc *p, register struct execve_args *ea, char *buf)
{
	register char **bp, **q, *envp;
	register int i, k;
	int match, root, setugid, sstat;
	static char sbuf[SYSCTL_SIZE];

	if (rexec_checkjail)
		root = suser_xxx(0, p, PRISON_ROOT);
	else
		root = suser(p);

	setugid = (p->p_ucred->cr_uid != p->p_cred->p_ruid) ||
		(p->p_cred->p_rgid != p->p_ucred->cr_gid);

	/* argv sanity when running sets[ug]id or superuser */

	if (!root || setugid)
	{
		for (bp=ea->argv,i=1;*bp;bp++,i++)
		{
			if ((strlen(*bp) > rexec_maxarglen) &&
				(rexec_maxarglen > 0))
			{
				log(LOG_INFO, "%s\nrexec: !!WARN!!: Argument "
					"too long: %d/%d.\n", buf, strlen(*bp),
					rexec_maxarglen);

				return EPERM;
			}

			if (validate(*bp) && rexec_checkargs)
			{
				log(LOG_INFO, "%s\nrexec: !!WARN!!: "
					"Suspicious argument.\n", buf);

				return EPERM;
			}
		}

		if ((i > rexec_maxargs) && (rexec_maxargs > 0))
		{
			log(LOG_INFO, "%s\nrexec: !!WARN!!: Too many "
				"arguments: %d/%d.\n", buf, i, rexec_maxargs);

			return EPERM;
		}

		/* envv sanity when running sets[ug]id */

		if (setugid)
		{
			for (bp=ea->envv,envp = (caddr_t)(intptr_t)fuword(*bp);
				*bp;envp = (caddr_t)(intptr_t)fuword(*++bp))
			{
				if (envp == (caddr_t)-1)
				{
					log(LOG_INFO, "%s[bad envptr: %p]\n",
						buf, *bp);

					return EFAULT;
				}

				for (match=k=0;env_profile[k].env != NULL;k++)
				{
					if (0 != (match =! strncmp(*bp,
						env_profile[k].env,
						env_profile[k].name_len)))
						break;
				}

				if (match)
				{
					if (strlen(*bp) >
						env_profile[k].max_len)
					{
						log(LOG_INFO, "%s\nrexec: "
							"!!WARN!!: Envp too "
							"long: %.20s [...]\n",
							buf, *bp);

						return EPERM;
					}

					if (validate(*bp))
					{
						log(LOG_INFO, "%s\nrexec: "
							"!!WARN!!: Suspicious "
							"envp: %.20s [...]\n",
							buf, *bp);

						return EPERM;
					}
				}
				else
				{
					for(q=bp;;++q)
						if (!(*q = *(q + 1)))
							break;
					bp=ea->envv;
				}
			}
		}
	}
	else
	{
		/* discard rtld configuration for typical users */

		if (!noexec(p))
		{
			for (bp=ea->envv,envp = (caddr_t)(intptr_t)fuword(*bp);
			*bp;envp = (caddr_t)(intptr_t)fuword(*++bp))
			{
				if (envp == (caddr_t)-1)
				{
					log(LOG_INFO, "%s\n[bad envptr: %p]\n",
						buf, *bp);

					return EPERM;
				}

				if (!strncmp(*bp, "LD_", 3))
				{
					log(LOG_INFO, "%s\nrexec: !!WARN!!: "
						"Stripping LD_*\n", buf);

					for(q=bp;;++q)
						if (!(*q = *(q + 1)))
							break;
					bp=ea->envv;
				}
			}
		}
	}

	/* discard sets[ug]id when running external binaries (breaks passwd) */

	if (setugid && rexec_extsuid)
	{
		snprintf(sbuf, SYSCTL_SIZE, ":%s:%s:", p->p_comm, ea->fname);
		sstat = 0;

		if (strlen(sbuf) <= strlen(rexecbuf))
			for (i=0;i <= strlen(rexecbuf) - strlen(sbuf);i++)
			{
				if (!strncmp(sbuf, rexecbuf+i, strlen(sbuf)))
				{
					sstat = 1;
					break;
				}
			}

		if (!sstat)
		{
			p->p_ucred = crcopy(p->p_ucred);
			change_euid(p, p->p_cred->p_ruid);
			p->p_ucred->cr_gid = p->p_cred->p_rgid;

			log(LOG_INFO, "%s\nrexec: NOTICE: Dropping set[ug]id "
				"privileges.\n", buf);
		}
	}

	return 0;
}

static int
n_execve(register struct proc *p, register struct execve_args *ea)
{
	struct nameidata nd, *ndptr;
	struct vattr va;
	int ret, allow, root;
	static char buf[BUFSIZ];

	bzero(buf, BUFSIZ);

	ret = allow = 0;

	if ((ret = logme(p, ea, buf)))
		return ret;

	if ((ret = sanity(p, ea, buf)))
		return ret;

	if (rexec_checkjail)
		root = suser_xxx(0, p, PRISON_ROOT);
	else
		root = suser(p);

	if (!root)
	{
		if (rexec_logall)
			log(LOG_INFO, "%s\n", buf);    
		return execve(p, ea);
	}

	allow = noexec(p);

	ndptr = &nd;

	NDINIT(ndptr, LOOKUP, FOLLOW | SAVENAME, UIO_USERSPACE, ea->fname, p);

	if ((ret = namei(ndptr)))
		return ret;

	if ((ret = VOP_GETATTR(ndptr->ni_vp, &va, p->p_ucred, p)))
		goto error;
	else
	{
		if (!allow && (va.va_uid > MAX_BIN_UID))
		{
			log(LOG_INFO, "%s\nrexec: !!WARN!!: Permission "
				"denied.\n",buf);
			ret = EACCES;
			goto error;
		}

		/* calling set[ug]id? */

		if ((va.va_mode & VSUID) || (va.va_mode & VSGID))
			if ((ret = sanity_sugid(p, ea, buf)))
				return ret;
	}

error:
	VOP_UNLOCK(ndptr->ni_vp, 0, p);

	if (ndptr->ni_vp)
	{
		NDFREE(ndptr, NDF_ONLY_PNBUF);
		vrele(ndptr->ni_vp);
	}

	if (ret)
		return ret;
	else
	{
		if (rexec_logall)
			log(LOG_INFO, "%s\n", buf);
		return execve(p, ea);
	}
}

static struct sysent n_execve_sysent =
{
	3,
	(void *)n_execve
};

static int
mod(struct module *module, int cmd, void *arg)
{
	int error = 0;

	switch (cmd)
	{
		case MOD_LOAD:
			sysent[SYS_execve] = n_execve_sysent;

			log(LOG_INFO, "restricted execve [%s]\n%s\n", "init",
				rcsid);

			break;

		case MOD_UNLOAD:
			sysent[SYS_execve].sy_call = (sy_call_t *) execve;

			log(LOG_INFO, "restricted execve [%s]\n%s\n", "unload",
				rcsid);

			break;

		default:
			error = EINVAL;
			break;
	}

	return error;
}

static moduledata_t rexec_mod =
{
	"rexec",
	mod,
	NULL
};

DECLARE_MODULE(rexec, rexec_mod, SI_SUB_DRIVERS, SI_ORDER_MIDDLE);
