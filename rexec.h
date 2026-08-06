/*
 * rexec 1.3
 * Compile time defaults and kernel version compatibility glue.
 *
 * (c) 2000-2026 Przemyslaw Frasunek <przemyslaw@frasunek.com>
 */

#ifndef _REXEC_H_
#define	_REXEC_H_

/* Default group whose members are exempt from the policy. */
#ifndef REXEC_EXEC_GROUP
#define	REXEC_EXEC_GROUP	666
#endif

/* Default highest UID a binary may be owned by to stay executable. */
#ifndef REXEC_MAX_BIN_UID
#define	REXEC_MAX_BIN_UID	999
#endif

/* Maximum length of the argument list included in a single log line. */
#define	REXEC_LOG_ARGS_MAX	512

/* Maximum length of the "called by ..." part of a log line. */
#define	REXEC_CALLER_MAX	128

/*
 * How long kldunload(8) waits for threads to leave the hooked system calls
 * before giving up and returning EBUSY.
 */
#define	REXEC_DRAIN_TRIES	50
#define	REXEC_DRAIN_WAIT	(hz / 10)

/*
 * SY_THR_FLAGMASK went away in FreeBSD 14.4.  It is only a shorthand for the
 * flag bits of sysent.sy_thrcnt, everything above them is the counter.
 */
#ifndef SY_THR_FLAGMASK
#define	SY_THR_FLAGMASK	(SY_THR_STATIC | SY_THR_DRAINING | SY_THR_ABSENT)
#endif

/*
 * namei(9) changed incompatibly in FreeBSD 14: NDINIT() lost its thread
 * argument, SAVENAME was retired (the pathname buffer is always saved now)
 * and NDFREE() was superseded by NDFREE_PNBUF().
 */
#if __FreeBSD_version >= 1400000
#define	REXEC_NDINIT(ndp, op, flags, seg, path, td)			\
	NDINIT(ndp, op, flags, seg, path)
#define	REXEC_NDFLAGS		(FOLLOW | LOCKLEAF)
#define	REXEC_NDFREE(ndp)	NDFREE_PNBUF(ndp)
#else
#define	REXEC_NDINIT(ndp, op, flags, seg, path, td)			\
	NDINIT(ndp, op, flags, seg, path, td)
#define	REXEC_NDFLAGS		(FOLLOW | LOCKLEAF | SAVENAME)
#define	REXEC_NDFREE(ndp)	NDFREE((ndp), NDF_ONLY_PNBUF)
#endif

#endif /* !_REXEC_H_ */
