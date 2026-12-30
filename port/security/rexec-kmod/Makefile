PORTNAME=	rexec
DISTVERSIONPREFIX=	v
DISTVERSION=	1.4
CATEGORIES=	security
PKGNAMESUFFIX=	-kmod

MAINTAINER=	przemyslaw@frasunek.com
COMMENT=	Kernel module restricting execution of user owned binaries
WWW=		https://github.com/venglin/rexec

LICENSE=	BSD3CLAUSE
LICENSE_FILE=	${WRKSRC}/LICENSE

USES=		kmod uidfix
USE_GITHUB=	yes
GH_ACCOUNT=	venglin

# The manual page is installed by post-install, below, so that it ends up
# under PREFIX rather than in the base system manual tree.
MAKE_ARGS=	MAN=

PLIST_FILES=	${KMODDIR}/rexec.ko \
		share/man/man4/rexec.4.gz

.include <bsd.port.pre.mk>

.if ${OSVERSION} < 1300000
IGNORE=		requires FreeBSD 13.0 or newer
.endif

post-install:
	@${MKDIR} ${STAGEDIR}${PREFIX}/share/man/man4
	${INSTALL_MAN} ${WRKSRC}/rexec.4 ${STAGEDIR}${PREFIX}/share/man/man4/

.include <bsd.port.post.mk>
