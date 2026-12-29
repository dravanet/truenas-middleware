PORTNAME=	zfsd
PORTVERSION=	2.4.5
CATEGORIES=	filesystems

MAINTAINER=	richard@kojedz.in
COMMENT=	OpenZFS fault management daemon
WWW=		https://openzfs.github.io/openzfs-docs/

LICENSE=	CDDL

LIB_DEPENDS=	libzfs.so:filesystems/openzfs

USES=		autoreconf compiler:c++17-lang gmake
USE_RC_SUBR=	zfsd
GNU_CONFIGURE=	yes

EXTRACT_ONLY=
WRKSRC=		/usr/nas_source/zfsd

CPPFLAGS+=	-I${LOCALBASE}/include/libzfs -I${LOCALBASE}/include/libspl
LDFLAGS+=	-L${LOCALBASE}/lib

post-install:
	@${MKDIR} ${STAGEDIR}/var/db/zfsd/cases

PLIST_FILES=	sbin/zfsd \
		share/man/man8/zfsd.8.gz \
		"@dir /var/db/zfsd/cases"

# no checksum, we just used git!
checksum fetch:
	echo ${.TARGET} not needed because building direct

.include <bsd.port.mk>
