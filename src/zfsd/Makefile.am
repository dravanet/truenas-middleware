AM_CPPFLAGS = \
	$(COMPAT_CPPFLAGS) \
	-include $(top_builddir)/zfs_config.h \
	-include $(top_srcdir)/ccompile.h \
	-D_REENTRANT

AM_CXXFLAGS = \
	-std=c++17 \
	-Wall \
	-Wno-enum-conversion \
	-Wno-unknown-pragmas \
	-fno-strict-aliasing \
	-pthread

sbin_PROGRAMS = zfsd

zfsd_SOURCES = \
	callout.cc \
	case_file.cc \
	vdev.cc \
	vdev_iterator.cc \
	zfsd.cc \
	zfsd_event.cc \
	zfsd_exception.cc \
	zfsd_main.cc \
	zpool_list.cc

zfsd_LDADD = \
	-lzfs \
	-lzfs_core \
	-luutil \
	-lnvpair \
	$(ZUTIL_LIBS) \
	-lprivatedevdctl \
	-lgeom \
	-lbsdxml \
	-lsbuf \
	-lutil

zfsd_LDFLAGS = -pthread

dist_man_MANS = zfsd.8
