AC_PREREQ([2.71])

AC_INIT([zfsd], [2.4.5])
AC_CONFIG_SRCDIR([zfsd.cc])
AC_CONFIG_AUX_DIR([build-aux])
AC_CONFIG_HEADERS([zfs_config.h])

AM_INIT_AUTOMAKE([foreign subdir-objects])

AC_PROG_CC
AC_PROG_CXX
AC_PROG_INSTALL

AC_CHECK_HEADERS([inttypes.h], [], [
	AC_MSG_ERROR([required system header inttypes.h not found])
])

AC_CHECK_FUNCS([execvpe issetugid strlcat strlcpy])

# Prefer headers installed by the OpenZFS port in the standard FreeBSD prefix.
for _dir in /usr/local/include/libzfs /usr/local/include/libspl; do
	if test -d "$_dir"; then
		CPPFLAGS="$CPPFLAGS -I$_dir"
	fi
done

AC_MSG_CHECKING([whether OpenZFS headers are usable])
AC_COMPILE_IFELSE([
	AC_LANG_PROGRAM([[
		#include <sys/byteorder.h>
		#include <sys/fs/zfs.h>
		#include <libzfs.h>
		#include <libzutil.h>
	]], [[]])
], [
	AC_MSG_RESULT([yes])
	have_openzfs_headers=yes
], [
	AC_MSG_RESULT([no])
	have_openzfs_headers=no
])

COMPAT_CPPFLAGS=
if test "x$have_openzfs_headers" = xno; then
	AC_MSG_CHECKING([whether compatibility headers can be used])
	_saved_CPPFLAGS="$CPPFLAGS"
	CPPFLAGS="-I$srcdir/compat $CPPFLAGS"
	AC_COMPILE_IFELSE([
		AC_LANG_PROGRAM([[
			#include <sys/byteorder.h>
			#include <sys/fs/zfs.h>
			#include <libzfs.h>
			#include <libzutil.h>
		]], [[]])
	], [
		AC_MSG_RESULT([yes])
		COMPAT_CPPFLAGS='-I$(top_srcdir)/compat'
	], [
		AC_MSG_RESULT([no])
		CPPFLAGS="$_saved_CPPFLAGS"
		AC_MSG_ERROR([required OpenZFS headers not found; install filesystems/openzfs or set CPPFLAGS to the OpenZFS header directories])
	])
	CPPFLAGS="$_saved_CPPFLAGS"
fi
AC_SUBST([COMPAT_CPPFLAGS])

AC_CHECK_LIB([zfs], [libzfs_init], [:], [
	AC_MSG_ERROR([libzfs not found; set LDFLAGS to include the OpenZFS library directory])
])

AC_CHECK_LIB([zfs], [zpool_get_vdev_prop], [:], [
	AC_MSG_ERROR([libzfs lacks zpool_get_vdev_prop; update the OpenZFS headers/libraries])
])

AC_CHECK_LIB([zutil], [zpool_read_label], [ZUTIL_LIBS="-lzutil"], [ZUTIL_LIBS=""])
AC_SUBST([ZUTIL_LIBS])

AC_CONFIG_FILES([Makefile])
AC_OUTPUT
