// SPDX-License-Identifier: CDDL-1.0
/*
 * Minimal compatibility definitions for building zfsd against the
 * headers installed by the FreeBSD base system.
 */

#ifndef _SYS_VDEV_IMPL_H
#define	_SYS_VDEV_IMPL_H

#include <sys/fs/zfs.h>
#include <fcntl.h>
#include <unistd.h>

#define	VDEV_LABELS		4
#define	VDEV_BEST_LABEL		VDEV_LABELS

#endif /* _SYS_VDEV_IMPL_H */
