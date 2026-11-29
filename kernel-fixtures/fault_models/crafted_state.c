// SPDX-License-Identifier: MPL-2.0

/*
 * Crafted state: a malformed but conceivable on-disk state must produce an
 * error, never a kernel panic. This is the only defect class whose result is
 * a machine-wide failure, and it is the one the existing blank-mkfs suite
 * structurally cannot express.
 *
 * Minimal instance: an ext2 root inode with links_count == 0. Linux refuses
 * to mount such a filesystem; an unwrap in Asterinas panicked instead.
 * Crafting it takes one field write -- no image is committed to the tree.
 *
 * Run as: make && ./crafted_state
 * The image is built by ../Makefile into build/fault_models_bad_link.img via
 *   mke2fs -t ext2 ... && debugfs -w -R "sif <2> links_count 0"
 * and handed to the guest as a block device (BLOCK_VDC_EXT2).
 */

#include <errno.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include "../../common/test.h"
#include "../../common/block_device.h"

#define BAD_MOUNT "/tmp/fault_models_bad_link"

FN_SETUP(prepare_mount_dir)
{
	CHECK_WITH(mkdir(BAD_MOUNT, 0755), _ret == 0 || errno == EEXIST);
}
END_SETUP()

/*
 * Mounting an ext2 image whose root inode has links_count == 0 must fail
 * cleanly. The test passes if mount() returns an error; it fails if the
 * guest dies (panic) or if the mount succeeds.
 */
FN_TEST(zero_link_root_inode_is_rejected_without_panic)
{
	int fd = TEST_SUCC(open_block_device(BLOCK_VDC_EXT2));

	int ret = mount_block_device(fd, BAD_MOUNT, "ext2", 0);
	if (ret == 0) {
		/* Accepted a state Linux refuses: fail explicitly. */
		TEST_RES(ret, 0);
		TEST_SUCC(umount(BAD_MOUNT));
	} else {
		/* Only known, user-visible failures are acceptable. */
		TEST_ERRNO(mount_block_device(fd, BAD_MOUNT, "ext2", 0), EINVAL);
	}
	TEST_SUCC(close_block_device(fd));
}
END_TEST()
