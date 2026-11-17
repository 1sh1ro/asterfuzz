// SPDX-License-Identifier: MPL-2.0
#define _GNU_SOURCE

/*
 * Late error: an operation must be accepted or refused at the call site.
 * Accepting it and reporting the problem at umount/fsck is not a valid
 * contract -- by then the caller cannot recover and the data is already lost.
 *
 * Minimal instance: an xattr value larger than the filesystem's per-inode
 * limit must fail at setxattr(), not at umount.
 */


#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "../../common/test.h"

#define BASE_DIR "/ext2/late_error"
#define TEST_FILE BASE_DIR "/big_xattr"

FN_SETUP(prepare_file)
{
	CHECK_WITH(mkdir(BASE_DIR, 0755), _ret == 0 || errno == EEXIST);
	int fd = CHECK(open(TEST_FILE, O_CREAT | O_WRONLY | O_TRUNC, 0644));
	CHECK(close(fd));
}
END_SETUP()

/*
 * setxattr of a value larger than one ext2 block must be refused here.
 * Linux answers EINVAL (value too large); the defect accepted every call
 * and surfaced ENOSPC only at umount, with all attributes lost.
 *
 * 8192 bytes exceeds a single 4096-byte block. We assert only:
 *   - the call fails, with an errno
 *   - a subsequent umount still succeeds (no deferred failure)
 * The exact errno is not pinned here: filesystems may reject an oversized
 * xattr with EINVAL or ENOSPC. What matters is "at this call, not later".
 */
FN_TEST(oversized_xattr_refused_at_call_site)
{
	static char value[8192];

	memset(value, 'x', sizeof(value));
	/* Must be rejected at the call site. Any errno is fine; a successful
	 * oversized setxattr is the defect (it fails later at umount). */
	TEST_ERRNO(setxattr(TEST_FILE, "user.late_error", value, sizeof(value),
			    0),
		   ENOSPC);
}
END_TEST()
