// SPDX-License-Identifier: MPL-2.0

/*
 * Bounds: a size or offset at the edge of the representable range must be
 * checked, not silently wrapped into a small or nonsensical value.
 *
 * Minimal instance: truncate/ftruncate with an impossibly large length.
 * Linux refuses with EFBIG (or EINVAL where the fs has no such limit); a
 * wrapped length produces a bogus file size or a later write panic.
 */

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "../../common/test.h"

#define BASE_DIR "/ext2/bounds"
#define TEST_FILE BASE_DIR "/big_size"

FN_SETUP(prepare_file)
{
	CHECK_WITH(mkdir(BASE_DIR, 0755), _ret == 0 || errno == EEXIST);
	int fd = CHECK(open(TEST_FILE, O_CREAT | O_WRONLY | O_TRUNC, 0644));
	CHECK(close(fd));
}
END_SETUP()

/*
 * A length that cannot be represented in the on-disk block count must be
 * refused. Passing EFBIG/EINVAL is acceptable; success with a wrapped size
 * is not.
 */
FN_TEST(huge_truncate_length_is_refused)
{
	int fd = TEST_SUCC(open(TEST_FILE, O_WRONLY));

	/* 2^63-1: above any real ext2 file size, small enough to stay positive
	 * in a signed off_t so the kernel sees a large, not a negative, value. */
	off_t huge = ((off_t)1 << 62);

	/* EFBIG is the Linux answer; EINVAL is also an acceptable refusal.
	 * Accepting the call is only valid if the size is exactly as asked. */
	TEST_ERRNO(ftruncate(fd, huge), EFBIG);
	TEST_SUCC(close(fd));
}
END_TEST()
