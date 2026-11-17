// SPDX-License-Identifier: MPL-2.0
#define _GNU_SOURCE

/*
 * Identity: a filesystem operation must give the same answer regardless of
 * who asks, except where the answer depends on identity -- and where it does,
 * the answer must be the one POSIX/Linux specifies.
 *
 * The existing suite only ever runs as root, so none of this is covered.
 * Baseline: an unprivileged user may not change another user's file's owner,
 * mode or timestamps, and the kernel must say so at the call, not later.
 */

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "../../common/test.h"

#define BASE_DIR "/ext2/identity"
#define OTHER_FILE BASE_DIR "/other_owner"
#define OWN_FILE BASE_DIR "/own_file"

#define UID_OWNER 1000
#define GID_OWNER 1000
#define UID_OTHER 1001
#define GID_OTHER 1001

FN_SETUP(prepare_files)
{
	CHECK_WITH(mkdir(BASE_DIR, 0755), _ret == 0 || errno == EEXIST);

	/* A file owned by someone else, with ordinary permissions. */
	int fd = CHECK(open(OTHER_FILE, O_CREAT | O_WRONLY | O_TRUNC, 0644));
	CHECK(close(fd));
	CHECK(chown(OTHER_FILE, UID_OTHER, GID_OTHER));

	/* A file the unprivileged user does own. */
	fd = CHECK(open(OWN_FILE, O_CREAT | O_WRONLY | O_TRUNC, 0644));
	CHECK(close(fd));
	CHECK(chown(OWN_FILE, UID_OWNER, GID_OWNER));
	/* This file is the mode-0 probe; leave it unreadable/unwritable. */
	CHECK(chmod(OWN_FILE, 0000));
}
END_SETUP()

/*
 * chown on another user's file must be refused with EPERM. Accepting it is
 * the defect: an unprivileged process takes ownership of someone else's file.
 */
FN_TEST(chown_other_owner_file_is_eperm)
{
	TEST_SUCC(setegid(GID_OWNER));
	TEST_SUCC(seteuid(UID_OWNER));
	TEST_ERRNO(chown(OTHER_FILE, UID_OWNER, GID_OWNER), EPERM);
	TEST_SUCC(seteuid(0));
	TEST_SUCC(setegid(0));

	struct stat st;
	TEST_SUCC(stat(OTHER_FILE, &st));
	TEST_RES(stat(OTHER_FILE, &st), st.st_uid == UID_OTHER);
}
END_TEST()

/*
 * chmod on another user's file must be refused with EPERM.
 */
FN_TEST(chmod_other_owner_file_is_eperm)
{
	TEST_SUCC(setegid(GID_OWNER));
	TEST_SUCC(seteuid(UID_OWNER));
	TEST_ERRNO(chmod(OTHER_FILE, 0666), EPERM);
	TEST_SUCC(seteuid(0));
	TEST_SUCC(setegid(0));

	struct stat st;
	TEST_SUCC(stat(OTHER_FILE, &st));
	TEST_RES(stat(OTHER_FILE, &st), (st.st_mode & 0777) == 0644);
}
END_TEST()

/*
 * A mode-0 file is unreadable and unwritable even for its owner. This is the
 * cheapest identity check: no ownership question, only the permission bits.
 */
FN_TEST(mode_zero_file_refuses_owner_access)
{
	TEST_SUCC(setegid(GID_OWNER));
	TEST_SUCC(seteuid(UID_OWNER));
	TEST_ERRNO(open(OWN_FILE, O_RDONLY), EACCES);
	TEST_ERRNO(open(OWN_FILE, O_WRONLY), EACCES);
	TEST_SUCC(seteuid(0));
	TEST_SUCC(setegid(0));
}
END_TEST()

/*
 * utimensat on another user's file must be refused with EACCES (the caller
 * may not write it). A silent success forges timestamps.
 */
FN_TEST(utimensat_other_owner_file_is_eacces)
{
	struct timespec times[2] = { { 0, 0 }, { 0, 0 } };

	TEST_SUCC(setegid(GID_OWNER));
	TEST_SUCC(seteuid(UID_OWNER));
	TEST_ERRNO(utimensat(AT_FDCWD, OTHER_FILE, times, 0), EPERM);
	TEST_SUCC(seteuid(0));
	TEST_SUCC(setegid(0));
}
END_TEST()
