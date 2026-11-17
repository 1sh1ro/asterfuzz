// SPDX-License-Identifier: MPL-2.0

/*
 * Regression tests for four families of filesystem defects.
 *
 * The existing fs/ regression suite runs entirely as root against a blank
 * mkfs image. Four classes of defect therefore have no place to live in it:
 *
 *   identity   -- behaviour that only differs for a non-root caller
 *   late_error -- an operation accepted now and failing much later
 *   crafted    -- a kernel panic on a malformed on-disk state
 *   bounds     -- silent arithmetic/type errors at size and offset limits
 *
 * Each file here holds the *minimal* case for its class: enough to pin the
 * class, not every instance of it. Expected values were measured on Linux
 * with the same image and the same uid.
 *
 * Registered in ../Makefile (SUBDIRS) and ../run_test.sh, like every other
 * fs/ subdirectory.
 */
