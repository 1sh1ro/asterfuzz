"""`ls -laR` parsing: the name is the rest of the line, not its last word.

Two defects from a campaign run, each of which manufactured L3 findings
against a listing that was correct:

  * a name with a space was cut to its last word (`a b` -> `b`), so the tree
    check reported both "missing /a b" and "extra /b";
  * a device node's size column is `major, minor`, which the number-only
    pattern did not match at all, so the entry vanished and was reported
    missing.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oracle.oracle import parse_ls  # noqa: E402


def _console(*lines):
    return "\n".join(["[LS_START]", "/mnt:", "total 8", *lines, "[LS_END]"])


def test_a_name_with_spaces_survives_intact():
    got = parse_ls(_console(
        "lrwxrwxrwx    1 0        1000            13 Nov 17 13:05 "
        "a b -> d1/empty/lost"))
    assert set(got) == {"/a b"}
    assert got["/a b"]["type"] == "symlink"


def test_a_device_node_matches_its_major_minor_size_column():
    got = parse_ls(_console(
        "c---------    1 0        1000        0,   0 Nov 17 11:30 -"))
    assert got["/-"]["type"] == "chr"


def test_a_file_with_a_space_is_not_cut_to_its_last_word():
    got = parse_ls(_console(
        "-rw-r--r--    1 0        1000             3 Nov 17 13:05 a b"))
    assert set(got) == {"/a b"}
    assert got["/a b"]["type"] == "file"
    assert got["/a b"]["size"] == 3


def test_a_line_with_no_recoverable_name_is_skipped():
    # Busybox renders a byte it cannot print as `?`, and a name made only of
    # spaces is indistinguishable from the column padding. Neither has a
    # name, and inventing one would manufacture a finding.
    got = parse_ls(_console(
        "-rw-r--r--    1 0        1000             3 Nov 17 13:05 "))
    assert got == {}


def test_a_directory_header_is_not_mistaken_for_an_entry():
    # A file whose name ends with ':' would otherwise be taken for a header
    # and silently change the current directory.
    got = parse_ls(_console(
        "-rw-r--r--    1 0        1000             3 Nov 17 13:05 weird:",
        "-rw-r--r--    1 0        1000             3 Nov 17 13:05 plain"))
    assert set(got) == {"/weird:", "/plain"}
