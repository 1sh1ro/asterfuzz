from tools.lkl_regression import compare_steps


def test_open_close_compares_errno_even_when_guest_returns_a_descriptor():
    guest = [{"name": "openat", "ret": 5, "errno": 0},
             {"name": "close", "ret": 0, "errno": 0}]
    reference = [("openat", 0, None), ("close", 0, None)]
    rows = list(compare_steps(["openat", "close"], guest, reference))
    assert [r[4] for r in rows] == ["match", "match"]


def test_failed_mkdir_does_not_create_a_second_difference_for_remove():
    guest = [{"name": "mkdirat", "errno": 0}, {"name": "unlinkat", "errno": 0}]
    reference = [("mkdirat", 13, None), ("unlinkat", 2, None)]
    rows = list(compare_steps(["mkdirat", "unlinkat"], guest, reference))
    assert rows[0][2:5] == (0, 13, "different")
    assert rows[1][4:] == ("incomparable", "step 0 did not establish equivalent state")


def test_skipped_or_missing_observations_do_not_compare_as_success():
    guest = [{"name": "openat", "errno": 0}, {"name": "close", "errno": 0}]
    reference = [("openat", None, "skipped"), ("close", 0, None)]
    rows = list(compare_steps(["openat", "close"], guest, reference))
    assert rows[0][4:] == ("incomparable", "skipped")
    assert rows[1][4] == "incomparable"
    assert list(compare_steps(["truncate"], [None], []))[0][4] == "incomparable"
    assert list(compare_steps(["truncate"], guest[:1], reference[:1]))[0][4] == "incomparable"
