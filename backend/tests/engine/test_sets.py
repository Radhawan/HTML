"""Set algebra is checked against plain Python sets."""
from hypothesis import given, settings
from hypothesis import strategies as st

from fwaudit.sets import iv_diff, iv_intersect, iv_overlap, iv_subset, norm

iv = st.tuples(st.integers(0, 40), st.integers(0, 40)).map(lambda t: (min(t), max(t)))
ivs = st.lists(iv, max_size=6).map(lambda x: norm(tuple(x)))


def points(x):
    return {p for a, b in x for p in range(a, b + 1)}


@settings(max_examples=400, deadline=None)
@given(ivs, ivs)
def test_interval_operations_match_sets(a, b):
    A, B = points(a), points(b)
    assert points(iv_intersect(a, b)) == A & B
    assert points(iv_diff(a, b)) == A - B
    assert iv_subset(a, b) == (A <= B)
    assert iv_overlap(a, b) == bool(A & B)


@given(ivs)
def test_normal_form_is_canonical(a):
    assert norm(tuple(reversed(a))) == a
    assert all(a[i][1] + 1 < a[i + 1][0] for i in range(len(a) - 1))
