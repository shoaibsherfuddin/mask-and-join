"""Joins within a case, no joins between cases, and what is refused."""

import json
import stat
from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

import mask_and_join
from mask_and_join.mask import CaseError, Key, mask_files, new_case
from mask_and_join.policy import PolicyError, load_policy, parse_policy

EXAMPLE = Path(mask_and_join.__file__).parent / "example"
SOURCES = {"vpn": EXAMPLE / "vpn.jsonl", "files": EXAMPLE / "files.jsonl"}


def read(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def masked(tmp_path, name):
    new_case(tmp_path / name)
    out = tmp_path / f"{name}-out"
    mask_files(load_policy(EXAMPLE / "policy.toml"), tmp_path / name, SOURCES, out)
    return read(out / "vpn.jsonl"), read(out / "files.jsonl"), out


def test_the_same_person_and_address_join_within_a_case(tmp_path):
    vpn, files, _ = masked(tmp_path, "a")
    assert vpn[2]["person"] == vpn[3]["person"] == files[1]["person"] == files[2]["person"]
    assert vpn[2]["address"] == vpn[3]["address"]  # one is written as an IPv6 address
    assert files[1]["host"] == files[2]["host"]  # one ends with a dot
    assert len({row["person"] for row in vpn + files}) == 3


def test_nothing_joins_between_cases(tmp_path):
    def names(case):
        vpn, files, _ = masked(tmp_path, case)
        return {row[k] for row in vpn + files for k in ("person", "address", "host") if k in row}

    a, b = names("a"), names("b")
    assert len(a) == len(b) and not a & b


def test_only_listed_fields_come_out(tmp_path):
    vpn, files, _ = masked(tmp_path, "a")
    assert {k for row in vpn for k in row} == {"time", "person", "address", "result"}
    assert {k for row in files for k in row} == {"time", "person", "host", "action", "bytes"}
    assert files[1]["time"] == "2031-03-03T21:16:12+00:00"


def test_unsupported_records_are_quarantined_by_line_and_reason(tmp_path):
    vpn, files, out = masked(tmp_path, "a")
    assert (len(vpn), len(files)) == (4, 3)
    assert read(out / "quarantine.jsonl") == [
        {"source": "vpn", "line": 5, "field": "person", "reason": "not an email address"},
        {"source": "files", "line": 4, "field": "action", "reason": "not one of the listed values"},
        {"source": "files", "line": 5, "field": None, "reason": "not valid JSON"},
    ]


POLICY = parse_policy(
    """
[s]
who = { from = "who", as = "email", optional = true }
ip = { from = "ip", as = "ip", optional = true }
host = { from = "host", as = "host", optional = true }
id = { from = "id", as = "id", optional = true }
time = { from = "time", as = "time", optional = true }
n = { from = "n", as = "number", min = 0, max = 10, optional = true }
"""
)
KEY = Key(b"k" * 32)


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (b"[1]", "not an object"),
        (b"\xff\xfe", "not valid JSON"),
        (b'{"n": NaN}', "not valid JSON"),
        (b'{"n": 1, "n": 2}', "a field appears twice"),
        (b'{"x": {"n": 1, "n": 2}}', "a field appears twice"),
        (b'{"n": 1e999}', "not a number in the allowed range"),
        (b'{"n": 11}', "not a number in the allowed range"),
        (b'{"n": true}', "not a number in the allowed range"),
        (b'{"n": "5"}', "not a number in the allowed range"),
        (b'{"who": "Mira <mira@example.org>"}', "not an email address"),
        (b'{"who": ["mira@example.org"]}', "not text"),
        (b'{"ip": "192.0.2.999"}', "not an IP address"),
        (b'{"ip": "fe80::1%en0"}', "not an IP address"),
        (b'{"host": "mira laptop"}', "not a host name"),
        (b'{"host": "192.0.2.1"}', "not a host name"),
        (b'{"id": ""}', "not an identifier"),
        (b'{"id": "\\ud800"}', "not text"),
        (b'{"time": "yesterday"}', "not a time with a zone"),
        (b'{"time": "2031-03-03T09:00:00"}', "not a time with a zone"),
        (b"[" * 100_000, "not valid JSON"),
        (b'{"n": ' + b"9" * 5000 + b"}", "not valid JSON"),
    ],
)
def test_what_cannot_be_handled_safely_is_refused(line, reason):
    row, problem = POLICY["s"].apply(line, KEY)
    assert row is None and problem.reason == reason


def test_a_missing_field_is_refused_unless_it_is_optional():
    policy = parse_policy('[s]\na = { from = "x.y", as = "id" }')["s"]
    for line in (b"{}", b'{"x": null}', b'{"x": {"y": null}}'):
        assert policy.apply(line, KEY)[1].reason == "missing"
    assert POLICY["s"].apply(b"{}", KEY) == ({}, None)


@pytest.mark.parametrize("optional", ["true", "false"])
def test_a_field_in_an_unexpected_place_is_refused_even_if_it_is_optional(optional):
    text = f'[s]\na = {{ from = "x.y.z", as = "id", optional = {optional} }}'
    policy = parse_policy(text)["s"]
    for line in (b'{"x": "tova-pc"}', b'{"x": 0}', b'{"x": [{"y": 1}]}', b'{"x": {"y": false}}'):
        row, problem = policy.apply(line, KEY)
        assert row is None and problem.field == "a"
        assert problem.reason == "not inside an object"


def test_an_optional_field_may_be_absent_at_every_level():
    policy = parse_policy('[s]\na = { from = "x.y", as = "id", optional = true }')["s"]
    for line in (b"{}", b'{"x": null}', b'{"x": {}}', b'{"x": {"y": null}}'):
        assert policy.apply(line, KEY) == ({}, None)


def test_kinds_are_kept_apart():
    """An id that happens to look like an address must not reveal that they are equal."""
    row, _ = POLICY["s"].apply(b'{"id": "192.0.2.1", "ip": "192.0.2.1"}', KEY)
    assert row["id"].split("-")[1] != row["ip"].split("-")[1]


@given(st.text(min_size=1, max_size=40), st.text(min_size=1, max_size=40))
def test_ids_join_exactly_when_they_are_equal(a, b):
    def name(value):
        return POLICY["s"].apply(json.dumps({"id": value}).encode(), KEY)[0]["id"]

    assert (name(a) == name(b)) == (a == b)


def test_the_pseudonym_is_plain_hmac_sha256():
    """Pinned to a value computed with `openssl dgst -sha256 -mac HMAC`, so it can be checked."""
    row, _ = POLICY["s"].apply(b'{"id": "x"}', KEY)
    assert row["id"] == "id-2zmtdkru7c3mzggb53x3"


def test_the_key_is_private_and_never_replaced(tmp_path):
    new_case(tmp_path / "a")
    key = tmp_path / "a" / "case.key"
    assert stat.S_IMODE(key.stat().st_mode) == 0o600
    before = key.read_bytes()
    with pytest.raises(CaseError, match="already"):
        new_case(tmp_path / "a")
    assert key.read_bytes() == before
    assert before.hex() not in repr(Key(before)) and repr(before) not in repr(Key(before))


def test_a_key_others_can_read_is_refused(tmp_path):
    new_case(tmp_path / "a")
    (tmp_path / "a" / "case.key").chmod(0o644)
    with pytest.raises(CaseError, match="only by you"):
        mask_files(load_policy(EXAMPLE / "policy.toml"), tmp_path / "a", SOURCES, tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_a_failure_leaves_no_partial_output(tmp_path):
    new_case(tmp_path / "a")
    with pytest.raises(CaseError, match="files"):
        mask_files(
            load_policy(EXAMPLE / "policy.toml"),
            tmp_path / "a",
            {**SOURCES, "files": tmp_path / "missing"},
            tmp_path / "out",
        )
    assert sorted(p.name for p in tmp_path.iterdir()) == ["a"]


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "no sources"),
        ("[s", "TOML"),
        ("[s]", "no fields"),
        ('[s]\na = "keep"', "from"),
        ('[s]\na = { from = "a" }', "as"),
        ('[s]\na = { from = "a", as = "text" }', "text"),
        ('[s]\na = { from = "a", as = "choice" }', "values"),
        ('[s]\na = { from = "a", as = "choice", values = [1] }', "values"),
        ('[s]\na = { from = "a", as = "number" }', "min and max"),
        ('[s]\na = { from = "a", as = "number", min = 0, max = inf }', "finite"),
        ('[s]\na = { from = "a", as = "number", min = -inf, max = 0 }', "finite"),
        ('[s]\na = { from = "a", as = "number", min = nan, max = nan }', "finite"),
        ('[s]\na = { from = "a", as = "number", min = 0, max = 1e999 }', "finite"),
        ('[s]\na = { from = "a", as = "id", values = ["x"] }', "unknown setting values"),
        ('["../s"]\na = { from = "a", as = "id" }', "source name"),
        ('[quarantine]\na = { from = "a", as = "id" }', "source name"),
    ],
)
def test_a_policy_must_be_explicit(text, message):
    with pytest.raises(PolicyError, match=message):
        parse_policy(text)
