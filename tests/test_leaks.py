"""No identifier from a seeded corpus may appear in any file, message or crash report."""

import base64
import hashlib
import json
import random
import subprocess
import sys

import pytest

from mask_and_join import cli
from mask_and_join.demo import guess, plain_hash
from mask_and_join.mask import Key, new_case

FIRST = ["mira", "jonas", "tova", "ravi", "signe", "pavel", "imke", "oskar"]
LAST = ["elm", "oak", "birch", "hazel", "larch", "rowan", "maple", "aspen"]
POLICY = """
[a]
time = { from = "t", as = "time" }
person = { from = "user", as = "email" }
address = { from = "ip", as = "ip" }
host = { from = "device.host", as = "host" }
badge = { from = "badge", as = "id" }
action = { from = "action", as = "choice", values = ["open", "close"] }
size = { from = "size", as = "number", min = 0, max = 1000 }
"""


def corpus(seed, lines=1500):
    """Logs in which identifiers also turn up where nobody expects them."""
    r = random.Random(seed)
    secrets, rows = set(), []
    for _ in range(lines):
        first, last = r.choice(FIRST), r.choice(LAST)
        email = f"{first}.{last}{r.randint(10, 99)}@corp-{r.randint(100, 999)}.example"
        ip = f"198.51.100.{r.randint(100, 255)}"
        host = f"{first}-pc{r.randint(1000, 9999)}"
        badge = f"B{r.randint(10**7, 10**8)}"
        found = [email, ip, host, badge]
        secrets.update(found)
        row = {
            "t": "2031-03-03T09:00:00Z",
            "user": email,
            "ip": ip,
            "device": {"host": host},
            "badge": badge,
            "action": "open",
            "size": 5,
        }
        any_secret = r.choice(found)
        match r.randint(0, 11):
            case 0:
                row["comment"] = f"call {any_secret}"
            case 1:
                row[any_secret] = 1  # in a field name
            case 2:
                row["action"] = any_secret
            case 3:
                row["t"] = any_secret
            case 4:
                row["size"] = any_secret
            case 5:
                row["user"] = f"{first} <{email}>"
            case 6:
                row["ip"] = f"{ip}9"
            case 7:
                row["device"] = {"host": f"{host} {email}"}
            case 8:
                row["user"] = [email]
            case 9:
                row["user"] = email.upper()
        text = json.dumps(row)
        if r.randint(0, 11) == 0:
            text = text[: r.randint(1, len(text) - 1)]
        rows.append(text)
    return "\n".join(rows) + "\n", secrets


def disguises(secret):
    data = secret.encode()
    yield from (secret, secret.split("@")[0], secret[::-1])
    yield from (data.hex(), base64.b64encode(data).decode().rstrip("="))
    for name in ("md5", "sha1", "sha256"):
        yield hashlib.new(name, data).hexdigest()[:16]


def assert_clean(text, secrets):
    text = text.lower()
    leaked = [d for s in secrets for d in disguises(s) if d.lower() in text]
    assert not leaked, f"{len(leaked)} leaks, such as {leaked[0]}"


@pytest.fixture
def case(tmp_path):
    (tmp_path / "policy.toml").write_text(POLICY)
    new_case(tmp_path / "case")
    return tmp_path


def arguments(folder, log):
    options = ["--policy", str(folder / "policy.toml"), "--case", str(folder / "case")]
    return ["mask", *options, "--out", str(folder / "out"), f"a={log}"]


@pytest.mark.parametrize("seed", range(4))
def test_files_and_messages_are_clean(case, seed, capsys):
    text, secrets = corpus(seed)
    (case / "log").write_text(text)
    assert cli.main(arguments(case, case / "log")) == 1
    printed = capsys.readouterr()
    written = "".join(p.read_text() for p in (case / "out").iterdir())
    assert len((case / "out" / "a.jsonl").read_text().splitlines()) > 300
    assert "quarantine" in printed.out
    assert_clean(written + printed.out + printed.err, secrets)
    for path in (case / "out").iterdir():
        assert_clean(path.name, secrets)


def test_the_search_for_leaks_finds_one():
    """The check itself has to work, or the tests above mean nothing."""
    with pytest.raises(AssertionError, match="leaks"):
        assert_clean("x MIRA.ELM@EXAMPLE.ORG x", {"mira.elm@example.org"})


def test_a_path_with_a_name_in_it_is_not_repeated(case, capsys):
    assert cli.main(arguments(case, case / "mira.elm@example.org.log")) == 2
    text = "".join(capsys.readouterr())
    assert "a: cannot be read" in text
    assert_clean(text, {"mira.elm@example.org"})


@pytest.mark.parametrize(
    "wrong", [["mask", "mira.elm@example.org"], ["mira.elm@example.org"], ["mask", "--mira.elm"]]
)
def test_wrong_arguments_are_not_repeated(wrong, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(wrong)
    assert stop.value.code == 2
    text = "".join(capsys.readouterr())
    assert "usage" in text
    assert_clean(text, {"mira.elm@example.org"})


def test_an_unexpected_crash_says_where_but_not_what(case, monkeypatch, capsys):
    def broken(*_):
        raise RuntimeError("could not handle mira.elm@example.org")

    (case / "log").write_text('{"user": "mira.elm@example.org"}\n')
    monkeypatch.setattr("mask_and_join.cli.mask_files", broken)
    assert cli.main(arguments(case, case / "log")) == 2
    text = "".join(capsys.readouterr())
    assert "RuntimeError" in text and "test_leaks.py" in text
    assert_clean(text, {"mira.elm@example.org"})
    assert not (case / "out").exists()


# Presses Ctrl-C at an exact moment: after a real error whose message quotes the value.
INTERRUPTED = """
import os, shutil, signal, sys
from pathlib import Path
from mask_and_join import cli, mask, policy

def press(then=lambda *_, **__: None):
    def pressed(*args, **options):
        os.kill(os.getpid(), signal.SIGINT)
        return then(*args, **options)
    return pressed

class Refused(policy.Refused):
    __init__ = press()

def broken(*_):
    raise RuntimeError("could not handle mira.elm@example.org")

{moment}
sys.exit(cli.main(sys.argv[1:]))
"""


@pytest.mark.parametrize(
    "moment",
    [
        "policy.Refused = Refused",
        "policy.Refused = Refused; shutil.rmtree = press(shutil.rmtree)",
        "policy.Refused = Refused; cli.print = press(print)",
        "cli.mask_files = broken; cli.print = press(print)",
        "Path.rename = press(Path.rename)",
    ],
    ids=["value", "and again while cleaning up", "and again at the end", "crash", "last step"],
)
def test_ctrl_c_says_nothing_and_leaves_nothing(case, moment):
    (case / "log").write_text('{"t": "mira.elm@example.org"}\n')
    code = INTERRUPTED.format(moment=moment)
    done = subprocess.run(
        [sys.executable, "-c", code, *arguments(case, case / "log")], capture_output=True, text=True
    )
    assert_clean(done.stdout + done.stderr, {"mira.elm@example.org"})
    assert (done.returncode, done.stdout, done.stderr) == (130, "", "interrupted\n")
    assert sorted(p.name for p in case.iterdir()) == ["case", "log", "policy.toml"]


def test_a_plain_hash_can_be_guessed_and_a_keyed_one_cannot():
    staff = [f"{f}.{n}@example.org" for f in FIRST for n in LAST]
    assert guess({plain_hash(s) for s in staff[:20]}, staff, plain_hash) == 20
    owner = Key(b"k" * 32)
    names = {owner.pseudonym("email", s) for s in staff[:20]}
    # The guesser knows this program, and so the format of the names. Only the key is missing.
    for stranger in (Key(b""), Key(bytes(32)), Key(b"x" * 32)):
        assert guess(names, staff, lambda s, key=stranger: key.pseudonym("email", s)) == 0
    assert guess(names, staff, lambda s: owner.pseudonym("email", s)) == 20


def test_demo_runs(capsys):
    assert cli.main(["demo"]) == 0
    text = capsys.readouterr().out
    assert "quarantine" in text
    for guessed in ("2 of 2 plain SHA", "0 of 3 names from this tool, without", "3 of 3 names"):
        assert guessed in text
    assert_clean(text, {"mira.elm@example.org", "tova.birch@example.org", "203.0.113.50"})
