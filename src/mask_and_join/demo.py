"""Masks the example twice, as two cases, and shows what still joins and what no longer does."""

import hashlib
import json
import tempfile
from collections.abc import Callable, Iterable
from pathlib import Path

from mask_and_join.mask import Key, load_key, mask_files, new_case
from mask_and_join.policy import load_policy

EXAMPLE = Path(__file__).parent / "example"
FIRST = ["mira", "jonas", "ravi", "signe", "pavel", "imke", "oskar", "tova"]
LAST = ["elm", "oak", "hazel", "larch", "rowan", "maple", "aspen", "birch"]


def plain_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def guess(names: Iterable[str], candidates: Iterable[str], hide: Callable[[str], str]) -> int:
    """How many names somebody can explain by hiding a list of candidates in the same way."""
    return len(set(names) & {hide(c) for c in candidates})


def run() -> None:
    policy = load_policy(EXAMPLE / "policy.toml")
    sources = {name: EXAMPLE / f"{name}.jsonl" for name in policy}
    rows: dict[str, list[dict[str, str]]] = {}
    with tempfile.TemporaryDirectory() as folder:
        for case in ("a", "b"):
            new_case(Path(folder, case))
            out = Path(folder, f"{case}-out")
            mask_files(policy, Path(folder, case), sources, out)
            for file in sorted(out.iterdir()):
                lines = file.read_text(encoding="utf-8").splitlines()
                rows[f"{case}/{file.stem}"] = [json.loads(line) for line in lines]
        owner = load_key(Path(folder, "a"))

    refused = next(row["person"] for row in rows["a/vpn"] if row["result"] == "refused")
    print("Who was refused by the VPN, and what did the same person do next?\n")
    for source in ("vpn", "files"):
        for row in rows[f"a/{source}"]:
            if row["person"] == refused:
                print(f"  {source:<5}", *(str(value) for value in row.values()))

    print("\nIn quarantine, by line and reason only:\n")
    for row in rows["a/quarantine"]:
        print(f"  {row['source']} line {row['line']}: {row['field'] or 'record'}, {row['reason']}")

    people = [{row["person"] for row in rows[f"{case}/vpn"]} for case in ("a", "b")]
    staff = [f"{first}.{last}@example.org" for first in FIRST for last in LAST]
    plain = {plain_hash(s) for s in staff if s.startswith(("mira.e", "tova.b"))}
    stranger = Key(b"")  # Runs this very program, but has to do without the secret.
    without = guess(people[0], staff, lambda s: stranger.pseudonym("email", s))
    having = guess(people[0], staff, lambda s: owner.pseudonym("email", s))
    shared = len(people[0] & people[1])
    print(f"\nThe same log masked for a second case shares {shared} names with it.")
    print(f"Somebody with this program and a list of {len(staff)} possible addresses explains")
    print(f"  {guess(plain, staff, plain_hash)} of {len(plain)} plain SHA-256 hashes")
    print(f"  {without} of {len(people[0])} names from this tool, without the key")
    print(f"  {having} of {len(people[0])} names from this tool, with the key")
