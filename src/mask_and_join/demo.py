"""Masks the example twice, as two cases, and shows what still joins and what no longer does."""

import hashlib
import json
import tempfile
from collections.abc import Iterable
from pathlib import Path

from mask_and_join.mask import mask_files, new_case
from mask_and_join.policy import load_policy

EXAMPLE = Path(__file__).parent / "example"
FIRST = ["mira", "jonas", "ravi", "signe", "pavel", "imke", "oskar", "tova"]
LAST = ["elm", "oak", "hazel", "larch", "rowan", "maple", "aspen", "birch"]


def guess(names: Iterable[str], candidates: Iterable[str]) -> int:
    """How many names somebody without the key can explain by hashing a list of candidates."""
    hashes = {hashlib.sha256(c.encode()).hexdigest() for c in candidates}
    return len(set(names) & hashes)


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
    plain = {
        hashlib.sha256(s.encode()).hexdigest() for s in staff if s.startswith(("mira.e", "tova.b"))
    }
    shared = len(people[0] & people[1])
    print(f"\nThe same log masked for a second case shares {shared} names with it.")
    print(f"With a list of {len(staff)} possible addresses, somebody without the key explains")
    print(f"  {guess(plain, staff)} of {len(plain)} addresses hidden by a plain SHA-256")
    print(f"  {guess(people[0], staff)} of {len(people[0])} names from this tool")
