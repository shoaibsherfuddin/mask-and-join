"""Masks files for one case. The case is a folder with a random key, and the key is the scope."""

import base64
import hmac
import json
import os
import secrets
import shutil
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO

from mask_and_join.policy import Source


class CaseError(Exception):
    """Something the user can fix. The message never contains a path or a value."""


class Key:
    def __init__(self, secret: bytes) -> None:
        self._secret = secret

    def __repr__(self) -> str:
        return "Key(hidden)"

    def pseudonym(self, kind: str, value: str) -> str:
        """HMAC-SHA256 of the kind and the value, cut to 100 bits."""
        digest = hmac.digest(self._secret, f"{kind}\0{value}".encode(), "sha256")
        return f"{kind}-{base64.b32encode(digest).decode().lower()[:20]}"


@dataclass(frozen=True)
class Count:
    masked: int
    quarantined: int


def new_case(folder: Path) -> None:
    try:
        folder.mkdir(mode=0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        with os.fdopen(os.open(folder / "case.key", flags, 0o600), "wb") as file:
            file.write(secrets.token_bytes(32))
    except FileExistsError:
        raise CaseError("the case folder already exists") from None
    except OSError:
        raise CaseError("the case folder cannot be created") from None


def load_key(folder: Path) -> Key:
    try:
        with (folder / "case.key").open("rb") as file:
            if os.fstat(file.fileno()).st_mode & 0o077:
                raise CaseError("the case key must be readable only by you (chmod 600)")
            secret = file.read()
    except OSError:
        raise CaseError("the case has no readable key") from None
    if len(secret) != 32:
        raise CaseError("the case key is damaged")
    return Key(secret)


def mask_files(
    policy: Mapping[str, Source], case: Path, sources: Mapping[str, Path], out: Path
) -> dict[str, Count]:
    """Writes one masked file per source and the quarantine list, or nothing at all."""
    if not sources.keys() <= policy.keys():
        raise CaseError("a source is not in the policy")
    key = load_key(case)
    if out.exists():
        raise CaseError("the output folder already exists")
    unfinished = None
    try:
        unfinished = Path(tempfile.mkdtemp(prefix=".mask-", dir=out.parent))
        counts = {}
        with (unfinished / "quarantine.jsonl").open("w", encoding="utf-8") as quarantine:
            for name, path in sources.items():
                counts[name] = mask_one(policy[name], key, name, path, unfinished, quarantine)
        unfinished.rename(out)
        return counts
    except OSError:
        raise CaseError("the output cannot be written") from None
    finally:
        if unfinished is not None:
            shutil.rmtree(unfinished, ignore_errors=True)


def mask_one(
    source: Source, key: Key, name: str, path: Path, folder: Path, quarantine: TextIO
) -> Count:
    try:
        log = path.open("rb")
    except OSError:
        raise CaseError(f"{name}: cannot be read") from None
    masked = quarantined = 0
    with log, (folder / f"{name}.jsonl").open("w", encoding="utf-8") as out:
        for number, line in enumerate(log, 1):
            row, problem = source.apply(line, key)
            if problem is None:
                masked += 1
                out.write(json.dumps(row) + "\n")
            else:
                quarantined += 1
                entry: dict[str, object] = {"source": name, "line": number}
                entry |= {"field": problem.field, "reason": problem.reason}
                quarantine.write(json.dumps(entry) + "\n")
    return Count(masked, quarantined)
