"""The policy: which fields may leave, and what each one has to look like.

Nothing here puts a value from a log into a message. A record that does not fit is described by a
field name from the policy and a fixed reason.
"""

import ipaddress
import json
import math
import re
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol


class PolicyError(Exception):
    """The policy itself is wrong."""


class Pseudonyms(Protocol):
    def pseudonym(self, kind: str, value: str) -> str: ...


@dataclass(frozen=True)
class Problem:
    """Why a record was not passed on. It never contains anything from the record."""

    field: str | None
    reason: str


class Refused(Exception):
    """Carries only a fixed reason."""


LOCAL = r"[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
EMAIL = re.compile(rf"{LOCAL}@{LABEL}(?:\.{LABEL})*")
HOST = re.compile(rf"(?=.{{1,253}}\Z)(?:{LABEL}\.)*(?![0-9]+\Z){LABEL}")


def email(text: str) -> str:
    if not EMAIL.fullmatch(text.lower()):
        raise Refused("not an email address")
    return text.lower()


def ip(text: str) -> str:
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        raise Refused("not an IP address") from None
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:  # Only means something on one machine.
            raise Refused("not an IP address")
        address = address.ipv4_mapped or address
    return str(address)


def host(text: str) -> str:
    name = text.lower().removesuffix(".")
    if not HOST.fullmatch(name):
        raise Refused("not a host name")
    return name


def identifier(text: str) -> str:
    if not 0 < len(text) <= 256:
        raise Refused("not an identifier")
    return text


# Every kind has one way to write a value, so that two spellings of it still join.
IDENTIFIERS: dict[str, Callable[[str], str]] = {
    "email": email,
    "ip": ip,
    "host": host,
    "id": identifier,
}
SETTINGS = {**{kind: set[str]() for kind in IDENTIFIERS}, "time": set[str]()}
SETTINGS |= {"choice": {"values"}, "number": {"min", "max"}}


def as_text(value: object) -> str:
    if not isinstance(value, str):
        raise Refused("not text")
    try:
        value.encode()
    except UnicodeEncodeError:  # Half of a surrogate pair, which JSON allows.
        raise Refused("not text") from None
    return value


def is_number(value: object) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool)


@dataclass(frozen=True)
class Field:
    name: str
    path: tuple[str, ...]
    kind: str
    optional: bool
    values: tuple[str, ...] = ()
    low: float = 0
    high: float = 0

    def convert(self, value: Any, key: Pseudonyms) -> object:
        if self.kind in IDENTIFIERS:
            return key.pseudonym(self.kind, IDENTIFIERS[self.kind](as_text(value)))
        if self.kind == "choice":
            if not isinstance(value, str) or value not in self.values:
                raise Refused("not one of the listed values")
            return value
        if self.kind == "number":
            if not is_number(value) or not self.low <= value <= self.high:
                raise Refused("not a number in the allowed range")
            return value
        try:
            time = datetime.fromisoformat(as_text(value))
            if time.tzinfo is None:
                raise Refused("not a time with a zone")
            return time.astimezone(UTC).isoformat()
        except (ValueError, OverflowError):
            raise Refused("not a time with a zone") from None


def no_repeats(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) != len(pairs):  # Readers disagree about which of the two counts.
        raise Refused("a field appears twice")
    return found


def no_constants(_: str) -> None:
    raise Refused("not valid JSON")


@dataclass(frozen=True)
class Source:
    fields: tuple[Field, ...]

    def apply(
        self, line: bytes, key: Pseudonyms
    ) -> tuple[dict[str, object] | None, Problem | None]:
        """The masked record, or the reason why there is none."""
        name = None
        try:
            try:
                record = json.loads(
                    line.decode(), object_pairs_hook=no_repeats, parse_constant=no_constants
                )
            except (ValueError, RecursionError):
                raise Refused("not valid JSON") from None
            if not isinstance(record, dict):
                raise Refused("not an object")
            row: dict[str, object] = {}
            for field in self.fields:
                name = field.name
                value: Any = record
                for step in field.path:
                    if value is None:
                        break
                    if not isinstance(value, dict):
                        raise Refused("not inside an object")
                    value = value.get(step)
                if value is not None:
                    row[name] = field.convert(value, key)
                elif not field.optional:
                    raise Refused("missing")
        except Refused as refused:
            return None, Problem(name, str(refused))
        return row, None


def parse_field(where: str, name: str, given: object) -> Field:
    where = f"{where}.{name}"
    if not isinstance(given, dict) or not isinstance(given.get("from"), str) or not given["from"]:
        raise PolicyError(f"{where}: `from` must name the field to read")
    kind = given.get("as")
    if not isinstance(kind, str) or kind not in SETTINGS:
        raise PolicyError(f"{where}: `as` must be one of {', '.join(SETTINGS)}, not {kind}")
    for setting in given.keys() - {"from", "as", "optional"} - SETTINGS[kind]:
        raise PolicyError(f"{where}: unknown setting {setting}")
    optional = given.get("optional", False)
    if not isinstance(optional, bool):
        raise PolicyError(f"{where}: `optional` must be true or false")
    values, low, high = given.get("values", []), given.get("min", 0), given.get("max", 0)
    if kind == "choice" and not (
        isinstance(values, list) and values and all(isinstance(v, str) for v in values)
    ):
        raise PolicyError(f"{where}: `values` must list the texts that may leave")
    if kind == "number" and not (
        {"min", "max"} <= given.keys()
        and is_number(low)
        and is_number(high)
        and -math.inf < low <= high < math.inf
    ):
        raise PolicyError(f"{where}: a number needs min and max, both finite")
    return Field(name, tuple(given["from"].split(".")), kind, optional, tuple(values), low, high)


def parse_policy(text: str) -> dict[str, Source]:
    try:
        tables = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise PolicyError("the policy is not valid TOML") from None
    if not tables:
        raise PolicyError("the policy has no sources")
    policy = {}
    for source, fields in tables.items():
        if not re.fullmatch(r"[a-z][a-z0-9_-]*", source) or source == "quarantine":
            raise PolicyError("a source name needs lower-case letters and cannot be quarantine")
        if not isinstance(fields, dict) or not fields:
            raise PolicyError(f"{source} has no fields")
        policy[source] = Source(tuple(parse_field(source, n, f) for n, f in fields.items()))
    return policy


def load_policy(path: Path) -> dict[str, Source]:
    try:
        return parse_policy(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        raise PolicyError("the policy cannot be read") from None
