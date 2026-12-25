"""The command line. No message repeats an argument, a path or a value from a log."""

import argparse
import signal
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import NoReturn

import mask_and_join
from mask_and_join import demo
from mask_and_join.mask import CaseError, mask_files, new_case
from mask_and_join.policy import PolicyError, load_policy


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        """The standard message quotes what was typed, which may be a name."""
        self.print_usage(sys.stderr)
        self.exit(2, "mask-and-join: these arguments do not fit\n")


def arguments(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = Parser(prog="mask-and-join", description=mask_and_join.__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="mask an invented example for two cases")
    case = commands.add_parser("new-case", help="create a folder with a new random key")
    case.add_argument("folder", type=Path)
    mask = commands.add_parser("mask", help="mask log files for a case")
    mask.add_argument("--policy", type=Path, required=True)
    mask.add_argument("--case", type=Path, required=True)
    mask.add_argument("--out", type=Path, required=True, help="a folder that does not exist yet")
    mask.add_argument("sources", nargs="+", metavar="NAME=FILE", help="a source and its log")
    return parser.parse_args(argv)


def run(args: argparse.Namespace) -> int:
    if args.command == "demo":
        demo.run()
        return 0
    if args.command == "new-case":
        new_case(args.folder)
        print("created a key for the case: whoever has it can test guesses, so do not share it")
        return 0
    sources = {}
    for given in args.sources:
        name, separator, path = given.partition("=")
        if not separator or name in sources:
            raise CaseError("give every source once, as NAME=FILE")
        sources[name] = Path(path)
    counts = mask_files(load_policy(args.policy), args.case, sources, args.out)
    for name, count in counts.items():
        print(f"{name}: {count.masked} masked, {count.quarantined} in quarantine")
    return 1 if any(count.quarantined for count in counts.values()) else 0


def interrupt(*_: object) -> None:
    """Stops at the first Ctrl-C. A second one must not disturb the cleaning up."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    raise KeyboardInterrupt


def guarded(argv: Sequence[str] | None) -> int:
    try:
        return run(arguments(argv))
    except (CaseError, PolicyError) as error:
        print(f"mask-and-join: {error}", file=sys.stderr)
    except Exception as error:  # A normal traceback would print the message, and with it the data.
        print(
            f"mask-and-join: unexpected {type(error).__name__}, details withheld", file=sys.stderr
        )
        for frame in traceback.extract_tb(error.__traceback__):
            print(f"  {Path(frame.filename).name}:{frame.lineno}", file=sys.stderr)
    return 2


def main(argv: Sequence[str] | None = None) -> int:
    if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
        signal.signal(signal.SIGINT, interrupt)
    try:
        return guarded(argv)
    except KeyboardInterrupt:  # Its traceback would include the error it interrupted.
        print("interrupted", file=sys.stderr)
        return 130
