# mask-and-join

**Hand over the logs of one investigation without handing over the names, and still be able to follow a person from one log to the next.**

An analyst wants help with a case. The logs contain email addresses, IP addresses and computer names. Removing them makes the logs useless, because nobody can see any more that the refused VPN login and the large download were the same person. This tool replaces each identifier with a name that is the same everywhere *in this case* and different in every other one.

```console
$ uv run mask-and-join demo
Who was refused by the VPN, and what did the same person do next?

  vpn   2031-03-03T21:14:03+00:00 email-2cewb3c7hrbu5roczaex ip-oer5qc5sq6upjxhtaqur refused
  vpn   2031-03-03T21:14:31+00:00 email-2cewb3c7hrbu5roczaex ip-oer5qc5sq6upjxhtaqur connected
  files 2031-03-03T21:16:12+00:00 email-2cewb3c7hrbu5roczaex host-vmhsjp3oynha6pbr6yve download 48211932
  files 2031-03-03T21:18:40+00:00 email-2cewb3c7hrbu5roczaex host-vmhsjp3oynha6pbr6yve download 9120044

In quarantine, by line and reason only:

  vpn line 5: person, not an email address
  files line 4: action, not one of the listed values
  files line 5: record, not valid JSON

The same log masked for a second case shares 0 names with it.
Somebody with this program and a list of 64 possible addresses explains
  2 of 2 plain SHA-256 hashes
  0 of 3 names from this tool, without the key
  3 of 3 names from this tool, with the key
```

In [the original logs](src/mask_and_join/example) this person's address is written three ways (`tova.birch@…`, `Tova.Birch@…`, `TOVA.BIRCH@…`), the IP address two ways and the computer name two ways. They still join. All people and logs are invented. Your names will differ, because every run of the demo makes new keys.

## Run it

You need [uv](https://docs.astral.sh/uv/). There are no other dependencies.

```console
$ git clone https://github.com/shoaibsherfuddin/mask-and-join && cd mask-and-join
$ uv run mask-and-join demo
```

With files, using the example's policy and logs:

```console
$ uv run mask-and-join new-case case-17
$ cd src/mask_and_join/example
$ uv run mask-and-join mask --policy policy.toml --case ../../../case-17 --out ../../../case-17-out vpn=vpn.jsonl files=files.jsonl
vpn: 4 masked, 1 in quarantine
files: 3 masked, 2 in quarantine
```

The exit code is 0 if every record was masked, 1 if some are in quarantine and 2 if nothing was written. Ctrl-C prints only `interrupted` and exits with 130. (In the first moment, while Python itself is still starting, it shows Python's own message, but no log has been opened by then.) The output folder gets its name at the very end, so if it is there, it is complete.

## The policy decides what leaves

A field that is not listed is dropped, whatever it contains. There is no option to pass a field on as it is.

```toml
[files]
time = { from = "when", as = "time" }
person = { from = "actor.email", as = "email" }
action = { from = "action", as = "choice", values = ["read", "download", "delete"] }
bytes = { from = "size", as = "number", min = 0, max = 1_000_000_000_000, optional = true }
```

| `as` | What comes out |
| --- | --- |
| `email`, `ip`, `host` | A pseudonym, after different spellings have been made equal |
| `id` | A pseudonym of the exact text |
| `time` | The time in UTC. A time without a zone is refused |
| `choice` | The text, if it is one of the listed `values` |
| `number` | The number, if it lies between `min` and `max`, which must both be finite |

If one listed field does not fit, the **whole record** goes to quarantine. An optional field may be absent or `null`. But if `actor` is suddenly a text, a field from `actor.email` does not fit, optional or not. The quarantine names the source, the line, the field and a fixed reason, never the value. You look it up in the original.

## How it works

A pseudonym is HMAC-SHA256 from Python's standard library over the kind and the value, cut to 100 bits. The key is 32 random bytes in the case folder, and only you can read it. A new case has a new key, so its names cannot be compared with an older one.

**Why not a plain hash?** Because identifiers are easy to list. Whoever has the staff directory can hash every address in it and compare, as the demo does. Against this tool the same list is worth nothing without the key, and explains every name with it.

**Why no table of names?** A table could translate names back, which is handy, but it is a second copy of everything you wanted to protect. The price: this tool cannot undo a pseudonym. Somebody with the key can only test a guess.

**Errors are output too.** Normal error messages quote what went wrong: a file name, an argument, a value. Here they do not, and an unexpected crash reports only its type and line numbers.

## What it does not do

**This is pseudonymization, not anonymization. Treat the output as personal data.**

- **Patterns stay.** Someone who knows that Tova logged in at 21:14:31 finds that line, and with it everything else under that name. Exact times and sizes can identify a person or a file.
- The most active name in a log may be easy to guess from how active it is.
- Whoever has the key can test any guess. Do not send it along, and delete it when the case is closed.
- Two addresses of the same person stay two names. A user name does not join with an email address.
- Local parts of email addresses are treated as not case-sensitive, which is common but not guaranteed.
- `values` and `number` come out as they are. A badge number declared as a `number` would leak.
- It reads JSON with one object per line, and nothing else.

## Tests

```console
$ uv run pytest
```

The leak tests generate 6,000 invented records in which identifiers also turn up in comments, field names, broken lines and fields where they do not belong. Then they search every output file and message for each identifier, as it is, backwards, in hex, in base64 and as a plain hash. A separate test checks that this search does find a leak. The pseudonym itself is compared with a value computed by OpenSSL. MIT license.
