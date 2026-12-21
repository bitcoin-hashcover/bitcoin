# Hashstone script vectors

Core and rbitcoin each have a test for `pq_script_assets.json`. When one project
updates its copy, both tests can still pass even if they no longer cover the same
spends. These scripts compare the inputs first, then run both projects' native
tests and record what each verifier returned for each spend.

Run the commands below from `contrib/hashstone-vectors`.

## Compare two copies of the test data

If you have both repositories locally, this check only needs Python.

```sh
python3 compare.py --strict --files ../../src/test/data/pq_script_assets.json \
  "$RBITCOIN/crates/rbitcoin-consensus/tests/fixtures/pq_script_assets/pq_script_assets.json"
```

Set `RBITCOIN` to the root of your rbitcoin checkout. Cases are matched by their
unique `comment`. File order and object key order can differ. The order of
witness items and other arrays must match. A difference is reported by case
name and field, so you can tell a changed flag from a changed transaction
without reading a diff of the transaction hex.

Use `--json` to list all extra cases. Without `--strict`, extra cases in
rbitcoin are allowed. Exit codes are 0 for a match, 1 for differences and 2
for an input error. Running `python3 compare.py --strict` without local paths
downloads the pinned P-521 fixtures and checks their SHA-256 digests.

## Test a Core change

On Linux, use Python 3.12 or later, Git, CMake, Ninja, a C++ compiler, Boost
headers and Rust with Cargo. The [workflow](../../.github/workflows/hashstone-vectors.yml)
lists the packages and Rust version used in CI.

```sh
python3 -m unittest -v
python3 native.py --checkout ../.. --jobs 3 --output checkout.json
```

Commit your change before running this command. It exports `HEAD` with
`git archive`, so it skips local edits. The report records the commit tested.
The runner downloads and builds a pinned copy of rbitcoin. Use a disposable
build environment. You do not need a running node or a copy of the blockchain.

Both sides must have the same cases for this run. If the fixture has changed,
use `compare.py` to see which entries differ before updating the reference.

## Reproduce the two reference runs

| Core snapshot | Accepted by both | Rejected by both | Shared cases | Report |
| --- | ---: | ---: | ---: | --- |
| [P-521](https://github.com/rbitcoin-org/bitcoin/tree/823292296d5f9aa67df697d483589313d7bb5458) | 81 | 72 | 153 | [P-521 results](results/p521-2026-12-21.json) |
| [Hashcover](https://github.com/bitcoin-hashcover/bitcoin/tree/a1ccb975db4e16aa95f54bbc741a4b2460e0c4b8) | 58 | 46 | 104 | [Hashcover results](results/2026-12-21.json) |

Both runs use the [same rbitcoin revision](https://github.com/rbitcoin-org/rbitcoin/tree/e3b2f3ed59581627aeadb33c5d6021864a67823a).
The P-521 snapshot is the source listed in [rbitcoin's fixture notes](https://github.com/rbitcoin-org/rbitcoin/blob/e3b2f3ed59581627aeadb33c5d6021864a67823a/crates/rbitcoin-consensus/tests/fixtures/README.md).
The earlier Hashcover snapshot has 104 of those 153 cases. rbitcoin still runs
the other 49 in that comparison, but they do not count towards the shared total.

```sh
python3 native.py --profile p521 --output p521.json
cmp p521.json results/p521-2026-12-21.json
python3 native.py --profile hashcover --output hashcover.json
cmp hashcover.json results/2026-12-21.json
```

The runner checks the source archive digest, commit and fixture digest before
building either pinned project. To reuse downloaded archives, pass
`--archives DIR` with the GitHub tarballs named `bitcoin-<commit>.tar.gz` and
`rbitcoin-<commit>.tar.gz` using the full commit IDs. Cargo uses the lockfile
and still needs registry access or a populated cache.

## Reading a result

The runner adds logging to temporary copies of the tests. It builds
[Core's Boost test](../../src/test/pq_script_assets_tests.cpp) with the flag
parser from `transaction_tests.cpp` and runs [rbitcoin's script test](https://github.com/rbitcoin-org/rbitcoin/blob/e3b2f3ed59581627aeadb33c5d6021864a67823a/crates/rbitcoin-consensus/tests/script/pq_script_assets.rs).
The verifiers and their inputs stay unchanged.

Each row records the result under the flags listed in the fixture. Core also
checks other flag combinations. A rejection is a passing case when the native
tests confirm the expected error. Each implementation uses its own wording,
so the report keeps both messages and omits the transaction ID suffix from
rbitcoin's message. A missing case, duplicate result or failed assertion stops
the run.

The 104 original cases kept their verdicts and error messages. Of the 49
additional cases, 44 cover P-521 and five combine it with P2MR. Two cases
exercise the rules before activation. They list `P521` in `requires` but
have `p521_enabled` set to false. Both were accepted.

These checks cover only the published examples and their listed flags. Two
implementations can agree on every example and still differ on other inputs.
