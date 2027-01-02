# Contributing

Thank you for helping. Bug reports, fixes, documentation and new ideas are all welcome.

## Before you start

- **Found a security problem?** Do not open an issue or a pull request. Follow [SECURITY.md](SECURITY.md).
- **Small fix?** Send a pull request straight away.
- **Larger change or a new feature?** [Open an issue](https://github.com/redbricksoftware/kineticflux-runner/issues) first, so that we can agree on the approach before you put work into it.

## Set up and check your change

Fork the repository, make a branch from `main`, and see [Build and test](README.md#build-and-test) in the README. Before you open the pull request, run:

```bash
cargo clippy --workspace --all-targets
./tools/test-lane.sh units
```

If you changed a step, also run the tests whose names begin with its group or its name (`ls crates/kf-proof/tests`). GitHub runs all lanes on every pull request.

## Pull requests

- Keep each pull request to one subject, and say what it changes and why.
- Add a test that fails without your change, when the change can be tested.
- Update the README when behaviour or settings change.
- A new library must have a licence that [tools/third-party-notices.py](tools/third-party-notices.py) accepts. After a change of `Cargo.lock`, run it and commit `THIRD_PARTY_NOTICES.txt`.
- Errors that a user can see are plain sentences that say what to do.
- Every request that leaves the runner goes through `http_guard` or `pinned_socket`. Writes are never repeated when they may have happened.
- Never commit real keys, passwords or customer data. Use invented values in tests, and never call a real vendor from a test.
- CI may wait for a maintainer to approve it on your first pull request.

## The catalog

`catalog/catalog.v1.json` describes every step: its name, its inputs and outputs, its version. This file is the source; nothing generates it. `svc` takes a copy of it, and the editor and the component help read that copy. When you change a step:

1. Change the code in `crates/kf-engine`, and what the engine accepts in `crates/kf-engine/data/input_schemas_v1.json`.
2. Change the step in the catalog. When its inputs or outputs change, raise `version`, here, in `supported_component_versions` and in the input schema, and add a `changelog` entry. If saved steps need a change, set `breaking` and `upgrade`.
3. Run `./tools/check-catalog.py --format`, then `./tools/check-catalog.py origin/main` and `cargo test -p kf-engine --test catalog`.

After the merge, `svc` takes over the new catalog by naming the commit in its file `runner.commit`.

## Contributor agreement

Before we can merge your contribution, you need to accept the [contributor agreement](CONTRIBUTOR-AGREEMENT.md) by ticking the box in your pull request. Please read it first. In short: once merged, your contribution and its copyright belong to Red Brick Software. We credit you in this repository, but not in the product. You may add your name to [CONTRIBUTORS.md](CONTRIBUTORS.md) in the same pull request.
