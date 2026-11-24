# Contributing to busbar-auth-sigv4

Thanks for your interest in improving `busbar-auth-sigv4`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `auth-sigv4/` holds the plugin's logic and `auth-sigv4-plugin/` is the thin `cdylib` that packages it as a droppable `kind: auth` plugin. busbar itself is a git dependency
pinned to the commit in `.busbar-ref`. The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI tests against the commit in `.busbar-ref`. It runs formatting,
strict Clippy, dependency checks and this repository's Rust tests. The SDK suites exercise the
linked plugin, and the admission test uses core's published packer and test harness to admit the
freshly built library. CI builds it with the `dropped-in` feature and supplies the absolute artifact
paths.

Keep product assertions in this repository. Exercise both actual loading paths and retain negative
cases that distinguish a refused input or failed operation from success. There is no shared kind
script or generated host adapter. Configure any real service backends and existing test-only
features in this repository's registry entry; test-image features do not change production builds.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Before you open a pull request

```bash
cargo fmt --all -- --check
```

Use the GitLab CI `lint`, `supply-chain`, and `test` jobs for the remaining checks. Follow the
[README's test recipe](README.md#tests) to reproduce the tests on Linux. Add or update tests for
any behavior change, and update the README when you change behavior or config. Keep commits
focused and describe what changed, why, and how it was verified.
