# busbar-auth-sigv4

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-auth-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

A `kind: auth` plugin (config alias `sigv4`) for AWS Signature Version 4 in both directions: it
signs outbound requests and held event streams, and it verifies inbound `AWS4-HMAC-SHA256`
requests against Busbar-issued `sigv4` credentials. It is **linked into the default Busbar 1.6.0
distribution** and can also be packaged as a droppable signed plugin tarball for core-only builds.

| kind | alias | crates | busbar | license |
|---|---|---|---|---|
| `auth` | `sigv4` | `busbar-auth-sigv4` (logic, rlib), `busbar-auth-sigv4-plugin` (cdylib) | 1.6.0 (SDK `=1.6.0-rc.2` at the Busbar core tag named in `.busbar-ref`) | Apache-2.0 |

## What it does

- **Outbound** (an outbound auth binding with `style: sigv4`): every request Busbar sends through
  the binding is signed with SigV4 (`authorization`, `x-amz-date`, `x-amz-content-sha256`, and
  `x-amz-security-token` for a temporary credential), with the operator's own credential (or a
  caller's lent credential when the host supplies one; Busbar 1.6.0 does not yet lend caller
  credentials to `sigv4` bindings).
- **Outbound event stream** (`style: sigv4-eventstream`): signs the opening request and each
  message on a held stream. Use it on a provider or upstream member with its own credential. The
  plane must supply encoded inner events; the shipped 1.6.0 planes do not produce them.
- **Inbound**: a client request carrying an `AWS4-HMAC-SHA256` `Authorization` is verified against
  the Busbar-issued `sigv4` credential its AccessKeyId names.

## Installation & enabling (Busbar 1.6.0)

**Default build.** The plugin is linked into the default `busbar` 1.6.0 binary. Nothing needs to
be installed, and no `plugins.enabled: true` is required.

**Core-only / minimal builds.** The `busbar-auth-sigv4-plugin` crate builds the same plugin as a
`cdylib` that exports one symbol, `busbar_plugin`. Drop the signed `.tar.gz` into `plugins.dir`:

```yaml
plugins:
  enabled: true
  dir: plugins
```

Busbar verifies a first-party tarball through its release seal: a keys document signed by one of
the ECDSA P-256 plugin root keys compiled into the binary names the current plugin release signer,
and that signer's release manifest lists the artefact's SHA-256. Check the result with `busbar --list-plugins` and `busbar --validate`.

## Configuration (1.6.0 YAML)

An instance config has the shape `{style?, credential?, settings?}`; unknown top-level keys are
refused. With no `style`, an empty config (`{}`) opens an **inbound verifier**. With a `style`, the
instance is one **outbound binding**.

### Inbound verification

Declare the verifier as an identity provider and reference it by bare name from an auth chain:

```yaml
identity-providers:
  aws-sigv4:            # the instance name; `module:` is the plugin behind it
    module: sigv4       # no settings: an empty config opens the inbound verifier
    issued_kinds: [sigv4] # required: lets this instance look up Busbar-issued sigv4 credentials

auth:
  chain: [aws-sigv4]
```

`issued_kinds: [sigv4]` is required. Without it Busbar never answers the verifier's credential
lookup, and every SigV4 request gets a 401. Mint each client's key through the admin API with
`"issue": ["sigv4"]`; the response's `issued` entry holds the access key id (`public_id`) and the
secret access key (`secret`, shown once) the client signs with.

### Outbound binding

`credential` is a Busbar secret reference (core hands the plugin `{"$secret": n}`, with `n` in
`1..=65535`). A `sigv4` binding may omit it for passthrough-only signing (note: Busbar 1.6.0's
host does not yet lend caller credentials to `sigv4` bindings, so omitting `credential` refuses
outbound calls until core supports lending them); a `sigv4-eventstream` binding requires it and
refuses a lent caller credential. For example:

```yaml
style: sigv4                     # or sigv4-eventstream
credential: { env: AWS_SIGV4_CREDENTIAL }
settings:
  service: bedrock
  region_after: [bedrock-runtime]
  region_default: us-east-1
```

See Busbar's
[configuration reference](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md)
for where outbound auth bindings attach to providers and upstreams.

### Settings

Both outbound styles take the same settings.

| key | type | required | meaning |
|---|---|---|---|
| `style` | string | for a binding | `sigv4` or `sigv4-eventstream`; any other style is refused |
| `credential` | secret reference | `sigv4-eventstream`: yes; `sigv4`: no | `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`; absent on `sigv4` = passthrough-only (not yet supplied by the Busbar 1.6.0 host) |
| `settings.service` | string | yes | the AWS service the signature is scoped to (e.g. `s3`, `execute-api`); trimmed, 1 to 64 of `a-z`, `0-9`, `-` |
| `settings.region` | string | no | explicit signing region (e.g. `us-east-1`); trimmed, 1 to 64 of `a-z`, `0-9`, `-`; must not be blank |
| `settings.region_after` | list of strings | no | provider host labels, e.g. `["bedrock-runtime"]`, each trimmed, 1 to 63 of `a-z`, `0-9`, `-`. The label after the first matching label supplies the region. |
| `settings.region_default` | string | no | fallback signing region, same shape as `region`; must not be blank. The plugin logs a warning each time it uses the default. |

An explicit `region` always wins. With `region_after` absent or an empty list, the signer reads the region code
before `amazonaws.com` (or `amazonaws.com.cn`) in `<service>.<region>.amazonaws.com`, or before
`vpce` in an interface endpoint's `<id>.<service>.<region>.vpce.amazonaws.com`. DNS spelling is
case-insensitive for these AWS endpoints. With a non-empty `region_after`, the signer uses that
rule instead. If the applicable rule finds no region, it uses `region_default` when set; with a
non-empty `region_after` and no `region_default`, it then falls back to the standard AWS endpoint
rule. It refuses the call if none of these supplies a region.

Apart from the legacy `region_unread` (dropped before validation at both `check` and `open`; see
below), any other settings key is refused by name (``settings: unknown key `<k>` ``), never ignored. A
`service` or `region` that is not of the shape above is refused at `check` (`busbar --validate`)
and `open` alike (`settings.service: ...`, `settings.region: ...`). A config that cannot open is
refused `R_CONFIG` with one line per finding; no line carries a credential's bytes.

### Upgrading signing settings

`region_unread` (a warning text earlier releases stored beside a defaulted region) is not a 1.6.0
setting: `open` drops it with one report line and hands the canonical config back to Busbar. A
binding that needs a default for a host that names no region can set `region_default`.

`content_type` is not a signing setting and is refused as an unknown key. The signer covers the
actual `content-type` request header; whatever writes a binding's settings must write only the
current signing settings. If a stored SigV4 binding's settings contain `content_type`, remove that
member during configuration migration, before validation. Do not remove or change the request's
`content-type` header. See the
[Busbar 1.6 migration guide](https://getbusbar.com/docs/migration-1-6/).

## Behavior

### The credential

`ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`. One that is not UTF-8, has no `:`, has an empty
access key id or secret, an empty session token, or an access key id or session token no header
value may carry, refuses the call. So does a secret holding ASCII whitespace or a control byte, such
as the trailing newline of a credential file. The access key id also cannot contain `/` or `,` or start with
Unicode whitespace, so it can be read intact from the `Authorization` header. Each finding for the
binding's own credential is reported on its own `credential: ...` line. Caller credential findings
use `caller credential: ...` and are joined on one line. Both omit the credential's bytes.

The binding's own credential is read through custody on every call that signs with it. Ordinary
requests and new streams use the rotated credential immediately. Existing streams must be
reopened after rotation. In passthrough, the plugin signs with the caller's lent credential and
skips the custody read. Between calls it holds only the operator credential's signing key for the
current day, region and service, with a SHA-256 fingerprint of the secret. A change to any of
these replaces it and wipes the old key; it is also wiped on drop. A caller's lent credential's
signing key is derived for its one request and never held. A `sigv4` binding without a credential
is passthrough-only: it signs only with a caller's credential, and a request asked to sign with the
operator's own fails (it is never sent unsigned).

### What is signed

The method, the canonical URI, the canonical query, every `content-type` and `content-md5` value
the request is sent with, `host`, every `x-amz-*` header the request is sent with, `x-amz-date`,
`x-amz-content-sha256` (the SHA-256 of the body) and, for a temporary credential,
`x-amz-security-token`. The canonical URI is the path normalized (`//` collapsed, `.` and `..`
resolved) and encoded twice, except for the S3 signing names `s3`, `s3-outposts`,
`s3-object-lambda` and `s3express` (exactly these, as the AWS SDKs sign them), whose path is
encoded once and never normalized. The canonical query is each name and value decoded and
re-encoded (uppercase hex), sorted by name then value.

A signature is bound to one request: the style is declared per-request, so Busbar never caches or
shares it. The signer refuses requests and stream frames with a clock later than
`9999-12-31T23:59:59Z` because SigV4 dates require a four-digit year.

### Signing a held stream

`sigv4-eventstream` sets `x-amz-content-sha256` to `STREAMING-AWS4-HMAC-SHA256-EVENTS` and uses the
same marker in the canonical request. The opening signature seeds the chain. For each message, the
signer reads the binding's current credential. If the access key ID, secret or session token differs
from the opening credential, the signer refuses the frame with `R_BAD_CREDENTIAL`. Reopen the
stream to start a new signature chain. Otherwise the signer uses the frame's UTC date and the
opening request's region and service to derive the signing key.

The payload is the inner event exactly as supplied. The outer event carries the binary
`:chunk-signature` and `:date` headers and both CRC32 checksums. An orderly close emits a signed,
empty event. An empty data message is refused because those wire bytes signify the end.

### Inbound verification

- The verifier claims requests whose first `authorization` line opens with the whole
  `AWS4-HMAC-SHA256` scheme token, matched without regard to ASCII case. Other requests fall
  through to Busbar's next auth path.
- Otherwise every failure is the one opaque 401, and the plugin's own log names the reason
  (`malformed`, `missing-date`, `expired`, `signed-headers`, `signature`, `crypto`, ...), never the
  signature, the secret or a token.
- Signed-header list errors, missing signed host or other ordinary signed headers, date validation
  failures and credential verification failures log the escaped, capped AccessKeyId. A missing or
  unsigned `x-amz-date`, or an unsigned `x-amz-content-sha256`, logs a fixed description. Other
  structural and payload failures also log fixed descriptions such as
  `unparseable SigV4 authorization` or `payload hash mismatch`.
- The `Authorization` must parse and its signature must be 64 lowercase hex digits.
  `x-amz-date` and `host` must be present and signed; `x-amz-content-sha256` is optional, and if
  present must be signed. When there is no `x-amz-content-sha256` line (as on standard boto3 and
  AWS CLI requests to Bedrock), the verifier hashes the body itself for the canonical request. When
  there is no `host` line, as on HTTP/2, the request's authority supplies the host. The verifier
  refuses `UNSIGNED-PAYLOAD` and checks that `x-amz-date` is within 5 minutes of Busbar's clock and
  matches the credential scope's date. Before hashing the body, it checks that all signed headers
  are present and, when `x-amz-content-sha256` is sent, that it is 64 hex digits in either case.
  Before asking for the credential, it checks that the body's SHA-256 equals any signed
  `x-amz-content-sha256`. Busbar must keep the request immutable across lookup. On the second call
  the verifier uses that checked header in the signature calculation without hashing the body again.
- Repeated `Credential`, `SignedHeaders` or `Signature` parameters and impossible calendar dates
  are refused. The `authorization` header (for the `AWS4-HMAC-SHA256` scheme) and the
  `x-amz-security-token` header (unconditionally) are declared credential carriers, so Busbar
  strips them before forwarding upstream whatever the verdict.
- Every occurrence of a signed header must be readable as visible ASCII or tabs; an unreadable
  duplicate refuses verification instead of being omitted from the signed value.
- The signature is recomputed the AWS way (as above, the credential scope's service choosing the
  S3 rule or not; a repeated signed header is all its values, comma-joined in order) with the
  credential Busbar issued under the AccessKeyId (`ISSUED_WANTED`, kind `sigv4`: the plugin asks
  and is called again with the secret), compared in constant time. An unknown, disabled or revoked
  AccessKeyId is checked against a fixed dummy secret in equal time. Only a verified signature over
  a live credential admits; the identity's subject is the AccessKeyId, and the verdict is never
  cached.
- Busbar issues `sigv4` credentials in the AWS long-term key shape: `AKIA` followed by 16 of
  `A-Z0-9` (20 characters), with a 40-character secret over the base64 alphabet.

## Security

- **Fail closed.** A credential that cannot sign, a request that cannot be signed, or a signature
  no header may carry refuses the call; a request is never sent unsigned. Every inbound failure is
  the same opaque 401.
- **No secret retention.** The binding's own credential is read through Busbar's custody on every
  call that signs with it; a lent caller credential is used for its one request only. The only
  held key material is the operator credential's per-day signing key, matched by a SHA-256
  fingerprint (never a copy of the secret) and wiped on replacement and on drop.
- **No crypto of its own.** HMAC-SHA256 and SHA-256 are the host's; the crates are
  `#![forbid(unsafe_code)]`, hold no process-global state, and the cdylib exports exactly one
  symbol, `busbar_plugin`.
- **Logs never carry secrets.** Refusals and diagnostics omit signatures, secrets, session tokens
  and credential bytes.

Plugin signing and verification are described in Busbar's
[verification guide](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md) and
[plugin documentation](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md). Report
vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Build

Build the dropped-in library from the repository root on Linux. The `dropped-in` feature exports
the `busbar_plugin` entry point that Busbar's loader looks up.

```bash
cargo build --release --locked -p busbar-auth-sigv4-plugin --lib --features dropped-in
```

This writes `target/release/libbusbar_auth_sigv4_plugin.so` with Cargo's default target directory.

## Tests

The Cargo test suite does not build the dropped-in library: its admission test requires an
already-built library supplied through `BUSBAR_PLUGIN_CDYLIB`, and uses Busbar core's plugin packer
and test harness at the Busbar core tag named in `.busbar-ref`. To run it, first build the library
as above on native Linux. The harness accepts `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`.
Supply absolute paths to `busbar-plugin-pack` and `busbar-testharness` executables built from that
tag for your architecture:

```bash
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_auth_sigv4_plugin.so" \
BUSBAR_PLUGIN_PACK_BIN=/absolute/path/to/busbar-plugin-pack \
BUSBAR_TEST_HARNESS_BIN=/absolute/path/to/busbar-testharness \
  cargo test --release --workspace --all-features --locked
```

This does not run the conformance suites, which have their own runners listed in
`testing/conformance/suites.tsv`: the `kind-auth` suite, and `testing/conformance/aws-sigv4.sh`,
which fetches the pinned AWS v4 signing vectors and runs the `#[ignore]`d `aws_sigv4_vectors` test
explicitly. The kind conformance cases in `testing/conformance/cases.toml` exercise inbound verification
(signed requests judged against an issued credential, tampered bodies, `UNSIGNED-PAYLOAD`,
non-SigV4 schemes), config migration and `open` refusals against the built image. Requests are
signed by an independent fixture signer checked against the AWS IAM test vector. The admission
test packages the built library, signs it with a fixture key, and checks that the core harness
admits it. No live AWS backend is needed.

To run `kind-auth` from the repository root on Linux, invoke the `busbar-plugin-conformance`
executable built from the same pinned Busbar revision against the dropped-in library. CI generates
the `.busbar-kind-suite` adapter dynamically for `testing/conformance/suites.tsv`; locally, invoke
the runner directly and it writes `verdict.json` and `report.txt` under `--out`:

```bash
/absolute/path/to/busbar-plugin-conformance \
  --image "$PWD/target/release/libbusbar_auth_sigv4_plugin.so" \
  --kind auth \
  --cases testing/conformance/cases.toml \
  --out "$PWD/target/conformance/kind-auth"
```

On Unix, `testing/native/prepare.sh` checks that `BUSBAR_BIN` is an absolute path to an existing
regular file that the current user can execute. Set it to the pinned core's `busbar` executable.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
