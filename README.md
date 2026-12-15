<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-sigv4

First-party signed kind:auth plugin cdylib: the sigv4 auth, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `sigv4` | `busbar-auth-sigv4-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-auth-sigv4` is a `kind: auth` busbar plugin for AWS Signature Version 4, both ways:

- **outbound** (an outbound auth binding with `style: sigv4`): every request busbar sends through
  the binding is signed with SigV4
  (`Authorization`, `x-amz-date`, `x-amz-content-sha256`, and `x-amz-security-token` for a
  temporary credential), with the operator's own credential or, in passthrough, the caller's;
- **outbound event stream** (`style: sigv4-eventstream`) signs the opening request and each
  message on a held stream. Use it on a provider or upstream member with its own credential.
  The plane must supply encoded inner events. The shipped 1.6.0 planes do not produce them.
- **inbound**: a client request carrying an `AWS4-HMAC-SHA256` `Authorization` is verified against
  the busbar-issued `sigv4` credential its AccessKeyId names.

## Config

Configured under the `sigv4` module name. Both outbound styles take the following settings.
An empty config (`{}`) opens an inbound verifier.

| key | required | meaning |
|---|---|---|
| `service` | yes | the AWS service the signature is scoped to (e.g. `s3`, `execute-api`); trimmed, 1 to 64 of `a-z`, `0-9`, `-` |
| `region` | no | explicit signing region (e.g. `us-east-1`), trimmed, 1 to 64 of `a-z`, `0-9`, `-` |
| `region_after` | no | list of provider host labels, e.g. `["bedrock-runtime"]`. The label after the first matching label supplies the region. |
| `region_default` | no | fallback signing region, with the same shape as `region`. The plugin logs a warning each time it uses the default. |

An explicit `region` always wins. With no `region_after`, the signer reads the region code
before `amazonaws.com` (or `amazonaws.com.cn`) in `<service>.<region>.amazonaws.com`, or before
`vpce` in an interface endpoint's `<id>.<service>.<region>.vpce.amazonaws.com`. DNS spelling
is case-insensitive for these AWS endpoints. With `region_after` configured, the signer tries
that rule first. If it finds no region, it uses `region_default` when set, then falls back to
the standard AWS endpoint rule. It refuses the call if none of these supplies a region.

Any other key is refused by name. A `service` or `region` that is not of the shape above is refused
at `check` and `open` alike (`settings.service: ...`, `settings.region: ...`).

### Upgrading signing settings

`region_unread` (a 1.5.5 warning text the settings carried beside a defaulted region) is not a
setting in 1.6: `open` drops it with one report line and hands the canonical config back to busbar.
A binding that needs a default for a host that names no region can set `region_default`.

`content_type` is not a signing setting in 1.6 and is refused as an unknown key. The signer
covers the actual `content-type` request header; whatever writes a binding's settings must write
only the current signing settings.

If a stored SigV4 module or binding settings object actually contains `content_type`, remove
that unused member during configuration migration before validation. Do not remove or change
the request's `content-type` header. This is a one-time conversion of present data, not a
runtime fallback; it does not imply that 1.5.5 exposed this plugin setting.

### The credential

`ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`. One that is not UTF-8, has no `:`, has an empty
access key id or secret, an empty session token, or an access key id or session token no header
value may carry, refuses the call. The access key id also cannot contain `/` or `,` or start with
Unicode whitespace, so it can be read intact from the `Authorization` header. Each finding for the
binding's own credential is reported on its own `credential: ...` line. Caller credential findings
use `caller credential: ...` and are joined on one line. Both omit the credential's bytes.

The credential is read through custody on every call, so a rotation applies at once and the plugin keeps
no secret. The one thing it holds between calls is the operator credential's signing key for the
current day, region and service, with a SHA-256 fingerprint of the secret. A change to any of these
replaces it and wipes the old key; it is also wiped on drop. A `sigv4` binding without a credential
is passthrough-only: it signs only with a caller's credential, and a request asked to sign with the
operator's own fails (it is never sent unsigned).

### What is signed

The method, the canonical URI, the canonical query, every `content-type` and `content-md5` value
the request is sent with, `host`, every `x-amz-*` header the request is sent with, `x-amz-date`,
`x-amz-content-sha256` (the SHA-256 of the body) and, for a temporary credential, `x-amz-security-token`.
The canonical URI is the path normalized (`//` collapsed, `.` and `..` resolved) and encoded twice,
except for the S3 signing names `s3`, `s3-outposts`, `s3-object-lambda` and `s3express` (exactly
these, as the AWS SDKs sign them), whose path is encoded once and never normalized. The canonical
query is each name and value decoded and re-encoded (uppercase hex), sorted by name then value.

### Signing a held stream

`sigv4-eventstream` sets `x-amz-content-sha256` to `STREAMING-AWS4-HMAC-SHA256-EVENTS`
and uses the same marker in the canonical request. The opening signature seeds the chain.
For each message, the signer reads the binding's current credential and derives the signing
key for that frame's UTC date and the opening request's region and service.

The payload is the inner event exactly as supplied. The outer event carries the binary
`:chunk-signature` and `:date` headers and both CRC32 checksums. An orderly close emits a
signed, empty event. An empty data message is refused because those wire bytes signify the end.

## Inbound verification

- The verifier claims requests whose first `authorization` line opens with the whole
  `AWS4-HMAC-SHA256` scheme token, matched without regard to ASCII case. Other requests fall
  through to busbar's next auth path.
- Otherwise every failure is the one opaque 401, and the plugin's own log names the reason
  (`malformed`, `missing-date`, `expired`, `signed-headers`, `signature`, `crypto`, ...), never the signature, the secret or a token.
- Signed-header list errors, missing signed host or other ordinary signed headers, date validation
  failures and credential verification failures log the escaped, capped AccessKeyId. A missing or
  unsigned `x-amz-content-sha256` or `x-amz-date` logs a fixed description. Other structural and
  payload failures also log fixed descriptions such as `unparseable SigV4 authorization` or
  `payload hash mismatch`.
- The `Authorization` must parse and its signature must be 64 lowercase hex digits.
  `x-amz-content-sha256`, `x-amz-date` and `host` must be present and signed. When there is no
  `host` line, as on HTTP/2, the request's authority supplies the host. The verifier refuses
  `UNSIGNED-PAYLOAD` and checks that `x-amz-date` is within 5 minutes of busbar's clock and matches
  the credential scope's date. Before hashing the body, it checks that all signed headers are
  present and the declared payload hash is 64 hex digits in either case. Before asking for the
  credential, it checks that the body's SHA-256 equals the signed `x-amz-content-sha256`.
- Repeated `Credential`, `SignedHeaders` or `Signature` parameters and impossible calendar dates
  are refused. SigV4 verdicts strip the caller's authorization and any session-token header.
- Every occurrence of a signed header must be readable as visible ASCII or tabs; an unreadable
  duplicate refuses verification instead of being omitted from the signed value.
- The signature is recomputed the AWS way (as above, the credential scope's service choosing the
  S3 rule or not; a repeated signed header is all its values, comma-joined in order) with the
  credential busbar issued under the AccessKeyId (`ISSUED_WANTED`, kind `sigv4`: the plugin asks and
  is called again with the secret), compared in constant time. An unknown AccessKeyId is checked against a fixed dummy secret in equal time. Only a
  verified signature over a live credential admits; the identity's subject is the AccessKeyId.

## Build

Build the dropped-in library from the repository root on Linux. The `dropped-in` feature exports
the `busbar_plugin` entry point that Busbar's loader looks up.

```bash
cargo build --release --locked -p busbar-auth-sigv4-plugin --lib --features dropped-in
```

This writes `target/release/libbusbar_auth_sigv4_plugin.so` with Cargo's default target directory.

## Tests

Use the GitLab CI `test` job for the full suite. It builds the dropped-in library and fetches the
core packer and test harness at the revision in `.busbar-ref`.

To reproduce the tests, build the library as above on native Linux. The harness accepts
`x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`. Use the executable
`busbar-plugin-pack-<arch>` and `busbar-testharness-<arch>` files from core's
`busbar-dev-build/<revision>` package that match your architecture and the `.busbar-ref` revision.
Supply their absolute paths.

```bash
BUSBAR_PLUGIN_CDYLIB="$PWD/target/release/libbusbar_auth_sigv4_plugin.so" \
BUSBAR_PLUGIN_PACK_BIN=/absolute/path/to/busbar-plugin-pack \
BUSBAR_TEST_HARNESS_BIN=/absolute/path/to/busbar-testharness \
  cargo test --release --workspace --all-features --locked
```

The kind conformance cases (`testing/conformance/cases.toml`) run through `busbar-plugin-conformance --kind auth` (busbar-release's plugin conformance runner, published with its release tools) against the built image. The admission test packages the
built library, signs it with a fixture key, and checks that the core harness admits it. No live
backend is needed.

On Unix, `testing/native/prepare.sh` checks that `BUSBAR_BIN` is an absolute path to an existing
regular file that the current user can execute. Set it to the pinned core's `busbar` executable.

## License

Apache-2.0. See [LICENSE](LICENSE).
