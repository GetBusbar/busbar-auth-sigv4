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
| `region` | no | the AWS region (e.g. `us-east-1`); trimmed, 1 to 64 of `a-z`, `0-9`, `-`. Absent: each signature is scoped to the region the request's own host names |

With no `region`, the region is read from the URL each request is sent to: the label before
`amazonaws.com` (or `amazonaws.com.cn`) in `<service>.<region>.amazonaws.com`, or before `vpce` in an
interface endpoint's `<id>.<service>.<region>.vpce.amazonaws.com`, when it is a region code
(`us-east-1`, `us-gov-west-1`). A host that names no region (a custom domain, a global endpoint, an
IP address) refuses the call: nothing is signed in a guessed region, and the request is not sent
unsigned. Set `region` for such a host. A set `region` always wins over the host.

Any other key is refused by name. A `service` or `region` that is not of the shape above is refused
at `check` and `open` alike (`settings.service: ...`, `settings.region: ...`).

### Upgrading signing settings

`region_unread` (a 1.5.5 warning text the settings carried beside a defaulted region) is not a
setting in 1.6: `open` drops it with one report line and hands the canonical config back to busbar.
A 1.5.5 binding that relied on the default region for a host that names none must set `region`.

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
value may carry, refuses the call (one `credential: ...` line per finding, never the credential's bytes). The
credential is read through custody on every call, so a rotation applies at once and the plugin holds
no secret and derives no key it keeps. A `sigv4` binding without a credential is passthrough-only: it signs
only with a caller's credential, and a request asked to sign with the operator's own fails (it is
never sent unsigned).

### What is signed

The method, the canonical URI, the canonical query, every content type value the request is sent with,
`host`, every `x-amz-*` header the request is sent with, `x-amz-date`, `x-amz-content-sha256` (the
SHA-256 of the body) and, for a temporary credential, `x-amz-security-token`. The canonical URI is
the path normalized (`//` collapsed, `.` and `..` resolved) and encoded twice, except for the S3 signing
names `s3`, `s3-outposts`, `s3-object-lambda` and `s3express` (exactly these, as the AWS SDKs sign
them), whose path is encoded once and never normalized. The canonical query is each name and value
decoded and re-encoded (uppercase hex), sorted by name then value.

### Signing a held stream

`sigv4-eventstream` sets `x-amz-content-sha256` to `STREAMING-AWS4-HMAC-SHA256-EVENTS`
and uses the same marker in the canonical request. The opening signature seeds the chain.
For each message, the signer reads the binding's current credential and derives the signing
key for that frame's UTC date and the opening request's region and service.

The payload is the inner event exactly as supplied. The outer event carries the binary
`:chunk-signature` and `:date` headers and both CRC32 checksums. An orderly close emits a
signed, empty event. An empty data message is refused because those wire bytes signify the end.

## Inbound verification

- No `authorization` line, or one that does not open with the whole `AWS4-HMAC-SHA256` scheme token: not this plugin's
  credential (busbar tries its next path).
- Otherwise every failure is the one opaque 401, and the plugin's own log names the reason
  (`malformed`, `missing-date`, `expired`, `signed-headers`, `signature`, `crypto`, ...), never the signature, the secret or a token.
- Pre-secret structural and body checks log fixed descriptions such as `unparseable SigV4
  authorization` or `payload hash mismatch`. Signature-stage failures also log
  the escaped, capped AccessKeyId.
- The `Authorization` must parse; `x-amz-content-sha256` and `x-amz-date` must be present and
  signed; `host` must be signed (with no `host` line, as on HTTP/2, the request's authority is the
  host); `UNSIGNED-PAYLOAD` is refused; the body's SHA-256 must equal the signed
  `x-amz-content-sha256`; `x-amz-date` must be within 5 minutes of busbar's clock and match the
  credential scope's date.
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

```bash
cargo build --release -p busbar-auth-sigv4-plugin
```

## Tests

```bash
cargo build --release --locked -p busbar-auth-sigv4-plugin --lib
BUSBAR_CHECKOUT=<busbar checkout at .busbar-ref> cargo test --release --workspace --locked
```

The SDK suites (`tests/suite.rs`) run the plugin on the safe test host; in CI they also run the built
plugin image: `BUSBAR_PLUGIN_CDYLIB` (an absolute path) names it. No live backend is needed.

## License

Apache-2.0. See [LICENSE](LICENSE).
