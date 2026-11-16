<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-sigv4

First-party signed kind:auth plugin cdylib: the sigv4 auth, packaged as a droppable busbar plugin. Drop the signed tarball into plugins/.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `sigv4` | `busbar-auth-sigv4-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-auth-sigv4` is a `kind: auth` busbar plugin for AWS Signature Version 4, both ways:

- **outbound** (`auth: sigv4` on a provider): every request busbar sends is signed with SigV4
  (`Authorization`, `x-amz-date`, `x-amz-content-sha256`, and `x-amz-security-token` for a
  temporary credential), with the operator's own credential or, in passthrough, the caller's;
- **inbound**: a client request carrying an `AWS4-HMAC-SHA256` `Authorization` is verified against
  the busbar-issued `sigv4` credential its AccessKeyId names.

## Config

Configured under the `sigv4` module name. One instance is one outbound binding, `{style: sigv4, credential: {...secret reference...}, settings: {...}}`, or, with no `style`, an inbound verifier (`{}`). The style settings:

| key | required | meaning |
|---|---|---|
| `service` | yes | the AWS service the signature is scoped to (e.g. `bedrock`, `s3`); trimmed, 1 to 64 of `a-z`, `0-9`, `-` |
| `region` | yes | the AWS region (e.g. `us-east-1`); trimmed, 1 to 64 of `a-z`, `0-9`, `-` |
| `region_unread` | no | set by busbar, not by hand: the warning logged with each signature when the region was defaulted |

`token_url`, `token_uri`, `scope` and `subject` (keys busbar forwards from its shared provider
schema) mean nothing to this style: `open` drops each with one report line (the canonical config is
handed back to busbar). Any other key is refused by name. A `service` or `region` that is not of the
shape above is refused at `check` and `open` alike (`settings.service: ...`, `settings.region: ...`).

### Upgrading signing settings

`content_type` is not a signing setting in 1.6 and is refused as an unknown key. The signer
covers the actual `content-type` request header. The LLM plane must supply only the current
signing settings; update its producer together with this plugin.

If a stored SigV4 module or binding settings object actually contains `content_type`, remove
that unused member during configuration migration before validation. Do not remove or change
the request's `content-type` header. This is a one-time conversion of present data, not a
runtime fallback; it does not imply that 1.5.5 exposed this plugin setting.

### The credential

`ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`. One that is not UTF-8, has no `:`, has an empty
access key id or secret, an empty session token, or an access key id or session token no header
value may carry, refuses the call (one `credential: ...` line per finding, never the credential's bytes). The
credential is read through custody on every call, so a rotation applies at once and the plugin holds
no secret and derives no key it keeps. No credential at all is a passthrough-only binding: it signs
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
