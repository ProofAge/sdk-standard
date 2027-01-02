# ProofAge server SDK standard, v2

This is how every ProofAge server SDK behaves. It is a public statement for integrators, maintainers and agents, and it comes with machine-readable fixtures (section 9) that each SDK runs in its own tests.

## 1. Scope and words

The standard applies to every ProofAge server SDK: Node, PHP, Python, Go and Ruby.

- **MUST** is checked by a fixture or by the SDK's contract test wherever it can be.
- **SHOULD** is expected unless the language makes it awkward. The SDK's `AGENTS.md` says when it is skipped.
- A **wrapper package** is one that builds on another SDK, such as a framework client over the PHP SDK. It carries no fixtures of its own. It re-exports the wrapped SDK's types and helpers, and it requires a version of the wrapped SDK that declares the same standard.

## 2. Open types (MUST)

- An unknown status, reason code, reason outcome, scope, event or error code never throws while a response or a webhook is read. It stays available as a plain string.
- Where the language's enum is closed (PHP's backed enums), the SDK reads with `tryFrom()` and documents that `null` means "a value this SDK version does not know", to be handled, not asserted.

## 3. Reasons and statuses (MUST)

The facts come from the `x-proofage` extension of `https://docs.proofage.net/openapi.json`. The SDK bundles that spec, and its reason and status types are generated from the bundled copy into one committed, generated file that is never edited by hand.

- A reason type with every code from `x-proofage.reasons`.
- Per reason: its `outcome` (`declined`, `resubmission` or `review`) and its `scope`. Looking a reason up by string returns null, or the language's equivalent, for an unknown code. An SDK MUST NOT fail on an outcome it does not know.
- `reason` is nullable on every status, including a `resubmission_requested` that has no reason. It can be set on `review`, as well as on `declined` and `resubmission_requested`.
- A status type with every value from `x-proofage.statuses`, and the helpers `isFinal` (from `final`), `isApproved` and `needsResubmission`.
- The list filter and the webhook subscription offer the `filterable` and `subscribable` values as typed constants, and pass any other string through unchanged. The SDK never validates them against its own list: the API is the judge, and a status added later works without an SDK release.
- Names follow the language (`isFinal`, `is_final`, `IsFinal`, `final?`).

## 4. Errors (MUST)

Each SDK has one base error type, with these kinds below it ([`shared/errors.md`](shared/errors.md) is the text each `AGENTS.md` carries):

- bad request (400), authentication (401), payment required (402), permission (403), not found (404), conflict (409), validation (422), rate limit (429), server (5xx), network or timeout (no HTTP response), webhook verification (a rejected webhook).
- A status that is none of these (for example 418) raises the base error itself, with no narrower kind.
- Every kind, the webhook verification error included, descends from the base.
- A raw transport error (a failed `fetch`, an aborted request, a socket error) never reaches the caller. It is wrapped in the network kind, with the original kept as the cause.
- That includes a failure while a download stream is being read (a connection reset mid-body, or the SDK's own timeout or abort): it MUST surface as the network kind, with the cause kept. The language's native task cancellation (for example a cancelled async task) is not a failure of the stream: it propagates as the language's cancellation and is never wrapped. Where the language treats a context or deadline error as an ordinary error, it is wrapped like any other. A local file-system error from a helper that writes the download to disk may stay the language's own I/O error, but the SDK's `AGENTS.md` documents it.
- A wrapper package must not break the SDK's catches: a `catch` on any SDK error class matches what the wrapper throws. Where the wrapper had its own names before, it aliases them to the SDK's classes. A wrapper registers such aliases eagerly, because `catch` does not autoload.

The API sends an error in one of four shapes: `{"error": {"code", "message"}}`, a flat `{"code", "message", …}`, Laravel's `{"message", "errors"}`, and `{"message"}` alone. A body that is not JSON is possible too (a gateway page). The SDK reads the code from `error.code`, else from the top-level `code`, and the field errors from the top-level `errors`.

## 5. Webhooks (MUST)

- Verification runs over the raw body bytes only, with a timestamp tolerance (300 seconds by default) and a constant-time comparison. An SDK MUST NOT parse the body before the signature has been verified, and MUST NOT accept a signature that matches only a re-encoding of the body: such a signature does not cover the bytes received, so a body with, for example, a duplicate key would verify.
- The timestamp is accepted when `abs(now - timestamp) <= tolerance`.
- A typed event exposes `event`, `status`, `reason` (with its reason type) and the delivery ID from `X-ProofAge-Webhook-Delivery-Id`. **A payload without `event` MUST be read as `status.updated`**, as the public webhook schema says (a retry of an older delivery has no `event`). An SDK that returns null, an empty string or nil for it today changes visibly with this version. The SDK's docs say to dispatch on `event` first: `data.updated` is a document correction, not a decision.
- A test helper builds a signed webhook request (body, `X-HMAC-Signature`, `X-Timestamp`, `X-Auth-Client` and the delivery ID) from a payload, a secret and a time, so integrators can test their handler without ProofAge. It signs the exact bytes it returns as the body.
- [`shared/webhooks.md`](shared/webhooks.md) is the paragraph each `AGENTS.md` carries.

The reasons a verification can fail with, and that the fixtures check, are `MISSING_SIGNATURE`, `MISSING_TIMESTAMP`, `MISSING_AUTH_CLIENT`, `INVALID_AUTH_CLIENT`, `TIMESTAMP_TOO_OLD` and `INVALID_SIGNATURE`. An SDK may have more. Every invalid fixture case fails exactly one check, so the order of an SDK's checks does not matter.

## 6. Requests and retries (MUST)

- **Signing.** Every request is signed with HMAC-SHA256 as described at `https://docs.proofage.net`. The signing vectors are in `fixtures/hmac-vectors.json`.
- **Identification.** Each SDK identifies itself on every request with its name and version.
- **Path parameters.**
  - Every character outside `A-Z a-z 0-9 - . _ ~` that the fixtures use is percent-encoded as UTF-8, one segment at a time.
  - An id is encoded before it is joined into the path, so a slash in an id never makes a second segment.
  - `.` and `..` are always refused before anything is sent: encoding cannot make them safe.
  - An SDK may refuse an id instead of encoding it (for example one outside `[A-Za-z0-9_-]`). It then raises its argument error and sends nothing.
- **Idempotency.** An `Idempotency-Key` is generated on the two create calls. A caller can pass their own.
- **GET and HEAD** are retried after a transport failure, a 408, a 429 or a 5xx, with one exception: a **streamed media download** (`downloadVerificationMedia`).
  - It is not retried after a status or a transport failure, because a partly consumed stream cannot be replayed. Only the uncounted clock-skew resend (after a 401 `TIMESTAMP_OUT_OF_RANGE`, see below) applies. This is the default: an SDK may offer an opt-in setting that retries a transport failure that happened before any response header arrived (the stream was never consumed), and then names that setting in its `AGENTS.md` as an extension to the standard.
  - A 429 on a download raises the rate-limit kind at once, carrying its `Retry-After` (null for `REAUTH_RATE_LIMITED`).
- **POST and DELETE** are retried only:
  - when the request never left (DNS failure, connection refused);
  - after a 429: with `Retry-After` the SDK waits it, without it the SDK backs off. The one exception is `REAUTH_RATE_LIMITED`, which is raised at once and carries no wait (see the cap below);
  - when the call carries an `Idempotency-Key`. Such a call is then retried like a GET, and also after a 409 `IDEMPOTENCY_KEY_IN_PROGRESS`, waiting its `Retry-After`.

  Never after a 5xx, a timeout or a 408 otherwise: the server may already have acted. DELETE is retried like a POST. A 429 is retried the same way on every method, GET and HEAD included: `Retry-After` when there is one, the SDK's backoff when there is none.
- **Personal-data erasure** (`DELETE /v1/verifications/{id}/personal-data`) follows the POST and DELETE rules and nothing more: it is retried when the request never left, and after a 429 (the limiter refused it before anything ran). It is never retried after a 409, a 5xx or a request that may have arrived, because the erasure may already have happened.
- **The cap.** A 429 whose `Retry-After` is at or below the cap is waited out and retried. Above the cap the rate-limit error is raised at once, carrying the wait. The cap is 60 seconds by default in every SDK and is a client option. `REAUTH_RATE_LIMITED` clears over 24 hours, so on any method it is raised at once as the rate-limit error with no wait (`retry_after` null).
- **Attempts.** The default is 3 attempts in all. The backoff between attempts that have no `Retry-After` is the SDK's own.
- **Signing again.** Each attempt is signed again with a new timestamp. The idempotency key stays the same.
- **One resend that does not count as an attempt**, signed again with a new timestamp, after a 401 `REPLAYED_REQUEST` on a request other than GET, and after a 401 `TIMESTAMP_OUT_OF_RANGE`. Each of the two resends happens at most once per call. `retry.json` covers both: such a resend is an extra request, it is not one of `max_attempts`, and no wait is recorded for it. After a `TIMESTAMP_OUT_OF_RANGE` the SDK MUST resend (once, uncounted) only when the answer carries a parseable `Date` header, and MUST sign the resend with the time learned from it. Without a parseable `Date` header it raises the error and sends nothing more. The fixture's answer carries a `Date` one second after the fixture clock; another case has none. A 401 `REPLAYED_REQUEST` on a GET is not resent.

## 7. Shipping (MUST) and SHOULD

MUST:

- `AGENTS.md` ships with the package and is the response contract integrators read.
- A `check-release` script refuses a version that is already taken in the package registry.
- `README.md` and `AGENTS.md` declare the standard version, and `CLAUDE.md` too where the repository has one: "Implements ProofAge SDK standard v3", with a link to this repository at that tag.

SHOULD:

- An auto-pagination iterator over `GET /v1/verifications` that follows `next_cursor` until it is null, with the same filters as the list call: an async iterator in Node, a generator in Python (and an async one on an async client), `iter.Seq2` in Go where the minimum Go version allows, an `Enumerator` in Ruby, a generator in PHP. An SDK that skips it lists the kind `pagination.iterate` as a named skip in its `AGENTS.md`.
  - If the API returns a `next_cursor` that the same walk has already seen, the iterator stops with an error rather than looping for ever. The error is the SDK's base kind or the language's own runtime error; either is acceptable. No fixture covers this (the `pagination.iterate` schema cannot express an expected error), so it is a prose rule that each SDK tests itself.
  - An iterator value that can be ranged or iterated again starts from the first page each time: it holds no shared mutable cursor.
- A framework helper where the ecosystem expects one: a middleware, a handler or a Rack app that verifies webhooks.

## 8. Not in the standard

- An age-from-`date_of_birth` helper.
- Reason labels and descriptions compiled into an SDK.
- A closed or exhaustive enum mode.
- A shared cross-language test harness: each SDK runs the fixtures in its own test framework.

## 9. Conformance fixtures

Six files in `fixtures/`, each with a JSON Schema in `schemas/`.

Rules for every file:

- The top level has `"version": 1` (the file's schema version, not the standard's), file-level settings, and the cases. In every file but `hmac-vectors.json` the cases are the array `cases`. `hmac-vectors.json` keeps its four arrays (`json`, `multipart`, `timestamped`, `webhook`).
- Every case has a `kind` and a unique `name`. A runner loads all cases, dispatches on `kind`, and **fails on a kind it does not know**. An SDK that does not implement a SHOULD feature lists that kind as an explicit, named skip; a silent skip is a failure.
- A case may carry `note`, free text that runners ignore.
- Schemas use `additionalProperties: false`, so the tables below are the whole shape.
- An HTTP response is written `{"status": int, "headers": {name: string}, "body": string}`. `body` is the raw text: JSON as a string, or non-JSON text.
- The fixture secret is `vector-secret-2026`, the API key `vector-api-key-2026`, the clock `1795049078` (2026-11-19T00:44:38Z) and the verification id `0192a3b4-c5d6-7e8f-9a0b-1c2d3e4f5a6b`.
- `error_kind` is one of a closed list: `bad_request` (400), `authentication` (401), `payment_required` (402), `permission` (403), `not_found` (404), `conflict` (409), `validation` (422), `rate_limit` (429), `server` (5xx), `network` (no HTTP response), `webhook_verification`, and `base` (any other non-2xx status: the SDK's base error and no narrower kind).

Kinds in v3, eleven in all. The list is closed for a version of the standard.

| File | Kinds |
| --- | --- |
| `hmac-vectors.json` | `hmac.request`, `hmac.multipart`, `hmac.timestamped`, `hmac.webhook` |
| `webhook-vectors.json` | `webhook.verify`, `webhook.sign` |
| `errors.json` | `error.response`, `error.transport` |
| `retry.json` | `retry.sequence` |
| `pagination.json` | `pagination.iterate` |
| `path-encoding.json` | `path.segment` |

### `hmac-vectors.json`

Top level: `version`, `secret`, `json`, `multipart`, `timestamped`, `webhook`. Each vector carries `kind` as its first key.

| Kind | Array | Fields | The runner asserts |
| --- | --- | --- | --- |
| `hmac.request` | `json` | `name`, `method`, `path`, optional `query`, `body`, `canonical`, `expected` | the SDK's canonical string for the input equals `canonical`, and its signature under `secret` equals `expected` |
| `hmac.multipart` | `multipart` | `name`, `method`, `path`, `fields`, `files[]` (`field`, `filename`, `content_base64`, `sha256`), `canonical`, `expected` | the same, for a multipart request |
| `hmac.timestamped` | `timestamped` | the fields of its `form` (`json` or `multipart`), plus `form` and `timestamp` (a string) | the same, with `X-Timestamp` equal to `timestamp`; `canonical` starts with `timestamp + "."` |
| `hmac.webhook` | `webhook` | `name`, `timestamp` (an integer), `payload` (a string), `expected`, optional `expected_canonical` | HMAC-SHA256 of `"{timestamp}.{payload}"` equals `expected`; where present, `expected_canonical` is the signature of the compact re-encoding of `payload` (which differs from `payload`); verifying `payload` with that signature MUST fail |

### `webhook-vectors.json`

Top level: `version`, `secret`, `api_key`, `tolerance` (300), `cases`.

`webhook.verify` verifies a received request.

| Field | Type | Meaning |
| --- | --- | --- |
| `now` | integer | the receiver's clock, Unix seconds |
| `tolerance` | integer, optional | overrides the file's `tolerance` |
| `headers` | object of strings | exactly as received; names may be in any letter case |
| `body` | string | the raw body; the runner passes its UTF-8 bytes |
| `expect.valid` | boolean | |
| `expect.code` | string, only when not valid | the webhook verification reason code |
| `expect.event` | object, only when valid | `verification_id`, `event`, `status`, `reason`, `delivery_id`: what the typed event exposes (`reason` and `delivery_id` may be null) |
| `expect.unknown` | array of `"event"`, `"status"`, `"reason"`, optional | fields whose value no SDK version knows: reading them must not throw, and the plain string in `expect.event` is still available |

The runner calls the SDK's verify-and-parse entry point with `secret`, `api_key`, the tolerance and `now`. When the case is not valid, it asserts the error is the webhook verification kind, descends from the SDK's base error, and carries `expect.code`.

`webhook.sign` is the test helper that builds a signed webhook.

| Field | Type | Meaning |
| --- | --- | --- |
| `payload` | object | the webhook payload |
| `timestamp` | integer | the signing time |
| `delivery_id` | string, optional | when absent the helper makes one up |

The runner calls the helper with `payload`, `api_key`, `secret`, `timestamp` and `delivery_id`, and asserts:

- the returned body, parsed as JSON, deep-equals `payload`;
- `X-HMAC-Signature` equals HMAC-SHA256 of `"{timestamp}." + the returned body bytes` under `secret`;
- `X-Timestamp` is `timestamp` as a decimal string, and `X-Auth-Client` is `api_key`;
- `X-ProofAge-Webhook-Delivery-Id` is `delivery_id` when given, else non-empty;
- the SDK's own verify accepts the returned request at `now = timestamp`, and the event's `delivery_id` equals the header.

### `errors.json`

Top level: `version`, `operation` (`"getVerification"`), `args` (`{"verification": "<fixture id>"}`), `cases`. Every case goes through that one call with retries off (one attempt): the kind must come from the status and body alone.

| Kind | Fields | The runner asserts |
| --- | --- | --- |
| `error.response` | `response`, `expect` (`error_kind`, `status`, `code` (a string or null), optional `retry_after` (an integer or null), optional `field_errors` (an object of string arrays)) | the raised error is of `error_kind` and descends from the base; its status and code equal the expectation; `retry_after` and `field_errors` are compared only when the key is present |
| `error.transport` | `transport` (`"not_sent"` or `"sent"`), `expect.error_kind` (`"network"`) | the error is the network kind, descends from the base, and keeps the underlying error as its cause; no raw transport error escapes |

`retry_after` is required in `expect` when `error_kind` is `rate_limit`.

### `retry.json`

Top level: `version`, `defaults` (`{"max_attempts": 3, "retry_after_cap": 60}`), `operations`, `cases`.

`operations` maps a public operation id to how it is called: `{"method", "path", "keyed", "args", "success": {"status", "headers", "body"}}`. `args` holds the path parameters by their OpenAPI names; a runner fills any other required argument with a valid value of its choice. `keyed` says whether the SDK sends an `Idempotency-Key` on the call.

| Operation | `method` | `keyed` | Success |
| --- | --- | --- | --- |
| `getVerification` | GET | false | 200, a verification |
| `createVerification` | POST | true | 201, a verification |
| `submitVerification` | POST | false | 200, empty body |
| `deleteWebhookSubscription` | DELETE | false | 204, empty body |
| `erasePersonalData` | DELETE | false | 200, a verification |

`retry.sequence`:

| Field | Type | Meaning |
| --- | --- | --- |
| `operation` | string | a key of `operations` |
| `config` | object, optional | `max_attempts` and/or `retry_after_cap`, overriding `defaults` |
| `idempotency_key` | string, optional | a key the caller supplies |
| `steps` | array | what the transport answers, in order. Each step is `{"response": …}`, `{"success": true}` (the operation's `success` response), `{"transport": "not_sent"}` (the request never left: DNS failure, connection refused) or `{"transport": "sent"}` (it may have reached the server: a timeout, a reset) |
| `expect.attempts` | integer | requests made, an uncounted resend included |
| `expect.waits` | array | the waits between counted attempts (none for the gap before an uncounted resend): an integer (seconds, from `Retry-After`, exact) or `"backoff"` (the SDK's own backoff, any positive length) |
| `expect.outcome` | object | `{"result": "success"}` or `{"result": "error", "error_kind", "status" (null for `network`), "code", optional "retry_after"}` |

The runner builds a client with the fixture `secret`, the case's attempts and cap and the SDK's default backoff, over a fake transport that returns the steps, a fake sleep that records each wait and advances a fake clock by it, and a clock that starts at the fixture clock. It makes the call and asserts `attempts`, `waits` and `outcome`, and for every case:

- every request carries `X-HMAC-Signature` and `X-Timestamp`, and each attempt's `X-Timestamp` is later than the one before (each attempt is signed again);
- on a `keyed` operation every attempt carries the same `Idempotency-Key`, equal to `idempotency_key` when the case gives one; on other operations the header is absent.

Comparing waits. An SDK may sleep to the next whole second before it signs a non-GET request again (two identical requests signed in the same second share a signature). So a runner compares the recorded waits like this:

- the recorded wait of a gap is the sum of all sleeps between two consecutive requests;
- the gap after an answer that starts an uncounted resend is not compared at all;
- an expected integer `n` must equal the recorded wait on a GET, and on any other method may be exceeded by up to 1.1 seconds (`n <= recorded <= n + 1.1`);
- an expected `"backoff"` matches any recorded wait above zero.

The counted attempts are `expect.attempts` minus the resends. `max_attempts` counts requests that are not an uncounted resend.

### `pagination.json`

Top level: `version`, `operation` (`"listVerifications"`), `item_template` (one verification as the list returns it), `cases`.

`pagination.iterate`:

| Field | Type | Meaning |
| --- | --- | --- |
| `params` | object of strings | the filters given to the iterator (`status`, `external_id`, `limit`). Every value is a string, `limit` included: a runner converts `limit` to the integer its SDK takes, and the request's query value is that number written in decimal |
| `pages` | array of `{"ids": [string], "next_cursor": string or null}` | the answers, in order. The runner builds each item from `item_template` with `id` replaced, and answers `{"data": […], "next_cursor": …}` |
| `take` | integer or null | stop consuming after this many items; null reads to the end |
| `expect.ids` | array of strings | the ids the iterator yields, in order |
| `expect.queries` | array of objects of strings | the query parameters of each request made, in order, percent-decoded (`%20` is a space, `+` is a literal plus: this is not form decoding) |

The runner asserts the yielded ids, the number of requests, and that each request's decoded query equals `expect.queries[i]` (parameter order does not matter). Requests that `take` makes unnecessary are never sent.

### `path-encoding.json`

Top level: `version`, `secret`, `operations` (an operation id to `{"method", "template"}`), `cases`.

`path.segment`:

| Field | Type | Meaning |
| --- | --- | --- |
| `operation` | string | a key of `operations` |
| `args` | object of strings | path parameters by their OpenAPI names |
| `expect.path` | string | the request path on the wire, starting `/v1/` |
| `expect.may_reject` | boolean | true: the SDK may refuse the call instead |
| `expect.rejected` | `true` | instead of `path`: the SDK must refuse the call |

The runner makes the call against a fake transport. Either one request was sent, its path equals `expect.path`, and its signature is the HMAC of `"{X-Timestamp}." + METHOD + path` under `secret` (the signed path is the sent path). Or, where `may_reject` or `rejected` allows it, the SDK raised its argument or configuration error and **sent nothing**. The fixture pins an encoding only where every correct encoder agrees: it never uses `$ & + , : ; = @ ! * ' ( )`.

## 10. Vendoring and drift

- An SDK commits `fixtures/`, `schemas/`, `shared/` and `manifest.json` together under one directory, with the paths unchanged. The schemas are vendored so an SDK can validate its copy: `schemas/manifest.schema.json` for `manifest.json`, and `schemas/<fixture>.schema.json` for each fixture.
- Its sync script fetches `https://raw.githubusercontent.com/ProofAge/sdk-standard/<tag>/<path>` and honours `PROOFAGE_STANDARD_SRC=<local directory>`.
- Its CI checks that:
  - the generated types equal the bundled spec's `x-proofage`;
  - the vendored files match the vendored manifest, and `manifest.json` is valid against `schemas/manifest.schema.json`;
  - every case passes (see the dispatch rules below);
  - `AGENTS.md` contains the text of each shared file, without its final newline, as one unbroken run of characters.
- A weekly scheduled job compares the bundled spec and the vendored manifest with the live ones. The live reference for the standard is the highest tag of the form `v<N>`, compared as a number (`v10` is newer than `v9`), found with `git ls-remote --tags https://github.com/ProofAge/sdk-standard`, never `main`, which may hold drafts that are not released. The job fetches `https://raw.githubusercontent.com/ProofAge/sdk-standard/v<N>/manifest.json` and fails when it differs from the vendored one. While no `v<N>` tag exists there is nothing to compare: the job skips with a clear message (for example "no released standard tag yet") and does not fail.
- `README.md`, `AGENTS.md` and, where it exists, `CLAUDE.md` say "Implements ProofAge SDK standard v3" with a link to this repository at that tag. Each declared version equals the `standard` of the vendored manifest.

### Dispatch (MUST)

- A runner has one dispatch table from `kind` to a handler. The table's keys are exactly the union of the `kinds` lists in `manifest.json`, minus the kinds the SDK names as explicit skips (a SHOULD feature, listed in its `AGENTS.md`). A kind in the manifest that is neither handled nor named as a skip fails the SDK's tests, and so does a case whose kind is not in the table.
- Each SDK has a required test that feeds the runner the made-up case `{"kind": "x.unknown-kind", "name": "unknown kind"}` and asserts that the run fails. The kind `x.unknown-kind` is reserved for this: no fixture ever uses it, and no version of the standard defines it.

## 11. Versions

The standard is versioned by git tag (`v1`, `v2`, …), independently of the API. Within a version no kind is added and no case changes meaning. A new kind, or a changed rule, is a new version.

- **v2.** A reason can have the outcome `review`, and `reason` can be set on a `review`. A new webhook case, "review with a reason and expected details". No new kind.
- **v3.** A webhook is verified over its raw bytes only: the canonical-JSON fallback of v1 and v2 is removed. The case with a re-serialised body now expects a refusal, a new case expects a body with a duplicate key to be refused, `expected_canonical` in `hmac-vectors.json` is now a signature that must be refused, and `expect.via` is removed. No new kind.
