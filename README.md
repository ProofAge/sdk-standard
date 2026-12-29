# ProofAge SDK standard

How the ProofAge server SDKs (Node, PHP, Python, Go, Ruby) behave, and the fixtures they all run. The text is [`STANDARD.md`](STANDARD.md). The fixtures in `fixtures/` are plain JSON, so each SDK runs them in its own test framework.

The SDKs are clients for [ProofAge](https://proofage.net) identity and age verification. Their docs and the API reference are at [docs.proofage.net](https://docs.proofage.net/integration/sdks).

This is standard v2. It is a draft until the tag `v2` exists; `v1` is released.

## Layout

```
STANDARD.md        the rules (MUST, SHOULD) and the fixture contracts
fixtures/          hmac-vectors.json  webhook-vectors.json  errors.json
                   retry.json  pagination.json  path-encoding.json
schemas/           one JSON Schema per fixture file, and one for manifest.json (vendored too)
shared/            webhooks.md  errors.md: paragraphs each SDK's AGENTS.md copies verbatim
manifest.json      the standard's version, and the sha256 and kinds of each vendored file
scripts/           check.py  sign.py  audit.py
tests/             the repository's own tests
```

The vendored files are `fixtures/*.json`, `schemas/*.json`, `shared/*.md` and `manifest.json`. All are UTF-8 with LF line endings, and `.gitattributes` keeps git from rewriting them: the manifest records the hash of the bytes.

## Check this repository

```bash
python3 scripts/check.py                       # schemas, semantics, manifest, hygiene
python3 -m unittest discover -s tests -v       # the tests
python3 scripts/check.py --write-manifest      # after changing a vendored file
```

`check.py` validates each fixture against its schema, re-derives every signature and expectation it can from reference implementations, and checks the manifest. Everything uses the Python 3 standard library only.

To also check the fixtures against a copy of the API spec:

```bash
PROOFAGE_OPENAPI_SRC=/path/to/openapi.json python3 -m unittest tests.test_against_spec -v
```

## Write a vector

```bash
printf '%s' "$BODY" | python3 scripts/sign.py webhook vector-secret-2026 1795049078 -
python3 scripts/sign.py raw vector-secret-2026 canonical-string.txt
```

## Audit the SDKs

```bash
python3 scripts/audit.py                 # the SDK checkouts beside this repository
python3 scripts/audit.py --offline       # no network
python3 scripts/audit.py --json --strict # machine-readable; exit 1 when an SDK lags
```

It finds each SDK checkout by its git remote, not by its folder name, and reports the bundled spec against the live one, the standard version the SDK declares, whether its vendored files match the manifest, and whether its weekly workflow is still enabled. Flags: `--root DIR`, `--offline`, `--spec PATH`, `--json`, `--strict`.

## Changing the standard

A rule change comes with fixtures. It lands here first, then in each SDK. Until the tag of a version exists anything in that version may change; after it only a new version may change what a case means.

## Adding an SDK

Read `STANDARD.md`. Vendor the fixtures at a tag. Write one runner per kind and the type generator, and go green. Then add the SDK's remote to `scripts/audit.py`.

## Licence

MIT. See `LICENSE`.
