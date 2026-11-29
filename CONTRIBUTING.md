# Contributing

Work goes through issues and pull requests: a branch per issue, `composer check` green before a pull
request is opened, and Claude merges it once every required check is green, unless the maintainer
asked to review it first; never with `--admin`, and a release tag waits for their go.

## The rules a change keeps

- **Fail closed.** Nothing in this package turns an absence of answer into a decision. A new code path
  that cannot tell gives `DecisionPointUnavailable`, and the middleware `503`.
- **Answers are read strictly**, as the specification describes them: a member of the wrong type is a
  malformed answer, never coerced. Members the specification does not define are ignored (AuthZEN
  1.0 §10.1.1).
- **PSR interfaces only** at the edges: PSR-18 and PSR-17 for HTTP, PSR-16 for the cache, PSR-3 for logs,
  PSR-20 for the clock. No concrete HTTP client in `src/`.
- **Nothing secret leaves**: no token, no secret and no response body in an exception message or a
  log line, and no failure detail in a response to the protected request.
- **Statuses and methods are named**: `Fig\Http\Message\StatusCodeInterface::STATUS_FORBIDDEN`, never `403`,
  and `RequestMethodInterface::METHOD_POST`, never `'POST'`, in `src/` and the tests alike.
- **PHP's functions are imported** with `use function`, in a block of their own below the class imports
  (PSR-12 §3), and called unqualified.
- **Every PHP file starts with the header of `.docheader`** (`LicenseHeaderTest`), `declare(strict_types=1)`,
  PSR-12 at 120 columns, Psalm level 1 with no baseline. Public classes are documented, and decisions
  cite the section of the specification they follow.

## Tests

| Suite | What | Runs |
|---|---|---|
| `Unit` | the model, discovery, credentials, the client and the middleware, against `test/Support` doubles | always |
| `Interop` | the AuthZEN working group's recorded Todo scenario (`test/Interop/fixtures`) through the client and the middleware | always |
| `Integration` | a real Clavia, and a live interoperability decision point | when configured, below |

### Against Clavia

`test/Integration/ClaviaTest.php` needs, on a Clavia with fine-grained authorization on
(`CLAVIA_FGA_URL` set; the development stack has it):

1. An API whose model is `test/Integration/clavia-model.json` (`user`, `client`, and `document` with
   `owner`, `editor` (or owner) and `viewer` (or editor)), with denial reasons on:
   `POST /api/v1/resource-servers`, then `PUT /api/v1/resource-servers/{id}/authorization` with
   `{"model": …, "clients": ["<client id>"], "denial_reasons": true}`.
2. The machine client named there, granted the Authorization API:

   ```bash
   bin/clavia management-api:register
   bin/clavia clients:create-m2m "authzen-php tests"
   bin/clavia clients:grant <client id> --audience https://management.{domain}/access \
     --scope "evaluate:access search:access write:relationships"
   ```

3. An active account, by its id.

Then:

```bash
CLAVIA_AUTHZEN_PDP=https://management.clavia.test \
CLAVIA_AUTHZEN_TOKEN_ENDPOINT=https://auth.clavia.test/oauth2/token \
CLAVIA_AUTHZEN_CLIENT_ID=<client id> CLAVIA_AUTHZEN_CLIENT_SECRET=<secret> \
CLAVIA_AUTHZEN_USER=<user id> \
CLAVIA_AUTHZEN_CA_BUNDLE="$(mkcert -CAROOT)/rootCA.pem" \
vendor/bin/phpunit --testsuite Integration
```

Each test writes the relationships it needs, on documents named `authzen-php-<random>`, and deletes
them.

### Against an interoperability decision point

```bash
AUTHZEN_INTEROP_PDP=https://topaz-todo-proxy.authzen-interop.net vendor/bin/phpunit --testsuite Integration
```

The working group lists the decision points of its events in
[`openid/authzen`](https://github.com/openid/authzen/blob/main/interop/authzen-todo-backend/src/pdps.json);
`AUTHZEN_INTEROP_AUTHORIZATION` is sent as the `Authorization` header for one that wants a key.

## Releasing

Releases are tags, `vX.Y.Z` (Semantic Versioning), with their entry in `CHANGELOG.md`. Packagist reads
the tags from GitHub.
