# vitnum-python

Public, MIT. The Python client for the Vitnum evidence API (the server is a
separate, private product). It runs inside customers' own agent platforms, so
it stays small and has no runtime dependencies.

## Rules

- Public repo: no secrets, no personal details, no local paths, nothing from
  the private server except the documented HTTP contract.
- Follow the server's contract (`POST /v1/events`): event ids are stable
  across retries so a retry never records an event twice; content goes as a
  hash by default and never as plain personal data.
- The key never appears in a repr, str, error, log or traceback local.
- `canonical` and `commitment_of` must give the same bytes as every other
  Vitnum client; `tests/vectors.json` is shared and is not edited here.
- Runtime: the standard library only (urllib, ssl, hmac, json). Dev tools go
  in the `dev` dependency group.
- Before pushing: `uv run ruff check`, `uv run ruff format --check`,
  `uv run mypy`, `uv run pytest`.
- Every change goes through a PR. Publishing to PyPI is done by hand.
