# HEC tokens: decisions (#52)

What was built for many tokens per HEC input, why, and what else was
possible. Numbered D52-n. The behavior is in
[INGESTION.md](../INGESTION.md), "HEC tokens".

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | Where tokens live | on the input (`Input.Tokens`), in `inputs.json` with the secrets, as the single token was | done |
| 2 | How Vector tells tokens apart | `store_hec_token: true` keeps the token on the event; the tagging stage compares `sha2(get_secret("splunk_hec_token"))` (the event secret the source stores) with each token's SHA-256, so `vector.yaml` holds hashes, never secrets, and does not rely on secret interpolation inside VRL | done |
| 3 | Disallowed index | redirected to the token's default index (else the input's, else `main`) with the asked-for name in `index_denied`; not dropped, so nothing is lost and the attempt is searchable | done; dropping was the alternative |
| 4 | Expiry | enforced twice: a token past its expiry at apply time leaves `valid_tokens` (senders get 401), and the tagging stage aborts its events after the instant, for an expiry that passes between applies | done |
| 5 | The last token | cannot be removed; disable it or remove the input. A HEC input with no token could not be told from a broken one | done |
| 6 | Per-token counts | from `fields.hec_token` and `fields.hec_input`, which the tagging stage writes on every event a token sends; no new column | done |
| 7 | The engine fronting HEC (#6) | not needed for this: Vector's source does the token check; #6 remains for acknowledgements, `/raw` metadata and TLS | unchanged |
| 8 | Old inputs | an input with the old single `token` becomes one with a `default` token when read; the file is rewritten at the next change | done |

Open: none. A token's counters count what ClickHouse has in the last day;
a sender refused by Vector (wrong or disabled token) is not counted
anywhere but Vector's own log, which the input's card shows.
