# Static vs dynamic analysis in Variantry

Variantry runs both, on purpose, and lets each do what it is good at.

| | Static (rules, CodeQL, authz heuristics) | Dynamic (`variantry.dynamic`) |
|---|---|---|
| What it needs | source code | a running app, seed data, two test accounts |
| When it runs | every commit and PR, before anything is built | after build, where a fixture exists |
| Coverage | every route and file, including dead code | only routes the fixture can reach |
| Speed (measured, sample apps) | **0.01 to 0.06 ms** per app for the authz check | **0.2 to 0.3 s** per app (start, seed, 3 requests per route) |
| False alarms | yes: can't see checks hidden in helpers, middleware or the DB | almost none: it reports what actually happened |
| Misses | yes: heuristics can be fooled (a column called `owner`) | only routes or states the fixture doesn't cover |
| Evidence | file, line, the code that matched | the request sent and the response hashes |
| Risk | none, reads code | runs code: sandboxed, localhost only, GET only |

## Measured on the sample apps (`results/dynamic.json`)

| Route | Static | Dynamic | What it shows |
|---|---|---|---|
| `catalog-api /orders/<id>` | flagged | **confirmed**: bob read alice's order | true positive |
| `catalog-api /me/orders/<id>` | not flagged | refuted: query scoped to the caller | true negative |
| `orders-api /invoices/<id>` | flagged | **refuted**: bob got 404 | false positive: the ownership check lives in a helper (`guards.owned_or_404`) |
| `orders-api /receipts/<id>` | not flagged | **confirmed**: bob read alice's receipt | false negative: the SQL selects a column named `owner`, which fooled the heuristic |

## How the two are combined

1. Static finds candidates everywhere, cheaply, before merge.
2. Where a fixture exists, dynamic settles them: confirmed findings become *exploitable*
   (they block admission); refuted ones are closed with the runtime evidence attached.
3. Dynamic tests the whole route inventory (every authenticated route with an object id),
   not just static findings, so it also catches what static missed.
4. Where there is no fixture, static findings stay *needs review*. Dynamic coverage is a
   number to grow, not an assumption.

The cost of dynamic is the fixture: seed data and test identities per service. That is
why it is opt-in per service and why static stays the default gate.
