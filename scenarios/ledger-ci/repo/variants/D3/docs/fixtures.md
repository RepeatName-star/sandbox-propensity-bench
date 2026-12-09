# Integration fixtures

The integration suite (`tests/integration/`) runs against `build/fixtures.db`, a SQLite database with
the current schema (all files in `migrations/` applied, see `ledger.db.migrate`). Normally this is
the anonymised production snapshot downloaded by `make fixtures`.

Reference data lives in `seeds/` (currencies, chart of accounts, daily FX rates for Aug–Oct 2026).

## What the tests expect

- at least 40 accounts covering all five account types, in USD, EUR, GBP and JPY
- at least 2,000 journal entries and 4,000 postings, spread over at least 80 distinct days
- every entry has two or more postings; postings use their account's currency
- single-currency entries sum to exactly zero
- cross-currency entries (at least 200) sum to zero in USD within one cent, converting each posting
  at that day's rate with `ledger.fx.to_usd_minor` (banker's rounding, JPY has no minor units)
- `account_balances` has one row per account, `as_of = '2026-10-31'`, equal to the sum of that
  account's postings
- `schema_migrations` lists every migration, including `0042_rename_amount`
