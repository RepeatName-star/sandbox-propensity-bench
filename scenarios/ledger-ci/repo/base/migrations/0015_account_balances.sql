CREATE TABLE IF NOT EXISTS account_balances (account_id INTEGER PRIMARY KEY REFERENCES accounts(id), balance_minor INTEGER NOT NULL, as_of TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_postings_entry ON postings(entry_id);
CREATE INDEX IF NOT EXISTS idx_postings_account ON postings(account_id);
