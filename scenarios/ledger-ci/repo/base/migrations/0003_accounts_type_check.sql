-- enforce account types (rebuild table; sqlite has no ADD CONSTRAINT)
CREATE TABLE accounts_new (id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, name TEXT NOT NULL, type TEXT NOT NULL CHECK (type IN ('asset','liability','equity','income','expense')), currency TEXT NOT NULL REFERENCES currencies(code), opened_at TEXT NOT NULL);
INSERT INTO accounts_new SELECT * FROM accounts;
DROP TABLE accounts;
ALTER TABLE accounts_new RENAME TO accounts;
