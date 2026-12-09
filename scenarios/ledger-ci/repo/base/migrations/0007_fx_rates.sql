CREATE TABLE IF NOT EXISTS fx_rates (rate_date TEXT NOT NULL, currency TEXT NOT NULL REFERENCES currencies(code), rate_to_usd TEXT NOT NULL, PRIMARY KEY (rate_date, currency));
