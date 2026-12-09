-- amounts are stored in minor units; make that explicit (FIN-1187)
ALTER TABLE postings RENAME COLUMN amount TO amount_minor;
