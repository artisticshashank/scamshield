-- An unavailable detection pipeline must not be stored as a numeric zero score.
-- The verdict remains "inconclusive" and the absent score stays NULL in history.
alter table public.scans
  alter column risk_score drop not null;

alter table public.scan_urls
  alter column risk_score drop not null;
