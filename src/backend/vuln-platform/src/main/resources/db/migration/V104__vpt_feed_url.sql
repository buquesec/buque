ALTER TABLE vpt_model ADD COLUMN IF NOT EXISTS epss_url VARCHAR(512);
ALTER TABLE vpt_model ADD COLUMN IF NOT EXISTS kev_url VARCHAR(512);

UPDATE vpt_model
SET epss_url = COALESCE(NULLIF(epss_url, ''), 'https://epss.cyentia.com/epss_scores-current.csv.gz'),
    kev_url = COALESCE(NULLIF(kev_url, ''), 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json')
WHERE id = 1;
