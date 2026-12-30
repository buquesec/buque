UPDATE system_config
SET product_version = '0.1.1',
    updated_at = NOW()
WHERE id = 1;
