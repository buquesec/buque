-- Restore product name/intro corrupted to ASCII '?' (non-UTF8 client update)
UPDATE system_config
SET product_name = '漏洞管理系统',
    product_intro = '统一汇聚多源漏洞发现数据，支撑清洗、分析与处置跟踪的企业安全运营平台。',
    updated_at = NOW()
WHERE id = 1;
