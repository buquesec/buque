UPDATE system_config
SET product_name = '补阙',
    product_intro = '补阙漏洞管理平台：统一汇聚多源漏洞发现数据，支撑清洗、分析与处置跟踪。',
    updated_at = NOW()
WHERE id = 1
  AND product_name = '漏洞管理系统';
