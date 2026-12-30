UPDATE system_config
SET product_version = '0.1.3',
    product_intro = '把扫描、手工录入和监管通报汇成一本账，按项目、应用、模块和代码仓库跟踪，用工单完成处置。',
    updated_at = NOW()
WHERE id = 1;
