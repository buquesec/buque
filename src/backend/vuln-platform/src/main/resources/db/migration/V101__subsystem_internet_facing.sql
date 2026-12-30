-- 系统模块可单独标记是否互联网暴露；空值表示跟随所属应用系统。
ALTER TABLE app_subsystem ADD COLUMN IF NOT EXISTS internet_facing BOOLEAN;
