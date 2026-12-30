# -*- coding: utf-8 -*-
"""Patch Gitee v0.1.0 release notes. Email uses fullwidth ＠ so Gitee will not @mention."""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

TOKEN = os.environ.get("GITEE_TOKEN", "").strip()
if not TOKEN:
    sys.exit("missing GITEE_TOKEN")

BASE = "https://gitee.com/api/v5/repos/sea-vessels/main"
BODY = """补阙 0.1.0 完整安装包（Docker，不必装 JDK）。

主要能力：
- 完整处置流程：发现入库后发起整改，工单流转、审批、转派，待办与站内信闭环
- 存量漏洞治理：历史扫描、手工/Excel 录入、监管通报提取汇入同一漏洞库，按资产持续跟踪
- 监管与白名单：独立监管台账（自动/手工关联）；加白后可从门禁与待跟踪中排除
- 去重与自动关闭：同模块同版本按规则去重，关闭后复现可重开；任务中不再出现的可按规则自动关闭
- AI 研判：漏洞解读与监管通报提取；写入须人工确认，不会直接改权威数据

使用步骤：
1. 下载并解压 buque-0.1.0.zip
2. 安装 Docker Desktop
3. Windows 执行 start.ps1；Linux/macOS 执行 chmod +x start.sh && ./start.sh
4. 浏览器打开 http://127.0.0.1:8080

演示账号：admin / dev_owner / sec_analyst
初始密码：Vuln@2026（仅本地试用，生产必须改密）

问题反馈或商务合作微信号：ChinaSafe_Forever
安全漏洞请发邮件：buquesec＠163.com

许可：Apache License 2.0。
本仓库从 2.0.0 起公开完整可编译源码；本安装包为全功能。
"""


def api(method: str, path: str, data: dict | None = None) -> dict:
    url = BASE + path
    headers = {"User-Agent": "buque-release-update"}
    body = None
    if method == "GET":
        url += "?" + urllib.parse.urlencode(data or {})
    else:
        payload = dict(data or {})
        payload["access_token"] = TOKEN
        body = urllib.parse.urlencode(payload).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"HTTP {exc.code}: {err}") from exc


rels = api("GET", "/releases", {"access_token": TOKEN, "per_page": "10"})
rel = next(x for x in rels if x.get("tag_name") == "v0.1.0")
updated = api(
    "PATCH",
    f"/releases/{rel['id']}",
    {"tag_name": "v0.1.0", "name": "补阙 0.1.0", "body": BODY, "prerelease": "false"},
)
text = updated.get("body") or ""
print("release_id", rel["id"])
print("body_len", len(text))
print("has_email", "buquesec＠163.com" in text)
print("has_mention_ascii", "buquesec@163.com" in text)
print("email_line")
for line in text.splitlines():
    if "安全漏洞" in line or "buquesec" in line:
        print(line)
