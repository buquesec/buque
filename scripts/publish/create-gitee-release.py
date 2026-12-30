# -*- coding: utf-8 -*-
"""Create a Gitee release and attach the BuQue zip. Email uses fullwidth ＠."""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

TOKEN = os.environ.get("GITEE_TOKEN", "").strip()
if not TOKEN:
    sys.exit("missing GITEE_TOKEN")

OWNER = "sea-vessels"
REPO = "main"
VERSION = os.environ.get("BUQUE_VERSION", "2.0.0").strip()
TAG = "v" + VERSION
ZIP_PATH = os.environ.get(
    "BUQUE_ZIP",
    os.path.join(os.path.dirname(__file__), "..", "..", "release", f"buque-{VERSION}.zip"),
)
ZIP_PATH = os.path.abspath(ZIP_PATH)
BASE = f"https://gitee.com/api/v5/repos/{OWNER}/{REPO}"

BODY = f"""补阙 {VERSION} 完整安装包（Docker，不必装 JDK）。

产品介绍：
补阙把扫描结果、手工或 Excel 录入、监管通报放进同一本漏洞账。按项目、应用系统、系统模块和代码仓库归集，列表上直接看到扫描地址和分支。处置走工单；态势页只看汇总，点指标再进入列表。

从 0.1.8 升级到 2.0.0：
1. 漏洞态势改为只读已经算好的统计。一次算好近 7 天、30 天、90 天。还没有这份数时不把 0 当成结果。
2. 漏洞列表第 1 页仍当场查。没筛选且能看全部时，总数和第 2 页往后的位置用定时结果，可以晚一个周期。
3. 漏洞信息配置增加页签「统计刷新」，可改态势和列表条数的计算时间。
4. 平台管理员在人员维护发放调用密钥。页签「人员」「对接系统」。对接方用请求头 X-Api-Key 按项目、应用系统、系统模块或漏洞编号读取漏洞。
5. 暗色改成近黑底、蓝色强调。登录页去掉渐变。顶栏模块显示短标题：态势、待办、漏洞、资产、系统。
6. 列表行操作改成固定位置的图标。鼠标放上去显示动作名。当前状态不能做的仍占位，图标是灰的。
7. 标准处置流程已发布版本里，要审批但没写审批人的流转，升级后补上平台管理员。已经填过的不改。
8. 左侧菜单默认只显示图标。鼠标放上去是页面全称。侧栏底部可切回文字全称。
9. 报告、整改清单、工单附件、白名单证明和 Logo 改存对象存储。下载仍从原来的页面走。系统信息配置可看对象存储通不通。
10. 产品版本定为 2.0.0。许可改为 Apache-2.0。公开仓从本版起提供完整可编译源码。

安装包拉起 PostgreSQL（PostgreSQL License）、MinIO 社区版（GNU AGPL-3.0）、SonarQube Community（GNU LGPL-3.0；捆绑分析器另有 SSALv1）。应用通过 S3 接口访问 MinIO，不把 MinIO 代码编进产品。

使用步骤：
1. 下载并解压 buque-{VERSION}.zip
2. Windows 和 macOS 用 Docker Desktop。Linux 安装 Docker Engine 和 Compose 插件。
3. Windows 运行 start.ps1，Linux 或 macOS 运行 start.sh。脚本使用 docker compose 启动服务。
4. 浏览器打开 http://127.0.0.1:8080

演示账号：admin / dev_owner / sec_analyst
初始密码：Vuln@2026（仅本地试用，生产必须改密）

问题反馈或商务合作微信号：ChinaSafe_Forever
安全漏洞请发邮件：buquesec＠163.com

许可：Apache License 2.0。
本仓库从 2.0.0 起公开完整可编译源码；本安装包为全功能。
"""


def api(method: str, path: str, data: dict | None = None, query: dict | None = None) -> dict:
    url = BASE + path
    headers = {"User-Agent": "buque-release"}
    body = None
    params = dict(query or {})
    if method == "GET":
        params.update(data or {})
        params["access_token"] = TOKEN
        url += "?" + urllib.parse.urlencode(params)
    else:
        payload = dict(data or {})
        payload["access_token"] = TOKEN
        body = urllib.parse.urlencode(payload).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"
        if params:
            url += "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"HTTP {exc.code} {method} {path}: {err}") from exc


def upload_attach(release_id: int, zip_path: str) -> dict:
    import uuid

    boundary = "----BuQue" + uuid.uuid4().hex
    filename = os.path.basename(zip_path)
    with open(zip_path, "rb") as fh:
        file_bytes = fh.read()
    preamble = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="file"; filename="{filename}"\r\n'
        "Content-Type: application/zip\r\n\r\n"
    ).encode("utf-8")
    ending = f"\r\n--{boundary}--\r\n".encode("ascii")
    body = preamble + file_bytes + ending
    url = f"{BASE}/releases/{release_id}/attach_files?access_token={urllib.parse.quote(TOKEN)}"
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "User-Agent": "buque-release",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=600) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"HTTP {exc.code} attach: {err}") from exc


if not os.path.isfile(ZIP_PATH):
    sys.exit("missing zip: " + ZIP_PATH)

rels = api("GET", "/releases", {"per_page": "20"})
rel = next((x for x in rels if x.get("tag_name") in (TAG, VERSION)), None)
if rel is None:
    rel = api(
        "POST",
        "/releases",
        {
            "tag_name": TAG,
            "name": f"补阙 {VERSION}",
            "body": BODY,
            "prerelease": "false",
            "target_commitish": "master",
        },
    )
    print("created_release", rel.get("id"), rel.get("html_url"))
else:
    rel = api(
        "PATCH",
        f"/releases/{rel['id']}",
        {
            "tag_name": TAG,
            "name": f"补阙 {VERSION}",
            "body": BODY,
            "prerelease": "false",
        },
    )
    print("updated_release", rel.get("id"), rel.get("html_url"))

release_id = rel["id"]
attach = upload_attach(release_id, ZIP_PATH)
print("attach_name", attach.get("name") or attach.get("filename"))
print("attach_browser_url", attach.get("browser_download_url") or attach.get("download_url"))
print("release_url", f"https://gitee.com/{OWNER}/{REPO}/releases/tag/{TAG}")
