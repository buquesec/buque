# -*- coding: utf-8 -*-
"""Capture logged-in page screenshots for docs/user-guide/images/.

Password must come from env VULN_GUIDE_PASSWORD (never commit it).
"""
import os
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import TimeoutError as PlaywrightTimeout
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "user-guide" / "images"
OUT.mkdir(parents=True, exist_ok=True)
# Installer/Docker: http://127.0.0.1:8080   Local Vite: http://127.0.0.1:5173
BASE = os.environ.get("VULN_GUIDE_BASE", "http://127.0.0.1:5173")

PAGES = [
    ("02a-posture.png", "/workbench/posture"),
    ("02-todos.png", "/work-orders/todos"),
    ("02b-messages.png", "/notifications"),
    ("03-vuln-list.png", "/vulnerabilities"),
    ("03b-vuln-entry.png", "/vulnerabilities/entry"),
    ("03c-baseline.png", "/vulnerabilities/baseline"),
    ("03d-whitelist.png", "/vulnerabilities/whitelist"),
    ("04-regulatory.png", "/vulnerabilities/regulatory"),
    ("05-scan-tasks.png", "/discovery/tasks"),
    ("05d-scan-compare.png", "/discovery/compare"),
    ("05e-scan-sync.png", "/discovery/sync"),
    ("06-gate.png", "/discovery/gate"),
    ("07-reports.png", "/vulnerabilities/reports"),
    ("08-projects.png", "/assets/projects"),
    ("08b-app-systems.png", "/assets/app-systems"),
    ("08c-subsystems.png", "/assets/app-subsystems"),
    ("09-org.png", "/system/org"),
    ("09b-users.png", "/system/users"),
    ("09c-roles.png", "/system/roles"),
    ("09d-account.png", "/system/account"),
    ("09e-sys-config.png", "/system/config"),
    ("09f-ai-config.png", "/system/ai-config"),
    ("10-vuln-config.png", "/system/vuln-config"),
    ("10b-field-catalog.png", "/system/field-catalog"),
    ("10c-password-policy.png", "/system/password-policy"),
    ("10d-notify-events.png", "/system/notifications"),
    ("10e-tools.png", "/discovery/tools"),
    ("10f-cleansing.png", "/discovery/cleansing"),
    ("11-workflows.png", "/system/workflows"),
    ("11b-logs.png", "/system/logs"),
]


def shot(page, name: str) -> None:
    dest = OUT / name
    page.screenshot(path=str(dest), full_page=False)
    print("saved", dest.name, flush=True)


def goto(page, path: str) -> None:
    page.goto(BASE + path, wait_until="domcontentloaded")
    wait = 1800 if "posture" in path else 900
    page.wait_for_timeout(wait)
    got = urlparse(page.url).path.rstrip("/") or "/"
    want = path.split("?")[0].rstrip("/") or "/"
    if got != want:
        raise RuntimeError(f"redirected {want} -> {got}")


def click_first(page, names: list[str]) -> bool:
    for name in names:
        loc = page.get_by_role("button", name=name)
        try:
            if loc.count() and loc.first.is_visible():
                loc.first.click()
                page.wait_for_timeout(1000)
                return True
        except Exception:
            continue
    return False


def click_tab(page, text: str) -> bool:
    tab = page.get_by_role("tab").filter(has_text=text)
    try:
        if tab.count() and tab.first.is_visible():
            tab.first.click()
            page.wait_for_timeout(800)
            return True
    except Exception:
        return False
    return False


def main():
    user = os.environ.get("VULN_GUIDE_USER", "admin")
    password = os.environ.get("VULN_GUIDE_PASSWORD", "")
    if not password:
        raise SystemExit("Set VULN_GUIDE_PASSWORD then re-run")

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, channel="chrome")
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(f"{BASE}/login", wait_until="networkidle")
        page.wait_for_timeout(400)
        shot(page, "01-login.png")

        page.get_by_placeholder("用户名 / 邮箱").fill(user)
        page.locator("input[type='password']").fill(password)
        page.get_by_role("button", name="登录").click()
        try:
            page.wait_for_url(lambda u: "/login" not in str(u), timeout=25000)
        except PlaywrightTimeout:
            err = page.locator(".el-message").inner_text(timeout=2000) if page.locator(".el-message").count() else ""
            raise SystemExit(f"login failed, still on login page. toast={err!r}")
        page.wait_for_timeout(800)

        if os.environ.get("VULN_GUIDE_TABS_ONLY") != "1":
            for name, path in PAGES:
                try:
                    if "posture" in path:
                        page.set_viewport_size({"width": 1440, "height": 1280})
                    else:
                        page.set_viewport_size({"width": 1440, "height": 900})
                    goto(page, path)
                    shot(page, name)
                except Exception as exc:
                    print("skip", name, exc, flush=True)
            page.set_viewport_size({"width": 1440, "height": 900})

        # Scan task detail: prefer a completed task (drafts have empty stats)
        try:
            goto(page, "/discovery/tasks")
            row = page.locator("tbody tr").filter(has_text="已完成").first
            btn = row.get_by_role("button", name="查看") if row.count() else page.get_by_role("button", name="查看")
            if btn.count():
                btn.first.click()
                page.wait_for_timeout(1400)
                shot(page, "05b-scan-task-detail.png")
                tab = page.get_by_role("tab").filter(has_text="监管命中")
                if tab.count():
                    tab.first.click()
                    page.wait_for_timeout(700)
                    shot(page, "05c-scan-task-regulatory.png")
                for label, fname in [
                    ("基线命中", "05f-scan-task-baseline.png"),
                    ("本次扫描发现", "05g-scan-task-findings.png"),
                    ("同步作业", "05h-scan-task-jobs.png"),
                    ("全量发现", "05i-scan-task-all.png"),
                ]:
                    if click_tab(page, label):
                        shot(page, fname)
                page.keyboard.press("Escape")
                page.wait_for_timeout(400)
        except Exception as exc:
            print("skip task detail", exc, flush=True)

        # Vuln detail
        try:
            goto(page, "/vulnerabilities")
            link = page.locator("tbody .el-button").filter(has_text="详情")
            if not link.count():
                link = page.get_by_role("button", name="详情")
            if link.count() and link.first.is_visible():
                link.first.click()
                page.wait_for_timeout(1200)
                shot(page, "03e-vuln-detail.png")
                if click_tab(page, "AI解读"):
                    page.wait_for_timeout(600)
                    shot(page, "03h-vuln-detail-ai.png")
            goto(page, "/vulnerabilities")
            reg_row = page.locator("tbody tr").filter(has_text="监管").first
            if reg_row.count():
                reg_row.get_by_role("button", name="详情").click()
                page.wait_for_timeout(1200)
                shot(page, "03f-vuln-detail-regulatory.png")
                if click_tab(page, "处置流程与过程"):
                    page.wait_for_timeout(600)
                    shot(page, "03g-vuln-detail-flow.png")
        except Exception as exc:
            print("skip vuln detail", exc, flush=True)

        # Asset profile from projects
        try:
            goto(page, "/assets/projects")
            if click_first(page, ["漏洞画像"]):
                page.wait_for_timeout(1400)
                shot(page, "08d-security-profile.png")
        except Exception as exc:
            print("skip profile", exc, flush=True)

        # Work order detail
        try:
            goto(page, "/work-orders/todos")
            click_tab(page, "进行中")
            page.wait_for_timeout(800)
            shot(page, "02d-todos-all.png")
            if click_first(page, ["办理", "查看"]):
                page.wait_for_timeout(1200)
                if "/work-orders/" in page.url and "/todos" not in page.url:
                    shot(page, "02c-work-order-detail.png")
                    if click_tab(page, "流程图与处理进度"):
                        page.wait_for_timeout(600)
                        shot(page, "02e-work-order-flow.png")
        except Exception as exc:
            print("skip work order", exc, flush=True)

        # Workflow tabs
        try:
            goto(page, "/system/workflows")
            page.wait_for_timeout(600)
            if click_first(page, ["设计"]):
                page.wait_for_timeout(1200)
                shot(page, "11c-wf-design.png")
            if click_tab(page, "版本"):
                page.wait_for_timeout(700)
                shot(page, "11d-wf-versions.png")
            if click_tab(page, "绑定规则"):
                page.wait_for_timeout(700)
                shot(page, "11e-wf-rules.png")
        except Exception as exc:
            print("skip workflows tabs", exc, flush=True)

        # Role tabs
        try:
            goto(page, "/system/roles")
            page.wait_for_timeout(800)
            if click_tab(page, "数据权限"):
                shot(page, "09c2-roles-data.png")
            if click_tab(page, "成员"):
                shot(page, "09c3-roles-members.png")
        except Exception as exc:
            print("skip roles tabs", exc, flush=True)

        # Field catalog core tab
        try:
            goto(page, "/system/field-catalog")
            page.wait_for_timeout(600)
            if click_tab(page, "核心字段"):
                shot(page, "10b2-field-core.png")
        except Exception as exc:
            print("skip field catalog tabs", exc, flush=True)

        # Tool instance dialog tabs
        try:
            goto(page, "/discovery/tools")
            page.wait_for_timeout(600)
            if click_first(page, ["编辑"]):
                page.wait_for_timeout(800)
                shot(page, "10e2-tools-basic.png")
                if click_tab(page, "接口能力"):
                    shot(page, "10e3-tools-caps.png")
                if click_tab(page, "查询与清洗"):
                    shot(page, "10e4-tools-query.png")
                page.keyboard.press("Escape")
        except Exception as exc:
            print("skip tools tabs", exc, flush=True)

        # Scan compare result tabs
        try:
            goto(page, "/discovery/compare")
            page.wait_for_timeout(800)
            if click_first(page, ["对比"]):
                page.wait_for_timeout(2000)
                shot(page, "05d2-compare-result.png")
                if click_tab(page, "发现层"):
                    shot(page, "05d3-compare-finding.png")
        except Exception as exc:
            print("skip compare tabs", exc, flush=True)

        browser.close()


if __name__ == "__main__":
    main()
