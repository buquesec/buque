# -*- coding: utf-8 -*-
"""Generate a messy, mixed-layout regulatory notice PDF for AI extract tests."""
from __future__ import annotations

import json
from pathlib import Path

from reportlab.lib.colors import HexColor, white
from reportlab.lib.pagesizes import A4
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import Table, TableStyle

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "docs" / "templates" / "监管通报提取测试"
PDF_PATH = OUT_DIR / "监管漏洞通报-提取测试-混排.pdf"
JSON_PATH = OUT_DIR / "监管漏洞通报-提取测试-对照.json"

FONT_CANDIDATES = [
    Path(r"C:\Windows\Fonts\simhei.ttf"),
    Path(r"C:\Windows\Fonts\msyh.ttc"),
    Path(r"C:\Windows\Fonts\simkai.ttf"),
]


def register_font() -> str:
    for p in FONT_CANDIDATES:
        if p.exists():
            name = "NoticeCN"
            pdfmetrics.registerFont(TTFont(name, str(p)))
            return name
    raise SystemExit("未找到中文字体（simhei/msyh/simkai）")


def wrap(c: canvas.Canvas, text: str, x: float, y: float, font: str, size: float, max_w: float, leading: float):
    c.setFont(font, size)
    line = ""
    for ch in text:
        trial = line + ch
        if c.stringWidth(trial, font, size) <= max_w:
            line = trial
        else:
            c.drawString(x, y, line)
            y -= leading
            line = ch
    if line:
        c.drawString(x, y, line)
        y -= leading
    return y


ITEMS = [
    {
        "title": "Apache Log4j2 远程代码执行漏洞",
        "agency": "PBOC",
        "agencyText": "中国人民银行科技司",
        "sourceType": "TWO_HIGH_ONE_WEAK",
        "sourceText": "两高一弱",
        "docNo": "银科发〔2026〕7号",
        "noticeName": "关于开展2026年第一批两高一弱隐患排查的通知",
        "issuedAt": "2026-03-05",
        "issuedAtText": "二零二六年三月五日",
        "cveId": "CVE-2021-44228",
        "cnvdId": "CNVD-2021-10561",
        "cnnvdId": "CNNVD-202112-799",
        "vendorVulnId": "LOG4J2-3198",
        "severity": "CRITICAL",
        "severityText": "超危",
        "vulnType": "远程代码执行",
        "affectedComponent": "Apache Log4j2",
        "affectedVersionRange": "2.0-beta9 至 2.14.1（不含 2.15.0）",
        "investigateDeadline": "2026-03-25",
        "fixDeadline": "2026-04-10",
        "applyYear": 2026,
        "batchLabel": "2026年第一批",
        "investigateScope": "生产、同城及灾备环境全部 Java 应用与中间件",
        "remediationReq": "升级至 Log4j 2.17.1 及以上，或按官方缓解措施关闭 JNDI 查找",
        "referenceUrl": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
    },
    {
        "title": "Spring Framework 远程代码执行漏洞（Spring4Shell）",
        "agency": "MIIT",
        "agencyText": "工业和信息化部网络安全管理局",
        "sourceType": "SPECIAL_CHECK",
        "sourceText": "专项排查",
        "docNo": "工信网安函〔2026〕18号",
        "noticeName": "关于对部分高危开源组件开展专项排查的函",
        "issuedAt": "2026-03-12",
        "issuedAtText": "2026年3月12日",
        "cveId": "CVE-2022-22965",
        "cnvdId": "CNVD-2022-16484",
        "cnnvdId": "",
        "vendorVulnId": "",
        "severity": "HIGH",
        "severityText": "高危",
        "vulnType": "远程代码执行",
        "affectedComponent": "Spring Framework / Spring MVC",
        "affectedVersionRange": "5.3.0–5.3.17、5.2.0–5.2.19（JDK 9+）",
        "investigateDeadline": "2026-03-20",
        "fixDeadline": "2026-04-02",
        "applyYear": 2026,
        "batchLabel": "专项-开源组件",
        "investigateScope": "互联网暴露的 Java Web 系统",
        "remediationReq": "升级 Spring Framework 至 5.3.18 / 5.2.20 或厂商等效补丁",
        "referenceUrl": "https://nvd.nist.gov/vuln/detail/CVE-2022-22965",
    },
    {
        "title": "Apache ActiveMQ OpenWire 反序列化漏洞",
        "agency": "NFRA",
        "agencyText": "国家金融监督管理总局办公厅",
        "sourceType": "NOTICE",
        "sourceText": "监管通报",
        "docNo": "金发〔2026〕41号",
        "noticeName": "2026年第1号网络安全风险通报",
        "issuedAt": "2026-03-08",
        "issuedAtText": "2026.03.08",
        "cveId": "CVE-2023-46604",
        "cnvdId": "",
        "cnnvdId": "CNNVD-202310-1630",
        "vendorVulnId": "",
        "severity": "CRITICAL",
        "severityText": "严重",
        "vulnType": "反序列化 / 远程代码执行",
        "affectedComponent": "Apache ActiveMQ",
        "affectedVersionRange": "5.18.0 以前至 5.18.2；5.17.0–5.17.5；5.16.0–5.16.6",
        "investigateDeadline": "2026-03-18",
        "fixDeadline": "2026-03-31",
        "applyYear": 2026,
        "batchLabel": "2026-Q1",
        "investigateScope": "消息中间件及运维跳板机",
        "remediationReq": "升级至 5.18.3 / 5.17.6 / 5.16.7 及以上",
        "referenceUrl": "https://nvd.nist.gov/vuln/detail/CVE-2023-46604",
    },
    {
        "title": "Atlassian Confluence 模板注入漏洞",
        "agency": "CAC",
        "agencyText": "国家互联网信息办公室",
        "sourceType": "NOTICE",
        "sourceText": "监管通报",
        "docNo": "网信办函〔2026〕9号",
        "noticeName": "",
        "issuedAt": "2026-02-28",
        "issuedAtText": "2026/02/28",
        "cveId": "CVE-2023-22527",
        "cnvdId": "CNVD-2024-04124",
        "cnnvdId": "",
        "vendorVulnId": "",
        "severity": "CRITICAL",
        "severityText": "CRITICAL",
        "vulnType": "模板注入",
        "affectedComponent": "Atlassian Confluence Data Center / Server",
        "affectedVersionRange": "8.0.x–8.5.3（部分 8.x 分支）",
        "investigateDeadline": "2026-03-15",
        "fixDeadline": "2026-03-28",
        "applyYear": 2026,
        "batchLabel": "",
        "investigateScope": "协同办公与知识库系统",
        "remediationReq": "按 Atlassian 公告升级至已修复版本并限制外网访问",
        "referenceUrl": "https://nvd.nist.gov/vuln/detail/CVE-2023-22527",
    },
    {
        "title": "OpenSSH 信号处理竞争条件漏洞（regreSSHion）",
        "agency": "MPS",
        "agencyText": "公安部网络安全保卫局",
        "sourceType": "ONSITE",
        "sourceText": "现场检查",
        "docNo": "公网安〔2026〕22号",
        "noticeName": "现场检查发现问题交办单（摘录）",
        "issuedAt": "2026-03-01",
        "issuedAtText": "3月1日",
        "cveId": "CVE-2024-6387",
        "cnvdId": "CNVD-2024-27812",
        "cnnvdId": "",
        "vendorVulnId": "",
        "severity": "HIGH",
        "severityText": "高",
        "vulnType": "权限提升 / 远程代码执行",
        "affectedComponent": "OpenSSH sshd（glibc 环境）",
        "affectedVersionRange": "8.5p1 至 9.7p1",
        "investigateDeadline": "2026-03-22",
        "fixDeadline": "2026-04-05",
        "applyYear": 2026,
        "batchLabel": "现场检查-2026-03",
        "investigateScope": "互联网侧及运维堡垒机 Linux 主机",
        "remediationReq": "升级 OpenSSH 至 9.8p1 及以上，并核对 LoginGraceTime",
        "referenceUrl": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387",
    },
    {
        "title": "Apache Struts 文件上传路径穿越漏洞",
        "agency": "SUPERIOR",
        "agencyText": "省联社信息科技部（转发）",
        "sourceType": "SELF_CHECK",
        "sourceText": "自查整改",
        "docNo": "联社转发〔2026〕03号",
        "noticeName": "转发上级关于 Web 框架隐患自查的通知",
        "issuedAt": "2026-03-10",
        "issuedAtText": "10/03/2026",
        "cveId": "CVE-2023-50164",
        "cnvdId": "",
        "cnnvdId": "",
        "vendorVulnId": "S2-066",
        "severity": "HIGH",
        "severityText": "高风险",
        "vulnType": "任意文件上传",
        "affectedComponent": "Apache Struts 2",
        "affectedVersionRange": "Struts 2.0.0–2.3.37、2.5.0–2.5.32、6.0.0–6.3.0.1",
        "investigateDeadline": "2026-03-21",
        "fixDeadline": "2026-04-08",
        "applyYear": 2026,
        "batchLabel": "自查第3轮",
        "investigateScope": "仍使用 Struts 的遗留业务系统",
        "remediationReq": "升级至官方修复版本，临时可限制文件上传接口",
        "referenceUrl": "https://nvd.nist.gov/vuln/detail/CVE-2023-50164",
    },
    {
        "title": "Fortinet FortiOS 越界写入漏洞",
        "agency": "OTHER",
        "agencyText": "集团信息安全部（内部通报）",
        "sourceType": "OTHER",
        "sourceText": "其他",
        "docNo": "安通〔2026〕12号",
        "noticeName": "边界设备应急升级内部通报",
        "issuedAt": "2026-03-06",
        "issuedAtText": "2026-3-6",
        "cveId": "CVE-2024-21762",
        "cnvdId": "",
        "cnnvdId": "",
        "vendorVulnId": "FG-IR-24-015",
        "severity": "CRITICAL",
        "severityText": "紧急",
        "vulnType": "越界写入",
        "affectedComponent": "Fortinet FortiOS / FortiProxy",
        "affectedVersionRange": "FortiOS 7.4.0–7.4.2、7.2.0–7.2.6、7.0.0–7.0.13 等（以厂商公告为准）",
        "investigateDeadline": "2026-03-12",
        "fixDeadline": "2026-03-19",
        "applyYear": 2026,
        "batchLabel": "边界应急",
        "investigateScope": "互联网出口防火墙、SSL VPN",
        "remediationReq": "按 Fortinet 公告升级，临时可关闭受影响 HTTP/SSL VPN 路径",
        "referenceUrl": "https://nvd.nist.gov/vuln/detail/CVE-2024-21762",
    },
]


def page_cover(c: canvas.Canvas, font: str, w: float, h: float):
    c.setFillColor(HexColor("#8B1E1E"))
    c.rect(0, h - 28 * mm, w, 28 * mm, fill=1, stroke=0)
    c.setFillColor(white)
    c.setFont(font, 16)
    c.drawCentredString(w / 2, h - 14 * mm, "（测试件 · 非正式公文）")
    c.setFont(font, 11)
    c.drawCentredString(w / 2, h - 22 * mm, "用于验证「通报提取」对混排 PDF 的识别，请勿当作真实监管来文")

    c.setFillColor(HexColor("#111111"))
    c.setFont(font, 18)
    c.drawCentredString(w / 2, h - 48 * mm, "2026年一季度网络安全隐患汇编（摘录）")
    c.setFont(font, 10)
    y = h - 62 * mm
    lines = [
        "说明：本文件故意把多种机关、多种来源类型、多种日期写法混在一册，版式不统一。",
        "平台「通报提取」应从文中列出全部漏洞草稿；本 PDF 含 7 条不同漏洞、多种版式，",
        "用来观察模型是否逐条提取。对照清单见同目录 JSON。",
        "编号、文号、日期均为测试虚构，CVE/CNVD 使用公开编号。不含利用步骤或 payload。",
    ]
    for line in lines:
        y = wrap(c, line, 22 * mm, y, font, 10, w - 44 * mm, 16)
    y -= 6
    c.setFont(font, 11)
    c.drawString(22 * mm, y, "封面主件（多条之中较醒目的一组字段）：")
    y -= 18
    lead = ITEMS[1]
    for k, v in [
        ("发文机关", lead["agencyText"] + f"（枚举 {lead['agency']}）"),
        ("来源类型", lead["sourceText"] + f"（枚举 {lead['sourceType']}）"),
        ("文号", lead["docNo"]),
        ("通报名称", lead["noticeName"]),
        ("成文日期", f"{lead['issuedAtText']}  → 期望 {lead['issuedAt']}"),
        ("标题", lead["title"]),
        ("CVE", lead["cveId"]),
        ("CNVD", lead["cnvdId"]),
        ("级别", f"{lead['severityText']} → {lead['severity']}"),
        ("排查时限", lead["investigateDeadline"]),
        ("修复时限", lead["fixDeadline"]),
    ]:
        c.setFont(font, 10)
        c.drawString(26 * mm, y, f"{k}：{v}")
        y -= 15
    c.setFont(font, 9)
    c.setFillColor(HexColor("#555555"))
    c.drawString(22 * mm, 16 * mm, "第 1 页 / 封面    后续页：表格、叙述函、转发邮件、检查交办单、问答附件")


def page_table(c: canvas.Canvas, font: str, w: float, h: float):
    c.setFont(font, 13)
    c.setFillColor(HexColor("#1F4E79"))
    c.drawString(16 * mm, h - 16 * mm, "附件1  工信部专项排查清单（表头与正式公文不一致）")
    c.setFillColor(HexColor("#333333"))
    c.setFont(font, 9)
    c.drawString(16 * mm, h - 24 * mm, "发文：工信网安函〔2026〕18号    日期：2026年3月12日    类型：专项排查    适用年度：2026")

    data = [
        ["序号", "隐患名称", "编号", "等级", "产品/版本", "完成时限"],
        [
            "1",
            "Spring4Shell",
            "CVE-2022-22965\nCNVD-2022-16484",
            "高危",
            "Spring Framework\n5.3.0-5.3.17",
            "排查 3月20日\n修复 4月2日",
        ],
        [
            "2",
            "Struts 文件上传",
            "CVE-2023-50164\n厂商:S2-066",
            "高风险",
            "Struts 2.5.x / 6.3.0.1 前",
            "自查截止 21/03/2026",
        ],
        [
            "03",
            "FortiOS 越界写入",
            "cve-2024-21762\nFG-IR-24-015",
            "紧急",
            "FortiOS 7.4.0~7.4.2 等",
            "本月19日前完成升级",
        ],
    ]
    col = [12 * mm, 38 * mm, 42 * mm, 22 * mm, 48 * mm, 38 * mm]
    t = Table(data, colWidths=col, rowHeights=[12 * mm, 28 * mm, 28 * mm, 28 * mm])
    t.setStyle(
        TableStyle(
            [
                ("FONTNAME", (0, 0), (-1, -1), font),
                ("FONTSIZE", (0, 0), (-1, 0), 8),
                ("FONTSIZE", (0, 1), (-1, -1), 7.5),
                ("BACKGROUND", (0, 0), (-1, 0), HexColor("#1F4E79")),
                ("TEXTCOLOR", (0, 0), (-1, 0), white),
                ("BACKGROUND", (0, 1), (-1, 1), HexColor("#D6EAF8")),
                ("GRID", (0, 0), (-1, -1), 0.4, HexColor("#7F8C8D")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("ALIGN", (0, 0), (0, -1), "CENTER"),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    t.wrapOn(c, w, h)
    t.drawOn(c, 16 * mm, h - 120 * mm)

    c.setFont(font, 9)
    y = h - 128 * mm
    notes = [
        "备注① 等级口径不统一：高危 / 高风险 / 紧急，提取时应映射到 HIGH 或 CRITICAL。",
        "备注② CVE 有的换行、有的小写、有的写成 cve-2024-21762。",
        "备注③ 时限有的写「3月20日」，有的写「21/03/2026」，有的写「本月19日前」。",
        "整改要求：Spring 升至 5.3.18/5.2.20；Struts 按官方修复版；Fortinet 按 FG-IR-24-015 升级。",
        "参考：https://nvd.nist.gov/vuln/detail/CVE-2022-22965",
    ]
    for n in notes:
        y = wrap(c, n, 16 * mm, y, font, 9, w - 32 * mm, 14)


def page_letter(c: canvas.Canvas, font: str, w: float, h: float):
    c.setStrokeColor(HexColor("#8B1E1E"))
    c.setLineWidth(2)
    c.line(18 * mm, h - 12 * mm, w - 18 * mm, h - 12 * mm)
    c.setFont(font, 16)
    c.setFillColor(HexColor("#8B1E1E"))
    c.drawCentredString(w / 2, h - 24 * mm, "中国人民银行科技司")
    c.setFillColor(HexColor("#111111"))
    c.setFont(font, 14)
    c.drawCentredString(w / 2, h - 34 * mm, "关于开展2026年第一批两高一弱隐患排查的通知")
    c.setFont(font, 10)
    c.drawRightString(w - 22 * mm, h - 44 * mm, "银科发〔2026〕7号")
    c.drawString(22 * mm, h - 44 * mm, "成文：二零二六年三月五日")

    body = (
        "各银行业金融机构：现将第一批两高一弱隐患予以通报。本次重点为 Apache Log4j2 远程代码执行漏洞"
        "（公开编号 CVE-2021-44228，国家信息安全漏洞共享平台 CNVD-2021-10561，CNNVD-202112-799，"
        "组件跟踪号 LOG4J2-3198）。危险程度按超危掌握。影响组件 Apache Log4j2，版本范围 2.0-beta9 至 2.14.1"
        "（2.15.0 以下）。请于三月二十五日前完成排查，四月十日前完成修复。排查范围覆盖生产、同城及灾备环境"
        "全部 Java 应用与中间件。整改要求：升级至 Log4j 2.17.1 及以上，或按官方缓解措施关闭 JNDI 查找。"
        "详见 https://nvd.nist.gov/vuln/detail/CVE-2021-44228 。特此通知。"
    )
    y = wrap(c, body, 22 * mm, h - 58 * mm, font, 11, w - 44 * mm, 18)
    y -= 8
    c.setFont(font, 10)
    c.drawString(22 * mm, y, "（此页为叙述体，字段散落在段落中，无表格。）")
    y -= 16
    c.drawRightString(w - 22 * mm, y, "中国人民银行科技司")
    y -= 14
    c.drawRightString(w - 22 * mm, y, "二〇二六年三月五日")


def page_email(c: canvas.Canvas, font: str, w: float, h: float):
    c.setFillColor(HexColor("#EEF2F6"))
    c.rect(14 * mm, h - 78 * mm, w - 28 * mm, 62 * mm, fill=1, stroke=0)
    c.setFillColor(HexColor("#111111"))
    c.setFont(font, 9)
    rows = [
        "From: 金监总局办公厅 <notice@example.invalid>",
        "To: 各银行信息科技部",
        "Date: Tue, 08 Mar 2026 09:41:00 +0800",
        "Subject: [转发] 金发〔2026〕41号  2026年第1号网络安全风险通报",
        "Importance: High",
    ]
    y = h - 22 * mm
    for r in rows:
        c.drawString(18 * mm, y, r)
        y -= 11
    c.setFont(font, 11)
    y = h - 88 * mm
    paras = [
        "各位：按总局要求转发如下（原文排版已乱，请科技部自行整理入库）。",
        "漏洞：Apache ActiveMQ OpenWire 反序列化。编号写成 CVE — 2023 — 46604（中间空格和破折号）。",
        "CNNVD 编号 CNNVD-202310-1630。没有 CNVD。级别原文写「严重」。",
        "影响：Apache ActiveMQ  5.18.0以前至5.18.2 / 5.17.0-5.17.5 / 5.16.0-5.16.6",
        "时限：排查截止 2026.03.18；修复 2026年3月31日。批次 2026-Q1。来源：监管通报。",
        "范围：消息中间件及运维跳板机。整改：升级 5.18.3 / 5.17.6 / 5.16.7 及以上。",
        "另：省联社同步要求对 Struts（S2-066 / CVE-2023-50164）开展自查整改，时限见附件1，勿与本条ActiveMQ混淆。",
        "https://nvd.nist.gov/vuln/detail/CVE-2023-46604",
    ]
    for p in paras:
        y = wrap(c, p, 18 * mm, y, font, 10, w - 36 * mm, 15)


def page_onsite(c: canvas.Canvas, font: str, w: float, h: float):
    c.setStrokeColor(HexColor("#2C3E50"))
    c.rect(16 * mm, 18 * mm, w - 32 * mm, h - 36 * mm, stroke=1, fill=0)
    c.setFont(font, 14)
    c.drawCentredString(w / 2, h - 28 * mm, "现场检查发现问题交办单（摘录）")
    c.setFont(font, 9)
    c.drawString(22 * mm, h - 38 * mm, "机关：公安部网络安全保卫局     文号：公网安〔2026〕22号     来源类型：现场检查")
    c.drawString(22 * mm, h - 46 * mm, "检查日期：3月1日     交办批次：现场检查-2026-03     年度：贰零贰陆")

    fields = [
        ("问题标题", "OpenSSH 信号处理竞争条件漏洞（公开资料称 regreSSHion）"),
        ("漏洞编号", "CVE-2024-6387；漏洞库 CNVD-2024-27812；无 CNNVD"),
        ("危害", "高（检查组未写「高危」二字）"),
        ("类型", "权限提升 / 远程代码执行"),
        ("对象", "OpenSSH sshd（glibc 环境）  版本 8.5p1～9.7p1"),
        ("排查时限", "三月二十二日前"),
        ("修复时限", "4月5日（未写年，结合交办单为 2026）"),
        ("范围", "互联网侧及运维堡垒机 Linux 主机"),
        ("整改要求", "升级 OpenSSH 至 9.8p1 及以上，并核对 LoginGraceTime"),
        ("参考链接", "https://nvd.nist.gov/vuln/detail/CVE-2024-6387"),
    ]
    y = h - 60 * mm
    for i, (k, v) in enumerate(fields):
        bg = HexColor("#F4F6F7") if i % 2 == 0 else white
        c.setFillColor(bg)
        c.rect(22 * mm, y - 6, w - 48 * mm, 14, fill=1, stroke=0)
        c.setFillColor(HexColor("#111111"))
        c.setFont(font, 9)
        c.drawString(24 * mm, y, f"{k}  {v}")
        y -= 16


def page_qa(c: canvas.Canvas, font: str, w: float, h: float):
    c.setFillColor(HexColor("#1A5276"))
    c.rect(0, h - 20 * mm, w, 20 * mm, fill=1, stroke=0)
    c.setFillColor(white)
    c.setFont(font, 12)
    c.drawString(18 * mm, h - 13 * mm, "附件3  网信办来函问答摘录（无文头、无表格）")

    c.setFillColor(HexColor("#111111"))
    y = h - 32 * mm
    blocks = [
        "问：这份材料的发文单位？",
        "答：国家互联网信息办公室。文号网信办函〔2026〕9号。成文 2026/02/28。通报名称空着没写。",
        "问：什么漏洞？",
        "答：Atlassian Confluence 模板注入。CVE-2023-22527。CNVD-2024-04124。级别原文直接写 CRITICAL。",
        "问：影响什么、什么版本？",
        "答：Confluence Data Center / Server，8.0.x 到 8.5.3 部分 8.x。协同办公与知识库。",
        "问：时间？",
        "答：排查 2026-03-15，修复三月二十八日。年度 2026。来源按监管通报掌握。",
        "问：怎么整改？",
        "答：按 Atlassian 公告升级至已修复版本并限制外网访问。https://nvd.nist.gov/vuln/detail/CVE-2023-22527",
        "（本页故意不用「标题 / 组件 / 时限」等标准栏位名。）",
    ]
    for b in blocks:
        size = 11 if b.startswith("问") else 10
        y = wrap(c, b, 18 * mm, y, font, size, w - 36 * mm, 15)
        y -= 4


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    font = register_font()
    w, h = A4
    c = canvas.Canvas(str(PDF_PATH), pagesize=A4)
    c.setTitle("监管漏洞通报-提取测试-混排")
    c.setAuthor("vuln-management-system sample")

    pages = [page_cover, page_table, page_letter, page_email, page_onsite, page_qa]
    for i, fn in enumerate(pages, start=1):
        fn(c, font, w, h)
        c.setFont(font, 8)
        c.setFillColor(HexColor("#888888"))
        c.drawRightString(w - 14 * mm, 10 * mm, f"{i}/{len(pages)}")
        c.showPage()
    c.save()

    payload = {
        "note": "平台通报提取应列出文中全部漏洞草稿。本 PDF 含 7 条漏洞、6 种版式。coverPreferred 是封面标明的主件。",
        "coverPreferred": ITEMS[1],
        "allItems": ITEMS,
        "layout": [
            "p1 封面红头汇编说明",
            "p2 工信部风格表格（专项排查，多条混排）",
            "p3 人行叙述函（两高一弱 / Log4j）",
            "p4 金监总局转发邮件（监管通报 / ActiveMQ，并点到 Struts）",
            "p5 公安现场检查交办单（OpenSSH）",
            "p6 网信办问答附件（Confluence）",
        ],
    }
    JSON_PATH.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(PDF_PATH)
    print(JSON_PATH)


if __name__ == "__main__":
    main()
