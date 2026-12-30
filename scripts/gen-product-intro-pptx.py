# -*- coding: utf-8 -*-
"""Generate product intro PPT from current menus. Output: docs/漏洞管理系统-产品介绍.pptx"""
from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt
from lxml import etree

OUT = Path(__file__).resolve().parents[1] / "docs" / "漏洞管理系统-产品介绍.pptx"

BG = RGBColor(0x0B, 0x10, 0x16)
CARD = RGBColor(0x15, 0x1D, 0x28)
LINE = RGBColor(0x24, 0x30, 0x41)
TEAL = RGBColor(0x2D, 0xD4, 0xBF)
SKY = RGBColor(0x38, 0xBD, 0xF8)
TEXT = RGBColor(0xE6, 0xED, 0xF5)
MUTED = RGBColor(0x8B, 0x9B, 0xB0)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
FONT = "微软雅黑"

W, H = Inches(13.333), Inches(7.5)


def set_run_font(run, size, color, bold=False):
    run.font.name = FONT
    run.font.size = Pt(size)
    run.font.color.rgb = color
    run.font.bold = bold
    rPr = run._r.get_or_add_rPr()
    ea = rPr.find(qn("a:ea"))
    if ea is None:
        ea = etree.SubElement(rPr, qn("a:ea"))
    ea.set("typeface", FONT)


def fill_shape(shape, color):
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()


def add_rect(slide, l, t, w, h, color):
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, l, t, w, h)
    fill_shape(sh, color)
    return sh


def add_round(slide, l, t, w, h, color):
    sh = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, l, t, w, h)
    fill_shape(sh, color)
    return sh


def paint_bg(slide):
    add_rect(slide, 0, 0, W, H, BG)
    bar = add_rect(slide, 0, 0, Inches(0.12), H, TEAL)
    return bar


def add_text(slide, l, t, w, h, text, size, color, bold=False, align=PP_ALIGN.LEFT):
    box = slide.shapes.add_textbox(l, t, w, h)
    tf = box.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.alignment = align
    run = p.add_run()
    run.text = text
    set_run_font(run, size, color, bold)
    return box


def add_lines(slide, l, t, w, h, lines, size=16, color=TEXT, gap_pt=8):
    box = slide.shapes.add_textbox(l, t, w, h)
    tf = box.text_frame
    tf.word_wrap = True
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap_pt)
        run = p.add_run()
        run.text = line
        set_run_font(run, size, color, False)
    return box


def footer(slide, page, total=14):
    add_text(slide, Inches(0.5), Inches(7.12), Inches(8), Inches(0.28),
             "补阙  ·  产品介绍", 11, MUTED)
    add_text(slide, Inches(11.4), Inches(7.12), Inches(1.5), Inches(0.28),
             f"{page} / {total}", 11, MUTED, align=PP_ALIGN.RIGHT)


def header(slide, kicker, title):
    add_text(slide, Inches(0.55), Inches(0.28), Inches(12), Inches(0.28), kicker, 12, TEAL, True)
    add_text(slide, Inches(0.55), Inches(0.52), Inches(12), Inches(0.5), title, 26, TEXT, True)


def card(slide, l, t, w, h, title, body, accent=TEAL):
    add_round(slide, l, t, w, h, CARD)
    add_rect(slide, l, t, Inches(0.08), h, accent)
    add_text(slide, l + Inches(0.28), t + Inches(0.16), w - Inches(0.4), Inches(0.36),
             title, 16, TEXT, True)
    add_lines(slide, l + Inches(0.28), t + Inches(0.52), w - Inches(0.4), h - Inches(0.62),
              body, 13, MUTED, 6)


def main():
    prs = Presentation()
    prs.slide_width = W
    prs.slide_height = H
    blank = prs.slide_layouts[6]
    total = 14

    # 1 cover
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    add_rect(s, 0, 0, W, Inches(0.12), TEAL)
    add_rect(s, 0, Inches(7.38), W, Inches(0.12), TEAL)
    add_text(s, Inches(0.9), Inches(1.7), Inches(11), Inches(0.4),
             "Apache-2.0  ·  完整源码  ·  企业可自用", 14, TEAL, True)
    add_text(s, Inches(0.9), Inches(2.15), Inches(11.5), Inches(1.0),
             "补阙", 48, TEXT, True)
    add_text(s, Inches(0.9), Inches(3.15), Inches(11), Inches(0.4),
             "漏洞管理平台", 22, SKY, False)
    add_text(s, Inches(0.9), Inches(3.65), Inches(11), Inches(0.55),
             "发现 → 清洗 → 数据中心 → 分析 → 管理", 18, SKY, False)
    add_text(s, Inches(0.9), Inches(4.15), Inches(11), Inches(0.8),
             "统一管理扫描发现、处置工单、基线 / 白名单、监管台账与报告导出", 16, MUTED)
    add_text(s, Inches(0.9), Inches(6.35), Inches(11), Inches(0.35),
             "产品介绍  |  对照现行功能与页面  |  2026-09", 13, MUTED)

    # 2 problem
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "WHY", "安全团队每天面对的问题")
    items = [
        ("多工具结果散落", "SAST / SCA / 人工录入各自一份表，无法按资产汇总处置。"),
        ("扫完不知道过不过", "扫描结束缺少统一门禁口径，研发与安全对「能不能过」说不清。"),
        ("监管条目对不上漏洞", "通报编号、CVE、厂商规则号对不齐，排查靠人肉。"),
        ("处置链路断在聊天里", "待办、工单、权限、审计不在同一处，无法追责和复盘。"),
    ]
    for i, (t, b) in enumerate(items):
        col, row = i % 2, i // 2
        card(s, Inches(0.5 + col * 6.35), Inches(1.25 + row * 2.7), Inches(6.1), Inches(2.45), t, [b])
    footer(s, 2, total)

    # 3 value
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "WHAT", "产品定位")
    add_text(s, Inches(0.55), Inches(1.2), Inches(12.2), Inches(0.7),
             "面向研发安全与漏洞运营的一体化平台：把「扫到什么、算不算问题、谁来修、修没修好」放在同一套权限和流程里。",
             16, MUTED)
    vals = [
        ("发现", "对接扫描工具，任务执行、入库统计、两次扫描对比。"),
        ("清洗", "字段映射、去重、自动关闭，减少重复工单。"),
        ("管理", "列表 / 详情 / 基线 / 白名单 / 监管台账，按数据范围可见。"),
        ("闭环", "可配置流程 + 工单待办 + 站内消息 + 操作审计。"),
    ]
    for i, (t, b) in enumerate(vals):
        x = Inches(0.5 + i * 3.2)
        add_round(s, x, Inches(2.15), Inches(3.0), Inches(4.2), CARD)
        add_rect(s, x, Inches(2.15), Inches(3.0), Inches(0.08), TEAL if i % 2 == 0 else SKY)
        add_text(s, x + Inches(0.22), Inches(2.45), Inches(2.55), Inches(0.5), t, 22, TEAL, True)
        add_lines(s, x + Inches(0.22), Inches(3.15), Inches(2.55), Inches(2.8), [b], 14, MUTED, 8)
    footer(s, 3, total)

    # 4 modules
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "NAV", "四个顶栏模块")
    mods = [
        ("工作台", "每天打开的地方", ["我的待办", "消息"]),
        ("漏洞中心", "数据与发现", ["漏洞 / 基线 / 白名单 / 监管", "任务 / 对比 / 门禁", "报告列表"]),
        ("资产库", "管什么系统", ["项目资产", "应用系统 → 系统模块", "漏洞画像（从资产进入）"]),
        ("系统管理", "谁能看、怎么扫", ["组织 / 人员 / 角色", "去重与监管匹配规则", "工具实例 / 流程 / 日志"]),
    ]
    for i, (t, sub, lines) in enumerate(mods):
        x = Inches(0.45 + i * 3.22)
        add_round(s, x, Inches(1.25), Inches(3.05), Inches(5.5), CARD)
        add_text(s, x + Inches(0.22), Inches(1.45), Inches(2.6), Inches(0.4), f"0{i+1}", 14, TEAL, True)
        add_text(s, x + Inches(0.22), Inches(1.85), Inches(2.6), Inches(0.45), t, 20, TEXT, True)
        add_text(s, x + Inches(0.22), Inches(2.35), Inches(2.6), Inches(0.35), sub, 12, MUTED)
        add_lines(s, x + Inches(0.22), Inches(2.9), Inches(2.6), Inches(3.4), [f"·  {x}" for x in lines], 14, TEXT, 10)
    footer(s, 4, total)

    # 5 workbench
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "工作台", "待办与消息，处置从这里开始")
    card(s, Inches(0.5), Inches(1.3), Inches(6.1), Inches(5.3), "我的待办",
         ["登录后默认进入工作台。", "展示与当前用户相关的处置工单。", "进入工单详情：一条工单可挂多条漏洞。", "含附件、流转记录，按流程模板推进。", "路径  /work-orders/todos"])
    card(s, Inches(6.8), Inches(1.3), Inches(6.0), Inches(5.3), "消息",
         ["站内信收件箱。", "流程、任务等事件可推送到消息。", "模板与占位符在「系统管理 → 消息通知」配置。", "路径  /notifications"], SKY)
    footer(s, 5, total)

    # 6 vuln data
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "漏洞中心 · 漏洞数据", "一份清单管全生命周期标记")
    rows = [
        ("漏洞列表", "筛选、处置状态；基线 / 白名单 / 监管标记；录入与详情"),
        ("漏洞基线", "纳入基线的漏洞维护，扫描命中可对照"),
        ("漏洞白名单", "加白规则与有效命中，减少无效跟踪"),
        ("监管漏洞", "独立台账，不与资产漏洞混为一张表"),
    ]
    for i, (t, b) in enumerate(rows):
        y = Inches(1.25 + i * 1.3)
        add_round(s, Inches(0.5), y, Inches(12.3), Inches(1.18), CARD)
        add_rect(s, Inches(0.5), y, Inches(0.1), Inches(1.18), TEAL)
        add_text(s, Inches(0.9), y + Inches(0.18), Inches(11.6), Inches(0.38), t, 18, TEXT, True)
        add_text(s, Inches(0.9), y + Inches(0.58), Inches(11.6), Inches(0.4), b, 14, MUTED)
    footer(s, 6, total)

    # 7 scan
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "漏洞中心 · 扫描发现", "任务执行完，结果和门禁一眼能看清")
    card(s, Inches(0.5), Inches(1.25), Inches(4.05), Inches(5.35), "任务列表",
         ["创建并执行扫描任务（演示对接 SonarQube）。", "详情统计：全量 / 新增 / 更新 / 跳过。", "门禁通过或不通过原因。", "待跟踪、基线命中、白名单命中、监管命中。", "本次扫描发现与同步作业。"])
    card(s, Inches(4.7), Inches(1.25), Inches(4.05), Inches(5.35), "扫描对比",
         ["选择两次任务对比。", "看新增、消失、仍存在的漏洞。", "复扫是否有效，有据可查。"], SKY)
    card(s, Inches(8.9), Inches(1.25), Inches(3.9), Inches(5.35), "任务门禁",
         ["可配置多条门禁策略。", "任务结束后自动判定通过 / 不通过。", "策略可绑定到扫描任务。", "安全口径前置到「这次扫描过不过」。"])
    footer(s, 7, total)

    # 8 regulatory
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "监管漏洞", "台账是台账，命中是命中")
    add_text(s, Inches(0.55), Inches(1.15), Inches(12.2), Inches(0.55),
             "监管条目独立建账，再按规则自动关联扫描入库的资产漏洞。", 16, MUTED)
    pts = [
        ("台账", "监管编号、标题、机构、来源、等级；支持 Excel 导入导出。"),
        ("怎么匹配", "CVE、厂商编号（如 xml:S2068）、CNVD / CNNVD；可选组件名 + 版本范围。"),
        ("在哪看", "漏洞详情有监管标签；任务详情有「监管命中」统计和列表。"),
        ("怎么配", "系统管理 → 漏洞信息配置 → 监管自动关联字段，可拖拽启用。"),
    ]
    for i, (t, b) in enumerate(pts):
        y = Inches(1.8 + i * 1.2)
        add_round(s, Inches(0.5), y, Inches(12.3), Inches(1.08), CARD)
        add_text(s, Inches(0.8), y + Inches(0.14), Inches(2.2), Inches(0.75), t, 18, TEAL, True)
        add_text(s, Inches(3.1), y + Inches(0.28), Inches(9.4), Inches(0.55), b, 15, TEXT)
    footer(s, 8, total)

    # 9 report + asset
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "报告与资产", "导出可归档，资产可看画像")
    card(s, Inches(0.5), Inches(1.25), Inches(6.1), Inches(5.35), "报告列表",
         ["漏洞清单、扫描任务、监管台账等可生成报告。", "在报告中心查看生成状态并下载。", "路径  /vulnerabilities/reports"])
    card(s, Inches(6.8), Inches(1.25), Inches(6.0), Inches(5.35), "资产库 + 漏洞画像",
         ["项目 → 应用系统 → 系统模块，三层资产。", "支持维护与导入。", "从资产行进入漏洞画像：概览、趋势、待处置。", "画像不单独占侧栏，避免和资产脱节。"], SKY)
    footer(s, 9, total)

    # 10 system
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "系统管理", "权限、规则、工具、流程都可配")
    groups = [
        ("组织权限", ["组织架构", "人员维护", "角色权限（菜单 + 数据范围）", "账号与改密"]),
        ("平台配置", ["系统信息 / Logo", "去重与自动关闭", "监管匹配字段", "字段目录 / 密码策略 / 消息模板"]),
        ("检测接入", ["工具实例（SonarQube 等）", "清洗映射：工具字段 → 平台字段"]),
        ("流程与审计", ["流程模板、阶段、流转边", "绑定工具或部门", "操作日志"]),
    ]
    for i, (t, lines) in enumerate(groups):
        col, row = i % 2, i // 2
        card(s, Inches(0.5 + col * 6.35), Inches(1.2 + row * 2.75), Inches(6.1), Inches(2.55), t, lines,
             TEAL if i % 2 == 0 else SKY)
    footer(s, 10, total)

    # 11 journey
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "HOW", "一条典型路径")
    steps = [
        ("1", "配资产与工具", "项目 / 系统，工具实例与清洗映射"),
        ("2", "配规则", "去重、门禁策略、监管匹配字段"),
        ("3", "跑任务", "任务列表执行扫描，看入库与门禁"),
        ("4", "管漏洞", "列表处置；基线 / 白名单 / 监管命中"),
        ("5", "开工单", "按流程待办流转，消息提醒"),
        ("6", "出报告", "报告中心归档本次结果"),
    ]
    for i, (n, t, b) in enumerate(steps):
        col, row = i % 3, i // 3
        x, y = Inches(0.5 + col * 4.2), Inches(1.3 + row * 2.7)
        add_round(s, x, y, Inches(3.95), Inches(2.45), CARD)
        add_text(s, x + Inches(0.25), y + Inches(0.25), Inches(1.0), Inches(0.45), n, 28, TEAL, True)
        add_text(s, x + Inches(0.25), y + Inches(0.85), Inches(3.45), Inches(0.4), t, 18, TEXT, True)
        add_text(s, x + Inches(0.25), y + Inches(1.35), Inches(3.45), Inches(0.75), b, 13, MUTED)
    footer(s, 11, total)

    # 12 stack
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "TECH", "怎么跑起来")
    card(s, Inches(0.5), Inches(1.25), Inches(6.1), Inches(5.35), "技术栈",
         ["前端  Vue 3 + Element Plus + Vite", "后端  Java 17 + Spring Boot 3.2", "数据库  PostgreSQL 16 + Flyway", "权限  会话登录 + 菜单 / 数据范围 RBAC"])
    card(s, Inches(6.8), Inches(1.25), Inches(6.0), Inches(5.35), "本地启动",
         ["界面  http://127.0.0.1:5173", "API / Swagger  :8080/swagger-ui.html", "演示账号  admin / dev_owner / sec_analyst", "初始密码  Vuln@2026（首次须改密）", "详见仓库 README"], SKY)
    footer(s, 12, total)

    # 13 license
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    header(s, "LICENSE", "Apache License 2.0")
    card(s, Inches(0.5), Inches(1.3), Inches(6.1), Inches(5.3), "可以",
         ["下载、修改、部署、再分发。", "自有环境管理自身漏洞。", "企业内网自用可以。", "从 2.0.0 起公开完整源码。"])
    card(s, Inches(6.8), Inches(1.3), Inches(6.0), Inches(5.3), "第三方",
         ["PostgreSQL：PostgreSQL License。", "MinIO 社区版：GNU AGPL-3.0。", "SonarQube Community：GNU LGPL-3.0。", "协议：Apache License 2.0。"], SKY)
    footer(s, 13, total)

    # 14 end
    s = prs.slides.add_slide(blank)
    paint_bg(s)
    add_rect(s, 0, 0, W, Inches(0.12), TEAL)
    add_rect(s, 0, Inches(7.38), W, Inches(0.12), TEAL)
    add_text(s, Inches(0.9), Inches(2.4), Inches(11.5), Inches(0.9), "谢谢", 44, TEXT, True)
    add_text(s, Inches(0.9), Inches(3.4), Inches(11.5), Inches(0.5),
             "补阙  ·  现行菜单与功能一览", 18, TEAL)
    add_text(s, Inches(0.9), Inches(4.2), Inches(11.5), Inches(0.8),
             "功能细节以 docs/implemented-features.md 与代码为准", 14, MUTED)
    add_text(s, Inches(0.9), Inches(5.1), Inches(11.5), Inches(0.4),
             "buquesec@163.com", 16, MUTED)
    add_text(s, Inches(0.9), Inches(5.1), Inches(11.5), Inches(0.4),
             "buquesec@163.com", 16, MUTED)
    add_text(s, Inches(0.9), Inches(5.1), Inches(11.5), Inches(0.4),
             "buquesec@163.com", 16, MUTED)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUT))
    print(OUT)


if __name__ == "__main__":
    main()
