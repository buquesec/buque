# -*- coding: utf-8 -*-
"""补阙对外售前 PPT。版式参照徽商银行二期汇报材料，色系用平台深青 + 青色。"""
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

OUT = r"D:\work\vuln-management-system\docs\补阙-对外宣传-售前材料.pptx"

SW = Inches(13.333333)
SH = Inches(7.5)
FONT = "微软雅黑"

NAVY = "0E1A24"
NAVY_2 = "14343C"
TEAL = "0F766E"
CYAN = "0E7490"
MINT = "2DD4BF"
INK = "1A242F"
BODY = "3D4C59"
WHITE = "FFFFFF"
PANEL = "F3F7F7"
PILL = "D7F4EF"
SOFT = "E7F4F2"
PAGE = "F7FBFA"


def C(hex_color):
    return RGBColor.from_string(hex_color)


def _anchor(tf, anchor):
    body = tf._txBody.find(qn("a:bodyPr"))
    body.set("anchor", {"top": "t", "middle": "ctr", "bottom": "b"}[anchor])


def _run(p, text, size, bold, color, align):
    p.alignment = {"left": PP_ALIGN.LEFT, "center": PP_ALIGN.CENTER, "right": PP_ALIGN.RIGHT}[align]
    run = p.add_run()
    run.text = text
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = C(color)
    run.font.name = FONT
    rpr = run._r.get_or_add_rPr()
    for tag in ("a:latin", "a:ea", "a:cs"):
        el = rpr.find(qn(tag))
        if el is None:
            el = rpr.makeelement(qn(tag), {})
            rpr.append(el)
        el.set("typeface", FONT)
    return run


def rect(slide, l, t, w, h, fill):
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, l, t, w, h)
    sh.fill.solid()
    sh.fill.fore_color.rgb = C(fill)
    sh.line.fill.background()
    sh.shadow.inherit = False
    return sh


def text(slide, l, t, w, h, content, size, bold, color, align="left", anchor="middle", margin=0.04):
    box = slide.shapes.add_textbox(l, t, w, h)
    tf = box.text_frame
    tf.word_wrap = True
    tf.auto_size = None
    m = Inches(margin)
    tf.margin_left = m
    tf.margin_right = m
    tf.margin_top = Emu(20000)
    tf.margin_bottom = Emu(20000)
    _anchor(tf, anchor)
    lines = content.split("\n")
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_before = Pt(0)
        p.space_after = Pt(0)
        _run(p, line, size, bold, color, align)
    return box


def blank(prs):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    rect(slide, 0, 0, SW, SH, PAGE)
    return slide


def chrome(slide, title, page, total=8):
    rect(slide, 0, 0, SW, Inches(0.56), NAVY)
    rect(slide, 0, Inches(0.56), SW, Inches(0.045), MINT)
    text(slide, Inches(0.36), Inches(0.04), Inches(9.2), Inches(0.48), title, 26, True, WHITE, anchor="middle", margin=0.02)
    text(
        slide,
        Inches(10.3),
        Inches(0.08),
        Inches(2.7),
        Inches(0.40),
        f"{page:02d}  /  {total:02d}",
        14,
        True,
        MINT,
        align="right",
        anchor="middle",
        margin=0.02,
    )


def build():
    prs = Presentation()
    prs.slide_width = SW
    prs.slide_height = SH
    prs.core_properties.title = "补阙 · 对外宣传（售前材料）"
    prs.core_properties.subject = "漏洞全生命周期管理平台"
    prs.core_properties.author = "补阙"
    cover(prs)
    pains(prs)
    pipeline(prs)
    discover(prs)
    govern(prs)
    workflow(prs)
    insight(prs)
    start(prs)
    prs.save(OUT)
    print(OUT)


def cover(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    rect(s, 0, 0, SW, SH, "0B1016")
    rect(s, 0, 0, Inches(0.10), SH, MINT)
    rect(s, 0, Inches(6.28), SW, Inches(1.22), "10161F")
    text(s, Inches(0.62), Inches(0.42), Inches(6), Inches(0.32), "对外介绍  ·  售前材料", 14, True, MINT, anchor="middle", margin=0)
    text(s, Inches(0.58), Inches(0.92), Inches(8), Inches(1.15), "补阙", 54, True, WHITE, anchor="middle", margin=0)
    text(s, Inches(0.62), Inches(2.10), Inches(10), Inches(0.50), "漏洞全生命周期管理平台", 28, True, "E6EDF5", anchor="middle", margin=0)
    text(
        s,
        Inches(0.62),
        Inches(2.72),
        Inches(10.6),
        Inches(0.85),
        "把分散在扫描工具和线下表格里的漏洞，收成一本可清洗、可分析、可处置的账。\n安全、开发、运维在同一平台上各做各的事。",
        18,
        False,
        "8B9BB0",
        anchor="top",
        margin=0,
    )
    pills = ["多源汇聚", "标准入库", "闭环处置", "监管可关联"]
    x = 0.62
    for name in pills:
        rect(s, Inches(x), Inches(4.05), Inches(1.85), Inches(0.46), "14303A")
        text(s, Inches(x), Inches(4.05), Inches(1.85), Inches(0.46), name, 14, True, MINT, align="center", margin=0)
        x += 2.05
    steps = [("01", "发现"), ("02", "清洗"), ("03", "数据中心"), ("04", "分析"), ("05", "管理")]
    x = 0.72
    gap = 0.16
    card_w = 2.28
    for num, name in steps:
        rect(s, Inches(x), Inches(6.52), Inches(card_w), Inches(0.74), "16303A")
        rect(s, Inches(x), Inches(6.52), Inches(0.08), Inches(0.74), MINT)
        text(s, Inches(x + 0.14), Inches(6.56), Inches(0.58), Inches(0.64), num, 16, True, MINT, align="center", margin=0)
        text(s, Inches(x + 0.74), Inches(6.56), Inches(1.40), Inches(0.64), name, 16, True, WHITE, anchor="middle", margin=0)
        x += card_w + gap


def pains(prs):
    s = blank(prs)
    chrome(s, "同一本账，才能管住漏洞", 2)
    rect(s, Inches(0.28), Inches(0.78), Inches(12.77), Inches(0.62), NAVY)
    chips = [
        ("01", "看全", "多类工具结果进同一本账"),
        ("02", "判准", "清洗、去重后再进入处置"),
        ("03", "办结", "工单把修复和验证留在系统里"),
    ]
    x = 0.42
    for num, title, desc in chips:
        text(s, Inches(x), Inches(0.80), Inches(0.48), Inches(0.58), num, 16, True, MINT, align="center", margin=0)
        text(s, Inches(x + 0.48), Inches(0.82), Inches(1.15), Inches(0.28), title, 15, True, WHITE, margin=0)
        text(s, Inches(x + 1.55), Inches(0.82), Inches(2.35), Inches(0.52), desc, 12, False, "C9EDE8", anchor="middle", margin=0)
        x += 4.15

    rect(s, Inches(0.28), Inches(1.54), Inches(12.77), Inches(2.72), PANEL)
    rect(s, Inches(0.28), Inches(1.54), Inches(12.77), Inches(0.42), TEAL)
    text(s, Inches(0.42), Inches(1.54), Inches(4.2), Inches(0.42), "01    现在常见的断点", 16, True, WHITE, margin=0.02)
    places = [(0.46, 2.12), (0.46, 3.18), (6.78, 2.12), (6.78, 3.18)]
    copy = [
        ("数据源分散", "SAST、SCA、IAST、渗透、Web 扫描、基础设施，各自出结果"),
        ("渠道割裂", "Excel、邮件和即时消息里的漏洞，事后难以追溯"),
        ("岗位各管一段", "应用安全、供应链、渗透、运维不在同一套流程里协同"),
        ("闭环接不上", "发现之后的分派、修复、验证缺少统一跟踪"),
    ]
    for (x, y), (title, desc) in zip(places, copy):
        rect(s, Inches(x), Inches(y), Inches(5.85), Inches(0.90), WHITE)
        rect(s, Inches(x), Inches(y), Inches(0.07), Inches(0.90), TEAL)
        text(s, Inches(x + 0.18), Inches(y + 0.06), Inches(5.5), Inches(0.36), title, 15, True, INK, anchor="middle", margin=0.02)
        text(s, Inches(x + 0.18), Inches(y + 0.42), Inches(5.5), Inches(0.40), desc, 13, False, BODY, anchor="top", margin=0.02)

    rect(s, Inches(0.28), Inches(4.40), Inches(6.28), Inches(2.82), PANEL)
    rect(s, Inches(0.28), Inches(4.40), Inches(6.28), Inches(0.42), NAVY)
    text(s, Inches(0.42), Inches(4.40), Inches(5.9), Inches(0.42), "02    要建成什么", 16, True, WHITE, margin=0.02)
    goals = [
        ("01", "平台化汇聚", "接入客户已经在用的检测工具"),
        ("02", "全周期管理", "从发现、研判、分派到修复验证"),
        ("03", "多角色共用", "安全、开发、运维各做各的事"),
    ]
    y = 4.96
    for num, title, desc in goals:
        rect(s, Inches(0.46), Inches(y), Inches(5.92), Inches(0.66), WHITE)
        rect(s, Inches(0.60), Inches(y + 0.14), Inches(0.38), Inches(0.38), TEAL)
        text(s, Inches(0.60), Inches(y + 0.14), Inches(0.38), Inches(0.38), num, 11, True, WHITE, align="center", margin=0)
        text(s, Inches(1.12), Inches(y + 0.04), Inches(1.85), Inches(0.58), title, 14, True, INK, anchor="middle", margin=0)
        text(s, Inches(3.05), Inches(y + 0.04), Inches(3.15), Inches(0.58), desc, 13, False, BODY, anchor="middle", margin=0)
        y += 0.72

    rect(s, Inches(6.72), Inches(4.40), Inches(6.33), Inches(2.82), PANEL)
    rect(s, Inches(6.72), Inches(4.40), Inches(6.33), Inches(0.42), CYAN)
    text(s, Inches(6.86), Inches(4.40), Inches(6.0), Inches(0.42), "03    平台站在哪", 16, True, WHITE, margin=0.02)
    stands = [
        ("汇聚结果", "扫描器继续做检测，平台承接检测结果"),
        ("形成主数据", "清洗之后的记录才写入统一漏洞库"),
        ("人确认后写入", "AI 负责解读和提取，入库前由人核对"),
    ]
    y = 4.96
    for title, desc in stands:
        rect(s, Inches(6.90), Inches(y), Inches(5.97), Inches(0.66), WHITE)
        rect(s, Inches(6.90), Inches(y), Inches(0.07), Inches(0.66), CYAN)
        text(s, Inches(7.12), Inches(y + 0.04), Inches(1.85), Inches(0.58), title, 14, True, INK, anchor="middle", margin=0)
        text(s, Inches(8.95), Inches(y + 0.04), Inches(3.75), Inches(0.58), desc, 13, False, BODY, anchor="middle", margin=0)
        y += 0.72


def pipeline(prs):
    s = blank(prs)
    chrome(s, "五段链路，各管一件事", 3)
    text(
        s,
        Inches(0.36),
        Inches(0.72),
        Inches(12.6),
        Inches(0.36),
        "按发现、清洗、数据中心、分析、管理组织能力。分析和管理只使用已经入库的记录。",
        14,
        False,
        BODY,
        anchor="middle",
        margin=0,
    )
    cols = [
        (TEAL, "01", "发现", "接进原始结果", ["扫描任务与工具实例", "手工录入与 Excel", "Open API 批量写入", "Webhook 与文件导入"]),
        (CYAN, "02", "清洗", "变成同一套字段", ["字段映射到平台", "枚举与格式整理", "按工具实例绑定规则", "不合规记录不进库"]),
        (NAVY, "03", "数据中心", "沉淀权威主数据", ["清洗后的记录入库", "幂等写入，不重复建档", "跳过规则留痕", "列表可筛选、可检索"]),
        (TEAL, "04", "分析", "形成研判视图", ["态势、画像、扫描对比", "基线与白名单", "监管台账", "报告生成与下载"]),
        (CYAN, "05", "管理", "把整改办完", ["自定义处置流程", "一张工单对应多条漏洞", "待办、审批、转派", "站内信通知相关人"]),
    ]
    x = 0.28
    w = 2.46
    for color, num, title, sub, items in cols:
        rect(s, Inches(x), Inches(1.20), Inches(w), Inches(5.05), PANEL)
        rect(s, Inches(x), Inches(1.20), Inches(w), Inches(1.28), color)
        text(s, Inches(x + 0.12), Inches(1.28), Inches(w - 0.2), Inches(0.36), num, 14, True, MINT, margin=0)
        text(s, Inches(x + 0.12), Inches(1.60), Inches(w - 0.2), Inches(0.40), title, 20, True, WHITE, margin=0)
        text(s, Inches(x + 0.12), Inches(2.02), Inches(w - 0.2), Inches(0.32), sub, 12, False, "E5F7F4", margin=0)
        y = 2.64
        for item in items:
            rect(s, Inches(x + 0.12), Inches(y), Inches(w - 0.24), Inches(0.78), WHITE)
            rect(s, Inches(x + 0.12), Inches(y), Inches(0.06), Inches(0.78), color)
            text(s, Inches(x + 0.26), Inches(y), Inches(w - 0.42), Inches(0.78), item, 13, False, INK, anchor="middle", margin=0.04)
            y += 0.86
        x += w + 0.10
    rect(s, Inches(0.28), Inches(6.40), Inches(12.77), Inches(0.82), NAVY)
    text(s, Inches(0.46), Inches(6.40), Inches(1.3), Inches(0.82), "边界", 14, True, MINT, anchor="middle", margin=0)
    text(
        s,
        Inches(1.7),
        Inches(6.40),
        Inches(11.1),
        Inches(0.82),
        "发现负责接入，清洗负责标准化。未清洗的原始结果不直接进入分析和管理。",
        15,
        False,
        WHITE,
        anchor="middle",
        margin=0,
    )


def discover(prs):
    s = blank(prs)
    chrome(s, "接已有工具，洗成标准字段", 4)
    rect(s, Inches(0.28), Inches(0.76), Inches(12.77), Inches(0.48), NAVY)
    text(
        s,
        Inches(0.46),
        Inches(0.76),
        Inches(12.4),
        Inches(0.48),
        "扫描器继续负责检测。平台负责把结果接进来、映射成统一字段，并在任务结束后给出门禁结论。",
        14,
        False,
        "D7F3EE",
        anchor="middle",
        margin=0.02,
    )
    types = [
        ("SAST", "静态代码"),
        ("SCA", "开源组件"),
        ("IAST", "运行时"),
        ("MAST", "移动应用"),
        ("DAST", "Web 黑盒"),
        ("渗透测试", "人工发现"),
        ("基础设施", "主机与网络"),
        ("自定义", "按需扩展"),
    ]
    x = 0.28
    for i, (name, desc) in enumerate(types):
        color = TEAL if i % 2 == 0 else CYAN
        rect(s, Inches(x), Inches(1.40), Inches(1.52), Inches(1.18), WHITE)
        rect(s, Inches(x), Inches(1.40), Inches(1.52), Inches(0.08), color)
        text(s, Inches(x), Inches(1.50), Inches(1.52), Inches(0.52), name, 14, True, INK, align="center", margin=0)
        text(s, Inches(x), Inches(2.00), Inches(1.52), Inches(0.42), desc, 12, False, BODY, align="center", margin=0)
        x += 1.62

    rect(s, Inches(0.28), Inches(2.74), Inches(7.55), Inches(4.46), PANEL)
    rect(s, Inches(0.28), Inches(2.74), Inches(7.55), Inches(0.44), TEAL)
    text(s, Inches(0.42), Inches(2.74), Inches(7.2), Inches(0.44), "01    怎么接进来", 16, True, WHITE, margin=0.02)
    ways = [
        ("API 拉取", "按工具实例定时或手动同步结果"),
        ("Webhook", "工具侧推送，平台接收后进入清洗"),
        ("文件 / SARIF", "导入扫描报告，映射后入库"),
        ("手工 / Excel", "渗透和线下发现补进同一本账"),
        ("Open API", "批量写入，便于流水线回传结果"),
    ]
    y = 3.32
    for title, desc in ways:
        rect(s, Inches(0.46), Inches(y), Inches(7.19), Inches(0.70), WHITE)
        rect(s, Inches(0.46), Inches(y), Inches(0.07), Inches(0.70), TEAL)
        text(s, Inches(0.68), Inches(y), Inches(2.15), Inches(0.70), title, 14, True, INK, anchor="middle", margin=0)
        text(s, Inches(2.85), Inches(y), Inches(4.6), Inches(0.70), desc, 13, False, BODY, anchor="middle", margin=0)
        y += 0.74

    rect(s, Inches(8.00), Inches(2.74), Inches(5.05), Inches(4.46), PANEL)
    rect(s, Inches(8.00), Inches(2.74), Inches(5.05), Inches(0.44), CYAN)
    text(s, Inches(8.14), Inches(2.74), Inches(4.75), Inches(0.44), "02    任务里能看到", 16, True, WHITE, margin=0.02)
    sees = [
        ("入库统计", "本次进来多少、跳过多少"),
        ("任务门禁", "结束后按策略判定通过或不通过"),
        ("扫描对比", "两次结果对照新增与仍在"),
        ("规则命中", "基线、白名单、监管通报"),
    ]
    y = 3.32
    for title, desc in sees:
        rect(s, Inches(8.16), Inches(y), Inches(4.73), Inches(0.68), WHITE)
        rect(s, Inches(8.16), Inches(y), Inches(0.07), Inches(0.68), CYAN)
        text(s, Inches(8.36), Inches(y), Inches(1.4), Inches(0.68), title, 13, True, INK, anchor="middle", margin=0)
        text(s, Inches(9.75), Inches(y), Inches(3.0), Inches(0.68), desc, 12, False, BODY, anchor="middle", margin=0)
        y += 0.74
    rect(s, Inches(8.16), Inches(6.28), Inches(4.73), Inches(0.76), WHITE)
    rect(s, Inches(8.16), Inches(6.28), Inches(0.07), Inches(0.76), CYAN)
    text(s, Inches(8.34), Inches(6.30), Inches(4.4), Inches(0.32), "预置适配", 13, True, INK, anchor="middle", margin=0)
    text(s, Inches(8.34), Inches(6.58), Inches(4.4), Inches(0.40), "SonarQube · Fortify · Checkmarx\nContrast · Trivy · SARIF", 11, False, BODY, anchor="top", margin=0)


def govern(prs):
    s = blank(prs)
    chrome(s, "进库之后，噪音和监管分开管", 5)
    cards = [
        (TEAL, "01", "去重与重开", "匹配字段和范围可以配置。\n已关闭的漏洞再次出现时，按规则重新打开。\n同一问题不会反复建档。"),
        (CYAN, "02", "自动关闭", "符合规则、且本次不再出现的问题自动收敛。\n减少办理人逐条点掉。\n关闭规则可以按单位调整。"),
        (NAVY, "03", "漏洞基线", "已评估、可接受的问题单独维护。\n从日常处置清单里分开。\n修复人不会被同一条反复打扰。"),
        (TEAL, "04", "漏洞白名单", "按规则加白，并记录命中。\n规则可以撤销。\n命中关系留在漏洞上，可以回看。"),
        (CYAN, "05", "监管台账", "通报独立成账，支持 Excel 导入导出。\n文中多条漏洞提取后，核对再入库。\n按 CVE、厂商编号、CNVD、CNNVD、组件和版本关联资产漏洞，也可手工关联。"),
        (NAVY, "06", "资产与画像", "项目、应用系统、系统模块三级管理。\n从资产进入该范围的漏洞画像。\n查看概览、趋势和仍然待处置的问题。"),
    ]
    positions = []
    for r in range(2):
        for c in range(3):
            positions.append((0.28 + c * 4.32, 0.78 + r * 3.20))
    for (x, y), (color, num, title, desc) in zip(positions, cards):
        rect(s, Inches(x), Inches(y), Inches(4.16), Inches(3.04), PANEL)
        rect(s, Inches(x), Inches(y), Inches(4.16), Inches(0.70), color)
        text(s, Inches(x + 0.16), Inches(y), Inches(0.7), Inches(0.70), num, 18, True, MINT, anchor="middle", margin=0)
        text(s, Inches(x + 0.85), Inches(y), Inches(3.1), Inches(0.70), title, 18, True, WHITE, anchor="middle", margin=0)
        text(s, Inches(x + 0.16), Inches(y + 0.86), Inches(3.84), Inches(2.00), desc, 14, False, INK, anchor="top", margin=0.02)


def workflow(prs):
    s = blank(prs)
    chrome(s, "整改按流程走，过程留得下", 6)
    rect(s, Inches(0.28), Inches(0.76), Inches(12.77), Inches(1.55), NAVY)
    text(s, Inches(0.48), Inches(0.88), Inches(3.2), Inches(0.40), "一张工单，多条漏洞", 20, True, WHITE, margin=0)
    text(
        s,
        Inches(0.48),
        Inches(1.32),
        Inches(8.4),
        Inches(0.78),
        "同一系统模块内，可以单条、勾选或按筛选发起整改。工单携带附件和流转记录。\n处置状态分为未处置、处置中、已结束。跨系统模块的漏洞不会被放进同一张工单。",
        14,
        False,
        "D5F3EE",
        anchor="top",
        margin=0,
    )
    text(s, Inches(9.3), Inches(0.95), Inches(3.4), Inches(1.15), "1  :  N", 32, True, MINT, align="center", margin=0)

    steps = [
        ("01", "配置流程", "设计阶段和流转边，发布后按工具或部门绑定"),
        ("02", "待办办理", "审批、驳回、转派都发生在工单上，并留下记录"),
        ("03", "消息通知", "站内信按事件提醒相关人，模板可配置"),
        ("04", "权限收口", "组织、角色、菜单和数据范围决定谁能看、谁能办"),
    ]
    x = 0.28
    for num, title, desc in steps:
        rect(s, Inches(x), Inches(2.50), Inches(3.10), Inches(2.55), PANEL)
        rect(s, Inches(x), Inches(2.50), Inches(3.10), Inches(0.10), MINT)
        rect(s, Inches(x + 0.18), Inches(2.76), Inches(0.48), Inches(0.48), TEAL)
        text(s, Inches(x + 0.18), Inches(2.76), Inches(0.48), Inches(0.48), num, 12, True, WHITE, align="center", margin=0)
        text(s, Inches(x + 0.76), Inches(2.76), Inches(2.15), Inches(0.48), title, 16, True, INK, anchor="middle", margin=0)
        text(s, Inches(x + 0.18), Inches(3.40), Inches(2.74), Inches(1.40), desc, 14, False, BODY, anchor="top", margin=0)
        x += 3.26

    roles = [
        (TEAL, "安全", "研判、分派、复核"),
        (CYAN, "开发", "接收待办、提交修复"),
        (NAVY, "运维", "处理基础设施类漏洞"),
        (TEAL, "负责人", "看进度和风险概览"),
        (CYAN, "审计", "回看操作日志"),
    ]
    x = 0.28
    for color, title, desc in roles:
        rect(s, Inches(x), Inches(5.24), Inches(2.46), Inches(1.96), WHITE)
        rect(s, Inches(x), Inches(5.24), Inches(2.46), Inches(0.08), color)
        text(s, Inches(x + 0.12), Inches(5.46), Inches(2.22), Inches(0.55), title, 18, True, INK, align="center", margin=0)
        text(s, Inches(x + 0.12), Inches(6.05), Inches(2.22), Inches(0.85), desc, 13, False, BODY, align="center", margin=0)
        x += 2.62


def insight(prs):
    s = blank(prs)
    chrome(s, "负责人看态势，办理人看待办", 7)
    blocks = [
        (TEAL, "01", "漏洞态势", "在数据范围内看风险概览、应用排名、存量趋势和高危名称。\n点指标可以下钻到列表。\n态势页本身不铺开每一条漏洞。"),
        (CYAN, "02", "漏洞画像", "从项目、应用系统或系统模块进入。看该范围的概览、趋势和仍然待处置的问题，方便对到具体资产。"),
        (NAVY, "03", "报告中心", "漏洞、扫描任务、监管台账可以生成报告并下载，用于对内同步和对外留档。"),
    ]
    x = 0.28
    for color, num, title, desc in blocks:
        rect(s, Inches(x), Inches(0.78), Inches(4.16), Inches(3.15), PANEL)
        rect(s, Inches(x), Inches(0.78), Inches(4.16), Inches(0.64), color)
        text(s, Inches(x + 0.16), Inches(0.78), Inches(0.6), Inches(0.64), num, 16, True, MINT, anchor="middle", margin=0)
        text(s, Inches(x + 0.75), Inches(0.78), Inches(3.2), Inches(0.64), title, 18, True, WHITE, anchor="middle", margin=0)
        text(s, Inches(x + 0.18), Inches(1.58), Inches(3.80), Inches(2.15), desc, 14, False, INK, anchor="top", margin=0)
        x += 4.32

    rect(s, Inches(0.28), Inches(4.10), Inches(8.20), Inches(3.10), PANEL)
    rect(s, Inches(0.28), Inches(4.10), Inches(8.20), Inches(0.50), TEAL)
    text(s, Inches(0.44), Inches(4.10), Inches(7.8), Inches(0.50), "04    AI 辅助研判，写入前由人确认", 16, True, WHITE, margin=0.02)
    ai_rows = [
        ("接口", "按 OpenAI 兼容方式配置大模型或网关"),
        ("解读", "按漏洞给出说明，帮助办理人理解问题"),
        ("提取", "从监管通报中列出多条漏洞，核对后再入库"),
        ("开关", "未配置或未开启时，入口不出现"),
    ]
    y = 4.74
    for title, desc in ai_rows:
        rect(s, Inches(0.46), Inches(y), Inches(1.35), Inches(0.52), TEAL)
        text(s, Inches(0.46), Inches(y), Inches(1.35), Inches(0.52), title, 13, True, WHITE, align="center", margin=0)
        text(s, Inches(1.95), Inches(y), Inches(6.2), Inches(0.52), desc, 14, False, INK, anchor="middle", margin=0)
        y += 0.58

    rect(s, Inches(8.64), Inches(4.10), Inches(4.41), Inches(3.10), NAVY)
    text(s, Inches(8.82), Inches(4.24), Inches(4.05), Inches(0.40), "可以按单位改的", 16, True, MINT, margin=0)
    configs = ["漏洞类型与工具映射", "去重与自动关闭规则", "监管关联字段", "列表展示字段", "密码与会话策略", "操作审计日志"]
    y = 4.74
    for item in configs:
        text(s, Inches(8.82), Inches(y), Inches(0.36), Inches(0.36), "·", 16, True, MINT, margin=0)
        text(s, Inches(9.15), Inches(y), Inches(3.7), Inches(0.36), item, 14, False, WHITE, anchor="middle", margin=0)
        y += 0.38


def start(prs):
    s = blank(prs)
    chrome(s, "从一套资产、一条工具开始", 8)
    phases = [
        (TEAL, "第一阶段", "把家底建起来", ["建立组织与人员", "分配角色和数据范围", "录入项目、应用系统、系统模块"]),
        (CYAN, "第二阶段", "接上一条工具", ["登记一个工具实例", "配好字段清洗映射", "跑通一次扫描并看到入库结果"]),
        (NAVY, "第三阶段", "办完一张工单", ["发布一套处置流程", "从漏洞发起整改", "在待办里流转到关闭"]),
    ]
    x = 0.28
    for color, phase, title, items in phases:
        rect(s, Inches(x), Inches(0.78), Inches(4.16), Inches(3.85), PANEL)
        rect(s, Inches(x), Inches(0.78), Inches(4.16), Inches(0.92), color)
        text(s, Inches(x + 0.18), Inches(0.82), Inches(3.8), Inches(0.36), phase, 13, False, "D7F4EF", margin=0)
        text(s, Inches(x + 0.18), Inches(1.16), Inches(3.8), Inches(0.44), title, 20, True, WHITE, margin=0)
        y = 1.88
        n = 1
        for item in items:
            rect(s, Inches(x + 0.16), Inches(y), Inches(3.84), Inches(0.78), WHITE)
            rect(s, Inches(x + 0.16), Inches(y), Inches(0.07), Inches(0.78), color)
            text(s, Inches(x + 0.36), Inches(y), Inches(0.46), Inches(0.78), f"0{n}", 14, True, color, anchor="middle", margin=0)
            text(s, Inches(x + 0.82), Inches(y), Inches(3.0), Inches(0.78), item, 15, False, INK, anchor="middle", margin=0)
            y += 0.86
            n += 1
        x += 4.32

    values = [
        ("一本账", "多源结果和线下发现进同一漏洞库"),
        ("少重复", "去重、基线、白名单把噪音分开"),
        ("留得下", "工单、流转和操作日志可以回看"),
        ("对得上", "监管通报能关联到资产上的漏洞"),
    ]
    x = 0.28
    for title, desc in values:
        rect(s, Inches(x), Inches(4.80), Inches(3.10), Inches(1.28), WHITE)
        rect(s, Inches(x), Inches(4.80), Inches(3.10), Inches(0.08), MINT)
        text(s, Inches(x + 0.12), Inches(4.92), Inches(2.86), Inches(0.42), title, 16, True, TEAL, margin=0)
        text(s, Inches(x + 0.12), Inches(5.34), Inches(2.86), Inches(0.60), desc, 12, False, BODY, margin=0)
        x += 3.26

    rect(s, Inches(0.28), Inches(6.24), Inches(12.77), Inches(0.98), NAVY)
    text(s, Inches(0.46), Inches(6.28), Inches(8.6), Inches(0.42), "私有化部署    Docker 安装包，或 JDK 17 + PostgreSQL 16", 14, True, WHITE, anchor="middle", margin=0)
    text(s, Inches(0.46), Inches(6.68), Inches(8.6), Inches(0.42), "联系    buquesec@163.com     微信  ChinaSafe_Forever", 13, False, "C9EDE8", anchor="middle", margin=0)
    text(s, Inches(9.4), Inches(6.24), Inches(3.4), Inches(0.98), "补阙", 22, True, MINT, align="right", anchor="middle", margin=0.08)


if __name__ == "__main__":
    build()
