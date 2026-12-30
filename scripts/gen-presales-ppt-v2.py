# -*- coding: utf-8 -*-
"""补阙售前 PPT：总分结构，分述页配当前产品截图。"""
from pathlib import Path

from PIL import Image as PILImage
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

ROOT = Path(r"D:\work\vuln-management-system")
IMG = ROOT / "docs" / "user-guide" / "images"
OUT = ROOT / "docs" / "补阙-对外宣传-售前材料.pptx"

SW, SH = Inches(13.333333), Inches(7.5)
FONT = "微软雅黑"
ICON = "Segoe MDL2 Assets"
NAVY, TEAL, MINT = "0E1A24", "14B8A6", "2DD4BF"
INK, BODY, WHITE = "F4F7F8", "C5D0D6", "FFFFFF"
PAGE, CARD = "0B1218", "13262E"
TOTAL = 20


def C(h):
    return RGBColor.from_string(h)


def _run(p, text, size, bold, color, align, face=FONT):
    p.alignment = {"left": PP_ALIGN.LEFT, "center": PP_ALIGN.CENTER, "right": PP_ALIGN.RIGHT}[align]
    run = p.add_run()
    run.text = text
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = C(color)
    run.font.name = face
    rpr = run._r.get_or_add_rPr()
    for tag in ("a:latin", "a:ea", "a:cs"):
        el = rpr.find(qn(tag))
        if el is None:
            el = rpr.makeelement(qn(tag), {})
            rpr.append(el)
        el.set("typeface", face)


def rect(slide, l, t, w, h, fill):
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, l, t, w, h)
    sh.fill.solid()
    sh.fill.fore_color.rgb = C(fill)
    sh.line.fill.background()
    sh.shadow.inherit = False
    return sh


def glyph(slide, l, t, char, size=16):
    oval = slide.shapes.add_shape(MSO_SHAPE.OVAL, l, t, Inches(0.46), Inches(0.46))
    oval.fill.solid()
    oval.fill.fore_color.rgb = C("0F3D3A")
    oval.line.color.rgb = C(MINT)
    oval.line.width = Pt(1.25)
    oval.shadow.inherit = False
    text(slide, l, t, Inches(0.46), Inches(0.46), char, size, False, MINT, align="center", anchor="middle", face=ICON)


def text(slide, l, t, w, h, content, size, bold, color, align="left", anchor="top", face=FONT):
    box = slide.shapes.add_textbox(l, t, w, h)
    tf = box.text_frame
    tf.word_wrap = True
    tf.auto_size = None
    tf.margin_left = Inches(0.02)
    tf.margin_right = Inches(0.02)
    tf.margin_top = Emu(20000)
    tf.margin_bottom = Emu(20000)
    body = tf._txBody.find(qn("a:bodyPr"))
    body.set("anchor", {"top": "t", "middle": "ctr", "bottom": "b"}[anchor])
    for i, line in enumerate(content.split("\n")):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_before = Pt(0)
        p.space_after = Pt(2)
        _run(p, line, size, bold, color, align, face)
    return box


def blank(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    rect(s, 0, 0, SW, SH, PAGE)
    return s


def chrome(s, icon, title, page, intro):
    rect(s, 0, 0, SW, Inches(0.72), NAVY)
    rect(s, 0, Inches(0.72), SW, Inches(0.045), MINT)
    glyph(s, Inches(0.32), Inches(0.13), icon, size=15)
    text(s, Inches(0.92), Inches(0.1), Inches(9.4), Inches(0.52), title, 24, True, WHITE, anchor="middle")
    text(s, Inches(10.5), Inches(0.12), Inches(2.45), Inches(0.48), f"{page:02d}  /  {TOTAL:02d}", 13, True, MINT, align="right", anchor="middle")
    rect(s, Inches(0.32), Inches(0.92), Inches(12.7), Inches(0.62), CARD)
    rect(s, Inches(0.32), Inches(0.92), Inches(0.08), Inches(0.62), MINT)
    text(s, Inches(0.56), Inches(0.92), Inches(12.3), Inches(0.62), intro, 15, False, BODY, anchor="middle")


def fit_picture(slide, path, l, t, w, h):
    im = PILImage.open(path)
    iw, ih = im.size
    ratio = iw / ih
    box = w / h
    if ratio > box:
        dw, dh = w, int(w / ratio)
    else:
        dh, dw = h, int(h * ratio)
    return slide.shapes.add_picture(str(path), l + (w - dw) // 2, t + (h - dh) // 2, dw, dh)


def shot_card(slide, name, l, t, w, h):
    path = IMG / name
    rect(slide, l, t, w, Inches(0.08), MINT)
    rect(slide, l, t + Inches(0.08), w, h - Inches(0.08), "101820")
    frame = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, l, t, w, h)
    frame.fill.background()
    frame.line.color.rgb = C("1F6F68")
    frame.line.width = Pt(1.25)
    frame.shadow.inherit = False
    pad_x = Inches(0.1)
    pad_y = Inches(0.16)
    if path.exists():
        fit_picture(slide, path, l + pad_x, t + pad_y, w - pad_x * 2, h - pad_y - Inches(0.1))


def feature(prs, page, icon, title, intro, lines, image, sequence=False):
    s = blank(prs)
    chrome(s, icon, title, page, intro)
    y = 1.72
    for i, (mark, head, body) in enumerate(lines):
        rect(s, Inches(0.32), Inches(y), Inches(4.75), Inches(1.68), CARD)
        glyph(s, Inches(0.5), Inches(y + 0.22), mark)
        if sequence:
            text(s, Inches(1.12), Inches(y + 0.18), Inches(0.48), Inches(0.4), f"{i + 1:02d}", 16, True, MINT, anchor="middle")
            text(s, Inches(1.62), Inches(y + 0.18), Inches(3.25), Inches(0.4), head, 18, True, WHITE, anchor="middle")
        else:
            text(s, Inches(1.16), Inches(y + 0.18), Inches(3.7), Inches(0.4), head, 18, True, WHITE, anchor="middle")
        text(s, Inches(0.5), Inches(y + 0.78), Inches(4.35), Inches(0.7), body, 14, False, BODY)
        y += 1.82
    shot_card(s, image, Inches(5.25), Inches(1.72), Inches(7.75), Inches(5.4))
    return s


def pair(prs, page, icon, title, intro, left, right):
    s = blank(prs)
    chrome(s, icon, title, page, intro)
    rect(s, Inches(0.32), Inches(1.72), Inches(6.3), Inches(0.62), CARD)
    glyph(s, Inches(0.44), Inches(1.8), left[2], size=14)
    text(s, Inches(1.02), Inches(1.72), Inches(5.4), Inches(0.62), left[0], 14, False, WHITE, anchor="middle")
    rect(s, Inches(6.78), Inches(1.72), Inches(6.22), Inches(0.62), CARD)
    glyph(s, Inches(6.9), Inches(1.8), right[2], size=14)
    text(s, Inches(7.48), Inches(1.72), Inches(5.35), Inches(0.62), right[0], 14, False, WHITE, anchor="middle")
    shot_card(s, left[1], Inches(0.32), Inches(2.48), Inches(6.3), Inches(4.64))
    shot_card(s, right[1], Inches(6.78), Inches(2.48), Inches(6.22), Inches(4.64))
    return s


def cover(prs):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    rect(s, 0, 0, SW, SH, "0B1016")
    rect(s, 0, 0, Inches(0.14), SH, MINT)
    rect(s, Inches(8.55), Inches(0.7), Inches(4.2), Inches(5.55), CARD)
    rect(s, Inches(8.55), Inches(0.7), Inches(4.2), Inches(0.08), MINT)
    text(s, Inches(0.7), Inches(0.55), Inches(6), Inches(0.34), "对外介绍   ·   售前材料", 15, True, MINT)
    text(s, Inches(0.62), Inches(1.35), Inches(7.4), Inches(1.2), "补阙", 66, True, WHITE)
    rect(s, Inches(0.72), Inches(2.7), Inches(1.35), Inches(0.06), MINT)
    text(s, Inches(0.7), Inches(3.0), Inches(7.3), Inches(0.7), "你的漏洞治理补位官", 30, True, WHITE)
    text(s, Inches(0.7), Inches(3.75), Inches(7.3), Inches(0.85), "漏洞不烂尾，\n处置有交代。", 26, False, "D7EDE8")
    text(s, Inches(0.7), Inches(5.0), Inches(7.2), Inches(0.9), "扫描、录入和监管通报进同一本账。\n按优先级处置，用工单办完。", 16, False, "8B9BB0")
    side = [
        ("\uE898", "多源汇聚", "扫描、表格、通报"),
        ("\uE895", "标准入库", "洗成同一套字段"),
        ("\uE73E", "闭环处置", "工单跟到关闭"),
        ("\uE721", "监管可关联", "台账对上资产漏洞"),
    ]
    y = 1.05
    for icon, name, desc in side:
        glyph(s, Inches(8.85), Inches(y), icon)
        text(s, Inches(9.5), Inches(y - 0.02), Inches(2.9), Inches(0.32), name, 18, True, WHITE)
        text(s, Inches(9.5), Inches(y + 0.32), Inches(2.9), Inches(0.3), desc, 13, False, BODY)
        y += 1.22
    rect(s, 0, Inches(6.7), SW, Inches(0.8), "10161F")
    text(s, Inches(0.7), Inches(6.7), Inches(8), Inches(0.8), "补阙漏洞管理系统     0.1.4", 16, True, "D7EDE8", anchor="middle")


def pains(prs):
    s = blank(prs)
    chrome(s, "\uE7BA", "发现了，不等于管住了", 2, "漏洞往往发现了，却对不齐、排不了序，也没有人跟到关闭。")
    items = [
        ("\uE721", "01", "看全", "扫描、表格、通报各有一份结果，对不齐同一条漏洞。"),
        ("\uE71C", "02", "判准", "重复发现、误报和已接受风险混在待办里，分不清先办哪条。"),
        ("\uE73E", "03", "办结", "分派、修复、验证散在邮件和群里，关闭没有记录。"),
        ("\uE7BA", "04", "不烂尾", "快到期的例外、监管时限和复扫结果接不上。"),
    ]
    positions = [(0.4, 1.8), (6.85, 1.8), (0.4, 4.45), (6.85, 4.45)]
    for (x, y), (icon, num, title, desc) in zip(positions, items):
        rect(s, Inches(x), Inches(y), Inches(6.05), Inches(2.2), CARD)
        glyph(s, Inches(x + 0.28), Inches(y + 0.32), icon)
        text(s, Inches(x + 0.9), Inches(y + 0.28), Inches(1.0), Inches(0.5), num, 16, True, MINT, anchor="middle")
        text(s, Inches(x + 1.85), Inches(y + 0.28), Inches(3.8), Inches(0.5), title, 24, True, WHITE, anchor="middle")
        text(s, Inches(x + 0.32), Inches(y + 1.2), Inches(5.4), Inches(0.95), desc, 16, False, BODY)


def pipeline(prs):
    s = blank(prs)
    chrome(s, "\uE895", "先归集，再处置，每一条都有下文", 3, "工具负责发现。补阙负责入账、排序，再把处置跟到关闭。")
    steps = [
        ("01", "发现", "代码扫描、组件清单、手工和通报"),
        ("02", "清洗", "映射成同一套字段后再入库"),
        ("03", "归集", "按项目、系统、模块和仓库入账"),
        ("04", "分析", "优先级、基线、白名单、监管"),
        ("05", "处置", "工单办完，到期有提醒"),
    ]
    margin, gap = 0.4, 0.14
    card_w = (13.333333 - margin * 2 - gap * (len(steps) - 1)) / len(steps)
    top, height = 1.82, 3.45
    for i, (num, title, desc) in enumerate(steps):
        x = margin + i * (card_w + gap)
        rect(s, Inches(x), Inches(top), Inches(card_w), Inches(height), CARD)
        rect(s, Inches(x), Inches(top), Inches(card_w), Inches(0.07), MINT)
        text(s, Inches(x + 0.16), Inches(top + 0.28), Inches(card_w - 0.32), Inches(0.32), num, 14, True, MINT)
        text(s, Inches(x + 0.16), Inches(top + 0.68), Inches(card_w - 0.32), Inches(0.55), title, 26, True, WHITE)
        text(s, Inches(x + 0.16), Inches(top + 1.5), Inches(card_w - 0.32), Inches(1.6), desc, 15, False, BODY)
    rect(s, Inches(0.4), Inches(5.55), Inches(12.53), Inches(0.82), CARD)
    text(s, Inches(0.64), Inches(5.55), Inches(12.05), Inches(0.82), "按这个顺序走。未清洗的结果不进入归集，未入账的结果不进入分析和处置。", 16, False, BODY, anchor="middle")


def catalog(prs):
    s = blank(prs)
    chrome(s, "\uE8C8", "后面四块，都落到页面上", 4, "先看总流程，再按进来、管住、办完、看见四块看具体功能。")
    rect(s, Inches(0.4), Inches(1.78), Inches(12.53), Inches(1.18), CARD)
    rect(s, Inches(0.4), Inches(1.78), Inches(0.08), Inches(1.18), MINT)
    text(s, Inches(0.7), Inches(1.9), Inches(8), Inches(0.32), "总流程", 14, True, MINT)
    text(s, Inches(8.5), Inches(1.9), Inches(4.15), Inches(0.32), "详见第 3 页", 14, True, MINT, align="right")
    text(s, Inches(0.7), Inches(2.28), Inches(11.9), Inches(0.48), "发现   →   清洗   →   归集   →   分析   →   处置", 20, True, WHITE, anchor="middle")
    blocks = [
        ("01", "怎么进来", "第 5–8 页", "代码扫描、组件清单、手工录入、监管通报"),
        ("02", "怎么管住", "第 9–13 页", "优先级、去重、基线、白名单、监管关联"),
        ("03", "怎么办完", "第 14–16 页", "工单、待办、到期提醒。AI 只出草稿"),
        ("04", "怎么看", "第 17–19 页", "态势、仓库、画像和报告"),
    ]
    margin, gap = 0.4, 0.18
    card_w = (13.333333 - margin * 2 - gap * 3) / 4
    top, height = 3.2, 3.15
    for i, (num, title, pages, desc) in enumerate(blocks):
        x = margin + i * (card_w + gap)
        rect(s, Inches(x), Inches(top), Inches(card_w), Inches(height), CARD)
        rect(s, Inches(x), Inches(top), Inches(card_w), Inches(0.07), MINT)
        text(s, Inches(x + 0.18), Inches(top + 0.28), Inches(card_w - 0.36), Inches(0.32), num, 14, True, MINT)
        text(s, Inches(x + 0.18), Inches(top + 0.68), Inches(card_w - 0.36), Inches(0.5), title, 24, True, WHITE)
        text(s, Inches(x + 0.18), Inches(top + 1.28), Inches(card_w - 0.36), Inches(0.36), pages, 14, True, MINT)
        text(s, Inches(x + 0.18), Inches(top + 1.8), Inches(card_w - 0.36), Inches(1.1), desc, 15, False, BODY)


def ending(prs):
    s = blank(prs)
    chrome(s, "\uE898", "私有化部署，打开就能用", 20, "安装包用 Docker 启动，浏览器打开即可。不必先单独安装 JDK。")
    text(s, Inches(0.6), Inches(1.72), Inches(12), Inches(0.55), "补阙，你的漏洞治理补位官。", 28, True, WHITE)
    text(s, Inches(0.6), Inches(2.32), Inches(12), Inches(0.48), "漏洞不烂尾，处置有交代。", 22, False, MINT)
    rows = [
        ("\uE898", "安装", "下载安装包，用 Docker 启动。浏览器打开 http://127.0.0.1:8080"),
        ("\uE8B7", "数据", "全新安装只有账号和配置，没有示例业务数据"),
        ("\uE715", "联系", "buquesec@163.com     微信  ChinaSafe_Forever"),
    ]
    y = 3.05
    for icon, title, desc in rows:
        rect(s, Inches(0.6), Inches(y), Inches(12.1), Inches(0.85), CARD)
        glyph(s, Inches(0.82), Inches(y + 0.18), icon)
        text(s, Inches(1.5), Inches(y), Inches(1.4), Inches(0.85), title, 18, True, WHITE, anchor="middle")
        text(s, Inches(3.0), Inches(y), Inches(9.3), Inches(0.85), desc, 16, False, BODY, anchor="middle")
        y += 1.0


def build():
    prs = Presentation()
    prs.slide_width = SW
    prs.slide_height = SH
    prs.core_properties.title = "补阙 · 对外宣传（售前材料）"
    prs.core_properties.author = "补阙"
    cover(prs)
    pains(prs)
    pipeline(prs)
    catalog(prs)
    feature(prs, 5, "\uE8B7", "代码扫描，仓库跟着模块走",
            "选中应用或模块后，已维护的仓库会带出来。执行后按 SAST 入库。", [
        ("\uE8B7", "关联仓库", "模块上的仓库排在前面，也可改用所属系统的仓库。"),
        ("\uE70F", "只影响本次", "地址和分支可以改，不回写仓库台账。"),
        ("\uE768", "执行", "克隆代码，用内置 Scanner 扫描，结果按 SAST 入库。"),
    ], "05e-scan-sync.png", sequence=True)
    feature(prs, 6, "\uE898", "组件漏洞，按模块版本入账",
            "不扫源码。上传物料清单后，按系统模块和模块版本拉取组件漏洞。", [
        ("\uE898", "上传清单", "CycloneDX 的 JSON、XML，带具体版本的 pom.xml，或 SPDX JSON。"),
        ("\uE895", "先转换", "pom 和 SPDX 先转成 CycloneDX，再交给 Dependency-Track。"),
        ("\uE8B7", "项目对应", "项目名是「模块名称（模块编码）」，版本用模块版本。"),
    ], "05e2-scan-sbom.png", sequence=True)
    pair(prs, 7, "\uE8A5", "表格和通报，也进同一本账",
         "线下发现和监管公文不必另建一套表。核对之后，写进同一本漏洞账。",
         ("手工或 Excel 录入。来源类型填已启用的编码或名称。", "03b-vuln-entry.png", "\uE8A5"),
         ("通报先提取成草稿，核对后再入库，不会自动写入。", "04-regulatory.png", "\uE715"))
    pair(prs, 8, "\uE72E", "任务结束，能看到进了什么、过没过",
         "一次扫描结束，能同时看到入库数量和门禁结论，不用再到工具里对账。",
         ("列表看状态和门禁。详情里有入库统计和命中情况。", "05-scan-tasks.png", "\uE8C8"),
         ("门禁按已启用策略自动判定，发起任务时不用选手动策略。", "06-gate.png", "\uE72E"))
    pair(prs, 9, "\uE735", "列表上排优先级，详情里能看怎么算的",
         "先看到该先处理哪一条。点进详情，可以看每一项得分，也可以重算这一条。",
         ("操作收成一个菜单：录入、导入、批量处置、生成报告、计算优先级。", "03-vuln-list.png", "\uE8C8"),
         ("右上角是处置优先级。放上去可看得分，并可重算本条。", "03e-vuln-detail.png", "\uE735"))
    pair(prs, 10, "\uE71C", "重复的并成一条，消失的可以关掉",
         "同一条漏洞不要反复建档。扫描里不再出现的，也可以按规则关掉。",
         ("同一模块、同一版本，所选字段都相同，才视为同一条。", "10-vuln-config-dedup.png", "\uE71C"),
         ("本次不再出现的未关闭漏洞可自动关闭，再次发现会重开。", "10-vuln-config-autoclose.png", "\uE73E"))
    pair(prs, 11, "\uE7BA", "例外要有期限，到期还要有人接",
         "基线用来按专项治理。白名单可以到期，临近到期会重新进入待办。",
         ("进了基线的漏洞离开日常待办，扫描记录仍然保留。", "03c-baseline.png", "\uE8F1"),
         ("生效白名单可改到期时间。临近到期会加分，并回到待办。", "03d-whitelist.png", "\uE7BA"))
    feature(prs, 12, "\uE721", "监管条目，对得上资产漏洞",
            "监管台账不是另一张孤立的表。保存规则后，会按字段重新关联资产漏洞。", [
        ("\uE721", "比对字段", "CVE、厂商编号、CNVD、CNNVD，按编号相同来对。"),
        ("\uE7B8", "组件和版本", "影响组件、版本范围可以单独启用。两项都开时要同时满足。"),
        ("\uE74E", "保存即重匹配", "规则改完，已有台账会重新关联。"),
    ], "10-vuln-config-regulatory.png")
    feature(prs, 13, "\uE735", "先办哪一条，可以算，也可以改",
            "处置优先级按五个领域计分，分成 P0 到 P3。分数线和计算时间都可以改。", [
        ("\uE735", "等级", "按漏洞本身、暴露面、等保、监管和利用概率计分，分为 P0 到 P3。"),
        ("\uE7BA", "时间", "可设每天或每周的计算时间。手动重算不受这个时间限制。"),
        ("\uE898", "不能上网", "EPSS 和在野利用清单可以填网址，也可以上传文件。"),
    ], "10-vuln-config-vpt.png")
    feature(prs, 14, "\uE8C8", "一张工单，把多条漏洞办完",
            "处置不散在邮件里。一张工单带上多条漏洞，按已发布的流程走到关闭。", [
        ("\uE8C8", "一起办", "一张工单对应多条漏洞，子项可以分别给结论。"),
        ("\uE72E", "按流程走", "推进、审批、转派来自已发布的流程。"),
        ("\uE7BA", "不改在途", "新发布的流程只影响新工单，已经在办的仍走原版本。"),
    ], "02c-work-order-detail.png", sequence=True)
    pair(prs, 15, "\uE716", "该谁办，该谁被提醒，都在系统里",
         "待办看当前要办的工单。白名单快到期时，按配置提醒负责人和管理员。",
         ("我的待办、我参与的、我创建的。管理员可看全部进行中工单。", "02-todos.png", "\uE716"),
         ("白名单到期提醒可设提前天数、次数，以及通知负责人和管理员。", "10d-notify-events.png", "\uE7ED"))
    feature(prs, 16, "\uE8A5", "AI 只出草稿，写入要人确认",
            "解读和通报提取用来整理材料。没有人工确认，不会改漏洞正文或监管台账。", [
        ("\uE8A5", "解读", "接通后，漏洞详情才出现 AI 解读。"),
        ("\uE715", "提取", "监管通报可以抽出多条草稿，核对后再入库。"),
        ("\uE73E", "不自动改", "描述、修复建议和台账，都要人工确认后才写入。"),
    ], "09f-ai-config.png")
    feature(prs, 17, "\uE9D2", "态势只看汇总，点进去才是清单",
            "这一页不铺具体漏洞。点数字或柱形，再进入已经筛好的列表。", [
        ("\uE9D2", "六个指标", "待跟踪、高危未关闭、新增、监管未闭环、超期工单、门禁失败。"),
        ("\uE9D9", "四张图", "应用排行、存量进出、高危名称、高危趋势。"),
        ("\uE721", "下钻", "点数字或柱形进入列表。折线图只看趋势。"),
    ], "02a-posture.png")
    feature(prs, 18, "\uE8B7", "仓库跟资产走，发起任务时带出来",
            "Git 和 SVN 挂在应用系统或系统模块上。发起检测时按所选模块带出。", [
        ("\uE8B7", "集中维护", "管理员可查询全部 Git / SVN，并 Excel 导入。"),
        ("\uE716", "行内维护", "系统负责人和模块负责人维护自己的仓库。"),
        ("\uE71B", "任务选用", "选中模块后自动带出。改地址只影响这一次任务。"),
    ], "08e-repos.png")
    pair(prs, 19, "\uE9D2", "范围里看趋势，办完了能出报告",
         "画像看一个范围内的趋势和待处置。报告把漏洞、扫描和整改清单带走。",
         ("按项目、应用系统或模块看概览、趋势和待处置。", "08d-security-profile.png", "\uE9D2"),
         ("漏洞、扫描、监管报告和整改清单，在报告中心下载。", "07-reports.png", "\uE8A5"))
    ending(prs)
    prs.save(OUT)
    print(OUT)


if __name__ == "__main__":
    build()
