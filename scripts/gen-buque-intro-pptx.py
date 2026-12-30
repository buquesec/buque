# -*- coding: utf-8 -*-
"""补阙产品介绍 PPT v2：浅色企业风，要点 + 截图，更美观。"""
from __future__ import annotations

import struct
from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

REPO = Path(__file__).resolve().parents[1]
OUT = REPO / "docs" / "补阙-产品介绍.pptx"
IMG = REPO / "docs" / "user-guide" / "images"
ARCH = REPO / "docs" / "design" / "architecture" / "functional-architecture.png"

W, H = Inches(13.333), Inches(7.5)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
BG = RGBColor(0xF5, 0xF7, 0xFA)
CARD = RGBColor(0xFF, 0xFF, 0xFF)
BORDER = RGBColor(0xE4, 0xEA, 0xF2)
ACCENT = RGBColor(0x00, 0xB0, 0xF0)
ACCENT_DK = RGBColor(0x00, 0x7A, 0xA8)
TITLE = RGBColor(0x0F, 0x1F, 0x38)
TEXT = RGBColor(0x33, 0x41, 0x55)
MUTED = RGBColor(0x64, 0x74, 0x8B)
FONT = "微软雅黑"


def png_size(path: Path) -> tuple[int, int]:
    with path.open("rb") as f:
        f.read(8)
        f.read(4)
        kind = f.read(4)
        if kind != b"IHDR":
            raise ValueError(path)
        w, h = struct.unpack(">II", f.read(8))
        return w, h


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


def add_rect(slide, l, t, w, h, color, line=None):
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, l, t, w, h)
    fill_shape(sh, color)
    if line is not None:
        sh.line.color.rgb = line
        sh.line.width = Pt(1)
    return sh


def add_round(slide, l, t, w, h, color, radius=0.08):
    sh = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, l, t, w, h)
    fill_shape(sh, color)
    sh.adjustments[0] = radius
    return sh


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


def add_lines(slide, l, t, w, h, lines, size=14, color=TEXT, gap=8):
    box = slide.shapes.add_textbox(l, t, w, h)
    tf = box.text_frame
    tf.word_wrap = True
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.space_after = Pt(gap)
        run = p.add_run()
        run.text = line
        set_run_font(run, size, color, False)
    return box


def add_bullet_card(slide, l, t, w, h, title, body, accent=ACCENT):
    add_round(slide, l, t, w, h, CARD)
    add_rect(slide, l, t, Inches(0.06), h, accent)
    add_text(slide, l + Inches(0.24), t + Inches(0.18), w - Inches(0.4), Inches(0.36),
             title, 16, TITLE, True)
    add_text(slide, l + Inches(0.24), t + Inches(0.58), w - Inches(0.4), h - Inches(0.7),
             body, 13, MUTED)


def paint(slide):
    add_rect(slide, 0, 0, W, H, BG)
    add_rect(slide, 0, 0, W, Inches(0.06), ACCENT)
    add_rect(slide, 0, Inches(7.44), W, Inches(0.06), ACCENT)


def footer(slide, page, total):
    add_text(slide, Inches(0.4), Inches(7.14), Inches(8), Inches(0.26),
             "补阙  ·  漏洞管理平台", 11, MUTED)
    add_text(slide, Inches(11.3), Inches(7.14), Inches(1.6), Inches(0.26),
             f"{page} / {total}", 11, MUTED, align=PP_ALIGN.RIGHT)


def header(slide, title, subtitle=None):
    add_text(slide, Inches(0.45), Inches(0.2), Inches(12.4), Inches(0.5),
             title, 24, TITLE, True)
    if subtitle:
        add_text(slide, Inches(0.45), Inches(0.68), Inches(12.4), Inches(0.4),
                 subtitle, 13, MUTED)


def fit_pic(slide, path: Path, l, t, max_w, max_h, pad=0.08):
    pw, ph = png_size(path)
    ar = pw / ph
    box_ar = max_w / max_h
    if ar >= box_ar:
        w, h = max_w, max_w / ar
    else:
        h, w = max_h, max_h * ar
    # frame
    frame = add_rect(slide, l, t, w, h, WHITE, BORDER)
    frame.shadow.inherit = False
    pic = slide.shapes.add_picture(str(path), l, t, w, h)
    return pic


def feature_slide(prs, title, subtitle, bullets, image, page, total, image2=None):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    paint(s)
    header(s, title, subtitle)
    # left bullets card
    add_round(s, Inches(0.4), Inches(1.05), Inches(4.4), Inches(5.85), CARD)
    add_rect(s, Inches(0.4), Inches(1.05), Inches(0.06), Inches(5.85), ACCENT)
    add_lines(s, Inches(0.62), Inches(1.25), Inches(4.0), Inches(5.4),
              bullets, 14, TEXT, 10)
    if image2 is None:
        fit_pic(s, image, Inches(5.0), Inches(1.15), Inches(7.9), Inches(5.6))
    else:
        fit_pic(s, image, Inches(5.0), Inches(1.15), Inches(7.9), Inches(2.75))
        fit_pic(s, image2, Inches(5.0), Inches(4.05), Inches(7.9), Inches(2.75))
    footer(s, page, total)
    return s


def oval_num(slide, l, t, n):
    sh = slide.shapes.add_shape(MSO_SHAPE.OVAL, l, t, Inches(0.44), Inches(0.44))
    fill_shape(sh, ACCENT)
    add_text(slide, l, t + Inches(0.05), Inches(0.44), Inches(0.36),
             n, 12, WHITE, True, PP_ALIGN.CENTER)


def main():
    prs = Presentation()
    prs.slide_width = W
    prs.slide_height = H
    blank = prs.slide_layouts[6]
    total = 17

    # 1 cover
    s = prs.slides.add_slide(blank)
    add_rect(s, 0, 0, W, H, RGBColor(0x0F, 0x2A, 0x3D))
    add_rect(s, 0, Inches(5.85), W, Inches(1.65), RGBColor(0x0B, 0x22, 0x32))
    add_rect(s, 0, 0, Inches(0.16), H, ACCENT)
    add_text(s, Inches(0.9), Inches(2.05), Inches(11.5), Inches(0.4),
             "漏洞管理平台", 16, ACCENT, True)
    add_text(s, Inches(0.9), Inches(2.5), Inches(11.5), Inches(0.85),
             "补阙", 54, WHITE, True)
    add_text(s, Inches(0.9), Inches(3.5), Inches(11.5), Inches(0.5),
             "把散落的漏洞收成一本账", 22, RGBColor(0xC5, 0xD4, 0xDE))
    add_text(s, Inches(0.9), Inches(6.25), Inches(11.5), Inches(0.4),
             "完整处置流程  ·  存量治理  ·  监管与白名单  ·  去重关闭  ·  AI 研判",
             14, RGBColor(0x9B, 0xB0, 0xBE))

    # 2 pain points
    s = prs.slides.add_slide(blank)
    paint(s)
    header(s, "为什么需要统一的漏洞管理",
           "扫描、渗透、录入、监管通报同时进场。类型越来越多，流程和要求却不在同一套体系里。")
    pains = [
        ("01", "分类多且分散", "SAST、SCA、渗透、组件、配置各记各的，对不齐同一套资产，无法按系统看清全貌。"),
        ("02", "流程和要求不一样", "修复、接受、加白、监管报送各走各的口径，很难用同一套流转把责任落到人。"),
        ("03", "存量漏洞难治理", "历史扫描和表格沉淀之后，缺少持续跟踪、复现重开和按规则自动关闭。"),
        ("04", "监管漏洞难推进", "通报条目难对齐资产漏洞，排查和整改推进靠人肉盯，交差口径对不上。"),
    ]
    for i, (n, title, body) in enumerate(pains):
        col, row = i % 2, i // 2
        x, y = Inches(0.45 + col * 6.4), Inches(1.45 + row * 2.7)
        add_bullet_card(s, x, y, Inches(6.15), Inches(2.45), title, body)
        oval_num(s, x + Inches(0.28), y + Inches(0.28), n)
        add_text(s, x + Inches(0.85), y + Inches(0.3), Inches(5.0), Inches(0.4),
                 title, 18, TITLE, True)
        add_text(s, x + Inches(0.28), y + Inches(0.9), Inches(5.6), Inches(1.2),
                 body, 14, MUTED)
    footer(s, 2, total)

    # 3 positioning
    s = prs.slides.add_slide(blank)
    paint(s)
    header(s, "产品定位",
           "面向研发安全与漏洞运营：把「扫到什么、算不算问题、谁来修、修没修好」放进同一套权限和流程。")
    stages = [
        ("发现", "对接扫描工具与录入，汇聚多源结果"),
        ("清洗", "字段映射、去重、自动关闭"),
        ("数据中心", "按资产组织的统一漏洞台账"),
        ("分析", "基线、白名单、监管命中、画像、报告"),
        ("管理", "工单、待办、审批转派、审计"),
    ]
    for i, (t, b) in enumerate(stages):
        x = Inches(0.4 + i * 2.55)
        add_round(s, x, Inches(1.7), Inches(2.4), Inches(4.9), CARD)
        add_rect(s, x, Inches(1.7), Inches(2.4), Inches(0.1), ACCENT)
        add_text(s, x + Inches(0.18), Inches(2.05), Inches(2.05), Inches(0.4),
                 f"0{i+1}", 14, ACCENT, True)
        add_text(s, x + Inches(0.18), Inches(2.5), Inches(2.05), Inches(0.7),
                 t, 20, TITLE, True)
        add_text(s, x + Inches(0.18), Inches(3.35), Inches(2.05), Inches(2.6),
                 b, 14, MUTED)
    footer(s, 3, total)

    # 4 architecture
    s = prs.slides.add_slide(blank)
    paint(s)
    header(s, "功能架构")
    fit_pic(s, ARCH, Inches(0.35), Inches(0.95), Inches(12.6), Inches(5.95))
    footer(s, 4, total)

    # 5 capabilities
    s = prs.slides.add_slide(blank)
    paint(s)
    header(s, "核心能力")
    caps = [
        ("完整处置闭环", "入库后发起整改，工单流转、审批、转派，待办与站内信把修复推到关闭。"),
        ("存量漏洞治理", "历史扫描、手工/Excel 录入、监管通报提取汇入同一库，按资产持续跟踪。"),
        ("监管与白名单", "监管条目独立建账并关联资产漏洞；加白后可从门禁和待跟踪中排除。"),
        ("去重与自动关闭", "同模块同版本按规则去重；任务中不再出现的可按规则自动关闭，复现可重开。"),
        ("任务门禁与对比", "任务结束后按策略判定通过/不通过；两次扫描对比新增、消失与仍存在项。"),
        ("AI 研判", "解读影响与建议，通报提取多条草稿。写入须人工确认，不直接改权威数据。"),
    ]
    for i, (t, b) in enumerate(caps):
        col, row = i % 3, i // 3
        x, y = Inches(0.4 + col * 4.25), Inches(1.05 + row * 2.9)
        add_bullet_card(s, x, y, Inches(4.05), Inches(2.65), t, b)
    footer(s, 5, total)

    # 6-15 screenshot pages
    feature_slide(
        prs, "工作台 · 我的待办",
        "登录后默认进入待办，处置从这里开始",
        [
            "1. 展示与当前用户相关的工单，按流程节点办理。",
            "2. 一条工单可挂多条漏洞，含附件和流转记录。",
            "3. 站内消息同步提醒，避免处置断在聊天里。",
        ],
        IMG / "02-todos.png", 6, total,
    )
    feature_slide(
        prs, "工单详情 · 处置流转",
        "按流程模板审批、转派、回退，过程可追溯",
        [
            "1. 工单详情查看漏洞清单、当前节点和办理人。",
            "2. 流转记录保留操作人和时间，便于追责复盘。",
            "3. 漏洞处置状态随工单推进同步更新。",
        ],
        IMG / "02c-work-order-detail.png", 7, total, IMG / "02e-work-order-flow.png",
    )
    feature_slide(
        prs, "漏洞列表 · 统一台账",
        "扫描、录入、监管提取的漏洞汇入同一列表",
        [
            "1. 按级别、处置状态、基线/白名单/监管标记筛选。",
            "2. 可发起整改、批量处置、加入基线、导出报告。",
            "3. 按资产范围受数据权限控制，不是全员一本大表。",
        ],
        IMG / "03-vuln-list.png", 8, total,
    )
    feature_slide(
        prs, "漏洞详情 · AI 研判",
        "大模型解读影响与建议，写入须人工确认",
        [
            "1. 详情展示字段、处置、工单及基线/白名单/监管命中。",
            "2. 大模型开启后提供智能解读，说明影响与处置建议。",
            "3. 采纳后才写入，不自动改处置状态或权威字段。",
        ],
        IMG / "03e-vuln-detail.png", 9, total, IMG / "03h-vuln-detail-ai.png",
    )
    feature_slide(
        prs, "基线与白名单",
        "基线对照必须关注项，白名单减少无效工单",
        [
            "1. 基线用于对照「必须关注」的漏洞集合。",
            "2. 白名单按规则加白，命中后可从门禁和待跟踪排除。",
            "3. 扫描任务详情会统计基线命中与白名单命中。",
        ],
        IMG / "03c-baseline.png", 10, total, IMG / "03d-whitelist.png",
    )
    feature_slide(
        prs, "监管漏洞 · 独立台账",
        "监管条目独立建账，不与资产漏洞混为一张表",
        [
            "1. 支持 Excel 导入导出，以及通报提取多条草稿。",
            "2. 按 CVE、厂商编号、CNVD/CNNVD 等自动关联资产漏洞。",
            "3. 可手工关联；任务详情展示监管命中，便于推进整改。",
        ],
        IMG / "04-regulatory.png", 11, total,
    )
    feature_slide(
        prs, "扫描任务 · 发现入库",
        "任务执行完，结果和门禁一眼能看清",
        [
            "1. 创建并执行扫描任务，演示对接如 SonarQube。",
            "2. 详情给出入库统计：全量 / 新增 / 更新 / 跳过。",
            "3. 同时展示门禁结果、待跟踪、基线/白名单/监管命中。",
        ],
        IMG / "05-scan-tasks.png", 12, total, IMG / "05b-scan-task-detail.png",
    )
    feature_slide(
        prs, "任务门禁",
        "把「这次能不能过」变成平台口径",
        [
            "1. 可配置多条门禁策略，绑定到扫描任务。",
            "2. 任务结束后自动判定通过或不通过。",
            "3. 条件可结合级别、基线、白名单、监管命中等。",
        ],
        IMG / "06-gate.png", 13, total,
    )
    feature_slide(
        prs, "扫描对比",
        "复扫是否有效，有据可查",
        [
            "1. 选择两次扫描任务做对比。",
            "2. 看新增、消失、仍然存在的漏洞。",
            "3. 配合自动关闭规则，处理「这次没再扫到」的存量。",
        ],
        IMG / "05d-scan-compare.png", 14, total, IMG / "05d2-compare-result.png",
    )
    feature_slide(
        prs, "资产库与漏洞画像",
        "漏洞按资产范围汇总，而不是按工具各自一份表",
        [
            "1. 项目 → 应用系统 → 系统模块，三层资产。",
            "2. 从资产进入画像：概览、趋势、待处置。",
            "3. 画像不单独占侧栏，避免和资产脱节。",
        ],
        IMG / "08-projects.png", 15, total, IMG / "08d-security-profile.png",
    )

    # 16 journey
    s = prs.slides.add_slide(blank)
    paint(s)
    header(s, "落地路径")
    steps = [
        ("1", "配资产与工具", "项目 / 系统 / 模块，工具实例与清洗映射"),
        ("2", "配规则", "去重、门禁、监管匹配、自动关闭"),
        ("3", "跑任务", "执行扫描，看入库统计与门禁"),
        ("4", "管漏洞", "列表处置，对照基线 / 白名单 / 监管"),
        ("5", "开工单", "按流程待办流转，消息提醒"),
        ("6", "出报告", "报告中心归档本次结果"),
    ]
    for i, (n, t, b) in enumerate(steps):
        col, row = i % 3, i // 3
        x, y = Inches(0.4 + col * 4.25), Inches(1.15 + row * 2.85)
        add_round(s, x, y, Inches(4.05), Inches(2.55), CARD)
        oval_num(s, x + Inches(0.25), y + Inches(0.3), n)
        add_text(s, x + Inches(0.8), y + Inches(0.32), Inches(3.0), Inches(0.4),
                 t, 16, TITLE, True)
        add_text(s, x + Inches(0.25), y + Inches(1.0), Inches(3.55), Inches(1.2),
                 b, 14, MUTED)
    footer(s, 16, total)

    # 17 end
    s = prs.slides.add_slide(blank)
    add_rect(s, 0, 0, W, H, RGBColor(0x0F, 0x2A, 0x3D))
    add_rect(s, 0, 0, Inches(0.16), H, ACCENT)
    add_text(s, Inches(0.9), Inches(2.4), Inches(11.5), Inches(0.8),
             "谢谢", 44, WHITE, True)
    add_text(s, Inches(0.9), Inches(3.35), Inches(11.5), Inches(0.45),
             "补阙  ·  漏洞管理平台", 18, ACCENT)
    add_text(s, Inches(0.9), Inches(4.2), Inches(11.5), Inches(0.4),
             "问题反馈或商务合作  微信  ChinaSafe_Forever", 16, RGBColor(0xC5, 0xD4, 0xDE))
    add_text(s, Inches(0.9), Inches(4.7), Inches(11.5), Inches(0.4),
             "安全漏洞请发邮件  buquesec＠163.com", 14, MUTED)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(OUT))
    print(OUT)


if __name__ == "__main__":
    main()
