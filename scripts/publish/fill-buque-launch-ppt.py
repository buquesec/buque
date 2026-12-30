# -*- coding: utf-8 -*-
"""Fill the WPS cool-style launch template with BuQue intro copy."""
from __future__ import annotations

import shutil
from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE_TYPE
from pptx.enum.text import PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

TEMPLATE = Path(
    r"c:\Users\86185\AppData\Roaming\Kingsoft\office6\templates\download"
    r"\4bf4236d52531819de1681b9289f3b41\黑色炫酷风产品发布会PPT模板.pptx"
)
OUT = Path(__file__).resolve().parents[2] / "docs" / "补阙-产品介绍.pptx"

NSMAP = {"r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships"}


def iter_frames(slide):
    frames = []

    def walk(shape):
        if shape.has_text_frame:
            frames.append(shape.text_frame)
        if shape.shape_type == MSO_SHAPE_TYPE.GROUP:
            for child in shape.shapes:
                walk(child)

    for shape in slide.shapes:
        walk(shape)
    return frames


def set_tf(tf, text: str) -> None:
    lines = text.split("\n") if text else [""]
    paras = list(tf.paragraphs)
    for i, line in enumerate(lines):
        if i < len(paras):
            p = paras[i]
            if p.runs:
                p.runs[0].text = line
                for run in p.runs[1:]:
                    run.text = ""
            else:
                p.text = line
        else:
            p = tf.add_paragraph()
            run = p.add_run()
            run.text = line
    for p in paras[len(lines) :]:
        if p.runs:
            for run in p.runs:
                run.text = ""
        else:
            p.text = ""


def apply(slide, values: list[str | None]) -> None:
    frames = iter_frames(slide)
    if len(frames) != len(values):
        raise SystemExit(f"frame count {len(frames)} != {len(values)}")
    for tf, val in zip(frames, values):
        if val is None:
            continue
        set_tf(tf, val)


def hide_shape(shape) -> None:
    el = shape._element
    parent = el.getparent()
    if parent is not None:
        parent.remove(el)


def delete_slide(prs: Presentation, index: int) -> None:
    sld_id_lst = prs.slides._sldIdLst
    items = list(sld_id_lst)
    sld_id = items[index]
    r_id = sld_id.get(qn("r:id"))
    prs.part.drop_rel(r_id)
    sld_id_lst.remove(sld_id)


def add_overlay_text(slide, left, top, width, height, text, size=28, bold=True):
    box = slide.shapes.add_textbox(left, top, width, height)
    tf = box.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.alignment = PP_ALIGN.LEFT
    run = p.add_run()
    run.text = text
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = RGBColor(0xF5, 0xF5, 0xF5)
    run.font.name = "微软雅黑"
    rPr = run._r.get_or_add_rPr()
    ea = rPr.find(qn("a:ea"))
    if ea is None:
        ea = etree.SubElement(rPr, qn("a:ea"))
    ea.set("typeface", "微软雅黑")
    return box


def main() -> None:
    OUT.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(TEMPLATE, OUT)
    prs = Presentation(str(OUT))

    apply(
        prs.slides[0],
        [
            None,
            "补阙",
            "漏洞管理平台",
            "把散落的漏洞收成一本账",
            "BUQUE",
            "产品介绍",
            "VULN MANAGEMENT",
            "PLATFORM",
            None,
            "补阙",
            None,
            None,
        ],
    )

    apply(
        prs.slides[1],
        [
            None,
            None,
            "漏洞管理已经从「扫一次、出一份报告」变成日常运营。\n"
            "SAST、SCA、渗透测试、人工录入、监管通报同时进场，类型、来源和责任主体越来越多，"
            "但分类口径、处置流程和关闭标准往往各走各的。\n"
            "能发现，却难归类、难分派、难把存量与监管事项推到关闭。",
            None,
            None,
            None,
        ],
    )

    apply(
        prs.slides[2],
        [
            "目录",
            None,
            None,
            "背景与痛点",
            "BACKGROUND",
            None,
            None,
            "核心能力",
            "CAPABILITIES",
            None,
            None,
            "落地路径",
            "HOW IT WORKS",
            None,
            None,
            "",
            "",
            "01",
            "02",
            "03",
            "",
            "CONTENTS",
            "目录",
        ],
    )
    for shape in list(prs.slides[2].shapes):
        if shape.name in {"组合 95", "文本框 102"}:
            hide_shape(shape)

    apply(
        prs.slides[3],
        ["01", "第一\n部分", "背景与痛点", "BACKGROUND"],
    )

    add_overlay_text(
        prs.slides[4],
        Inches(0.7),
        Inches(2.35),
        Inches(11.5),
        Inches(1.0),
        "漏洞工作正在从「扫一遍」变成「管一本账」",
        28,
        True,
    )
    add_overlay_text(
        prs.slides[4],
        Inches(0.7),
        Inches(3.5),
        Inches(11.5),
        Inches(1.4),
        "工具越来越多，类型越来越细，监管与存量同时要交差。\n真正卡住团队的，是分类、流程、跟踪和推进。",
        18,
        False,
    )

    apply(
        prs.slides[5],
        [
            None,
            "类型与来源分散",
            "MANY SOURCES",
            None,
            "流程口径各异",
            "SPLIT PROCESS",
            None,
            "存量与监管并行",
            "STOCK & REG",
        ],
    )

    apply(
        prs.slides[6],
        [
            None,
            None,
            "01",
            None,
            "02",
            None,
            "03",
            None,
            "04",
            None,
            "05",
            "漏洞分类多且分散，扫描、渗透、组件、配置各记各的，对不齐同一套资产。",
            "处理流程和要求不一样，修复、接受、加白、监管报送很难走同一套流转。",
            "存量漏洞难治理，历史扫描和表格沉淀后，缺少持续跟踪和自动关闭。",
            "监管漏洞难排查、难推进，通报条目对不上资产漏洞，整改靠人肉盯。",
            "结果是发现得多、闭环得少，待办停在聊天和表格里。",
            "当前痛点",
            "这些问题不是再买一个扫描器就能解决的。需要按资产组织的统一台账，以及可配置的差异化处置流程。",
            None,
            None,
            None,
            None,
        ],
    )

    apply(
        prs.slides[7],
        ["02", "第二\n部分", "核心能力", "CAPABILITIES"],
    )

    apply(
        prs.slides[8],
        [
            None,
            "完整处置闭环",
            None,
            "发现入库后发起整改，工单流转、审批、转派，待办与站内信把修复推到关闭。",
            None,
            None,
            "存量漏洞治理",
            None,
            "历史扫描、手工/Excel 录入、监管通报提取汇入同一漏洞库，按资产持续跟踪。",
            None,
            None,
            "监管台账与白名单",
            None,
            "监管条目独立建账并关联资产漏洞；加白后可从门禁和待跟踪中排除。",
            None,
        ],
    )

    apply(
        prs.slides[9],
        [
            None,
            None,
            None,
            None,
            None,
            "去重与关闭",
            "去重与自动关闭",
            "DEDUPE & CLOSE",
            "同模块同版本按规则去重，关闭后复现可重开；任务中不再出现的可按规则自动关闭。",
            "门禁与对比",
            "GATE & COMPARE",
            "任务结束后按策略判定通过/不通过；两次扫描对比新增、消失与仍存在的漏洞。",
        ],
    )

    apply(
        prs.slides[10],
        [None] * 13
        + [
            "智能解读",
            "VULN INSIGHT",
        ]
        + [None] * 2
        + [
            "大模型解读影响与处置建议；监管通报可提取多条草稿。写入必须人工确认，不会直接改权威数据。",
        ]
        + [None] * 11
        + [
            "通报提取",
            "BULLETIN EXTRACT",
        ]
        + [None] * 11
        + [
            "人工确认",
            "HUMAN CONFIRM",
        ],
    )

    apply(
        prs.slides[11],
        ["03", "第三\n部分", "落地路径", "HOW IT WORKS"],
    )

    apply(
        prs.slides[12],
        [
            None,
            None,
            "从接入到归档，一条路径走完发现、清洗、管理和闭环。",
            None,
            None,
            "配资产与工具",
            "项目、应用、模块，以及扫描工具实例和字段映射。",
            None,
            None,
            "配规则",
            "去重、自动关闭、门禁策略、监管匹配字段。",
            None,
            None,
            "跑任务",
            "执行扫描，查看入库统计、门禁结果和命中情况。",
            None,
            None,
            "管漏洞",
            "列表处置，对照基线、白名单与监管命中。",
            None,
            None,
            "开工单",
            "按流程待办流转，消息提醒，附件和记录可追溯。",
            None,
            None,
            "出报告",
            "在报告中心生成并下载，便于归档和交差。",
        ],
    )

    apply(
        prs.slides[13],
        [
            None,
            None,
            "01",
            None,
            "02",
            None,
            "03",
            None,
            "04",
            "工作台",
            "我的待办与站内消息，处置从这里开始。",
            "漏洞中心",
            "漏洞数据、扫描任务、门禁对比和报告。",
            "资产库",
            "项目、应用、模块，以及按资产进入的漏洞画像。",
            "系统管理",
            "组织权限、规则配置、工具接入、流程与审计。",
        ],
    )

    apply(
        prs.slides[14],
        [
            None,
            "权限与规则",
            None,
            "组织与角色",
            "部门树、人员、菜单权限和数据范围。",
            "去重规则",
            "按模块与版本合并重复项，减少无效工单。",
            "监管匹配",
            "按 CVE、厂商编号、CNVD/CNNVD 等关联资产漏洞。",
            "工具接入",
            "工具实例与清洗映射，把扫描字段落到平台字段。",
            "流程模板",
            "阶段、流转边，可绑定工具或部门。",
            "操作审计",
            "关键操作留痕，便于追责和复盘。",
            None,
            None,
            None,
            None,
            None,
        ],
    )

    apply(
        prs.slides[19],
        [
            None,
            "谢谢",
            "欢迎交流",
            "补阙漏洞管理平台",
            "BUQUE",
            "产品介绍",
            "THANK YOU",
            "FOR WATCHING",
            None,
            "问题反馈或商务合作  微信 ChinaSafe_Forever",
            None,
            None,
        ],
    )

    for index in (18, 17, 16, 15):
        delete_slide(prs, index)
    delete_slide(prs, len(prs.slides) - 1)

    prs.save(str(OUT))
    print(f"saved {OUT} slides={len(prs.slides)}")


if __name__ == "__main__":
    main()
