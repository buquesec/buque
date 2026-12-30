# -*- coding: utf-8 -*-
"""补阙对外导览。内容对照《产品使用说明书》，每页配现行界面截图。"""
import os

from PIL import Image as PILImage
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Emu, Inches, Pt

DOCS = r"D:\work\vuln-management-system\docs"
IMG = os.path.join(DOCS, "user-guide", "images")
OUT = os.path.join(DOCS, "补阙-对外宣传-售前材料.pptx")

SW = Inches(13.333333)
SH = Inches(7.5)
FONT = "微软雅黑"
ICON = "Segoe MDL2 Assets"
NAVY = "0E1A24"
TEAL = "0F766E"
CYAN = "0E7490"
MINT = "2DD4BF"
INK = "1A242F"
BODY = "3E4E5C"
WHITE = "FFFFFF"
PAGE = "F4F8F7"
STAGE = "0B1016"
MUTED = "8B9BB0"
PALE = "D7F4EF"


def C(h):
    return RGBColor.from_string(h)


def _anchor(tf, anchor):
    tf._txBody.find(qn("a:bodyPr")).set("anchor", {"top": "t", "middle": "ctr", "bottom": "b"}[anchor])


def _run(p, text, size, bold, color, align, font=FONT):
    p.alignment = {"left": PP_ALIGN.LEFT, "center": PP_ALIGN.CENTER, "right": PP_ALIGN.RIGHT}[align]
    p.space_before = Pt(0)
    p.space_after = Pt(0)
    run = p.add_run()
    run.text = text
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = C(color)
    run.font.name = font
    rpr = run._r.get_or_add_rPr()
    for tag in ("a:latin", "a:ea", "a:cs"):
        el = rpr.find(qn(tag))
        if el is None:
            el = rpr.makeelement(qn(tag), {})
            rpr.append(el)
        el.set("typeface", font)


def rect(slide, l, t, w, h, fill):
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, l, t, w, h)
    sh.fill.solid()
    sh.fill.fore_color.rgb = C(fill)
    sh.line.fill.background()
    sh.shadow.inherit = False
    return sh


def text(slide, l, t, w, h, content, size, bold, color, align="left", anchor="middle", margin=0.04, font=FONT):
    box = slide.shapes.add_textbox(l, t, w, h)
    tf = box.text_frame
    tf.word_wrap = True
    tf.auto_size = None
    m = Inches(margin)
    tf.margin_left = m
    tf.margin_right = m
    tf.margin_top = Emu(12000)
    tf.margin_bottom = Emu(8000)
    _anchor(tf, anchor)
    lines = content.split("\n")
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        _run(p, line, size, bold, color, align, font)
    return box


def badge(slide, l, t, size, glyph, fill=TEAL, glyph_pt=16):
    """圆形图标。l/t/size 为英寸。"""
    sh = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(l), Inches(t), Inches(size), Inches(size))
    sh.fill.solid()
    sh.fill.fore_color.rgb = C(fill)
    sh.line.fill.background()
    sh.shadow.inherit = False
    text(slide, Inches(l), Inches(t), Inches(size), Inches(size), glyph, glyph_pt, False, WHITE, align="center", margin=0, font=ICON)


def arrow(slide, l, t, w, h, fill=TEAL, down=False):
    kind = MSO_SHAPE.DOWN_ARROW if down else MSO_SHAPE.RIGHT_ARROW
    sh = slide.shapes.add_shape(kind, Inches(l), Inches(t), Inches(w), Inches(h))
    sh.fill.solid()
    sh.fill.fore_color.rgb = C(fill)
    sh.line.fill.background()
    sh.shadow.inherit = False
    return sh


# 顺序页、封面、讲解栏共用的一套线性图标
GLYPH = {
    "search": "\uE721",
    "sync": "\uE895",
    "process": "\uE8FD",
    "chart": "\uE9D2",
    "shield": "\uE72E",
    "people": "\uE716",
    "library": "\uE8F1",
    "page": "\uE8A5",
    "check": "\uE73E",
    "globe": "\uE774",
    "settings": "\uE713",
    "layers": "\uE81E",
}


def blank(prs, fill=STAGE):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    bg = slide.background
    bg.fill.solid()
    bg.fill.fore_color.rgb = C(fill)
    rect(slide, 0, 0, SW, SH, fill)
    return slide


def _stop_alpha(stop, opacity):
    srgb = stop._gs.find(qn("a:srgbClr"))
    for child in list(srgb):
        if child.tag == qn("a:alpha"):
            srgb.remove(child)
    alpha = srgb.makeelement(qn("a:alpha"), {})
    alpha.set("val", str(int(opacity * 100000)))
    srgb.append(alpha)


def _solid_alpha(shape, opacity):
    solid = shape._element.spPr.find(qn("a:solidFill"))
    srgb = solid.find(qn("a:srgbClr"))
    for child in list(srgb):
        if child.tag == qn("a:alpha"):
            srgb.remove(child)
    alpha = srgb.makeelement(qn("a:alpha"), {})
    alpha.set("val", str(int(opacity * 100000)))
    srgb.append(alpha)


def solid_band(slide, top, height, opacity=0.97):
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(top), SW, Inches(height))
    sh.line.fill.background()
    sh.shadow.inherit = False
    sh.fill.solid()
    sh.fill.fore_color.rgb = C("0B1016")
    _solid_alpha(sh, opacity)
    return sh


def fade_band(slide, top, height):
    """从说明区的深色淡进截图，避免一条硬边。"""
    sh = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, Inches(top), SW, Inches(height))
    sh.line.fill.background()
    sh.shadow.inherit = False
    sh.fill.gradient()
    sh.fill.gradient_angle = 270
    stops = sh.fill.gradient_stops
    stops[0].position = 0.0
    stops[0].color.rgb = C("0B1016")
    stops[1].position = 1.0
    stops[1].color.rgb = C("0B1016")
    _stop_alpha(stops[0], 0.97)
    _stop_alpha(stops[1], 0.0)
    return sh


def cover_picture(slide, filename):
    path = os.path.join(IMG, filename)
    with PILImage.open(path) as im:
        iw, ih = im.size
    pic = slide.shapes.add_picture(path, 0, 0, SW, SH)
    img_aspect = iw / float(ih)
    slide_aspect = float(SW) / float(SH)
    if img_aspect > slide_aspect:
        cut = 1 - (slide_aspect / img_aspect)
        pic.crop_left = cut / 2
        pic.crop_right = cut / 2
    else:
        cut = 1 - (img_aspect / slide_aspect)
        pic.crop_top = cut * 0.08
        pic.crop_bottom = cut - pic.crop_top
    return pic


def header(slide, title, page, total):
    rect(slide, 0, 0, SW, Inches(0.58), NAVY)
    rect(slide, 0, Inches(0.58), SW, Inches(0.045), MINT)
    text(slide, Inches(0.32), Inches(0.06), Inches(10.2), Inches(0.46), title, 24, True, WHITE, margin=0.02)
    text(slide, Inches(10.6), Inches(0.08), Inches(2.4), Inches(0.42), f"{page:02d}   /   {total:02d}", 13, True, MINT, align="right", margin=0)


def fit_picture(slide, filename, l, t, w, h, valign="middle"):
    path = os.path.join(IMG, filename)
    with PILImage.open(path) as im:
        iw, ih = im.size
    aspect = iw / float(ih)
    if aspect >= (w / float(h)):
        pw, ph = w, int(w / aspect)
    else:
        ph, pw = h, int(h * aspect)
    pl = l + (w - pw) // 2
    if valign == "top":
        pt = t
    else:
        pt = t + (h - ph) // 2
    slide.shapes.add_picture(path, pl, pt, pw, ph)
    return pl, pt, pw, ph


def desc_lines(content, width_in, pt=12):
    per = max(8, int(width_in / (pt / 72.0 * 0.98)))
    return max(1, (len(content) + per - 1) // per)


def shot(prs, title, image, path, points, page, total, lead):
    """截图铺满整页，说明浮在上方，用渐隐和画面衔接。文字少时蒙层更矮。"""
    s = blank(prs, STAGE)
    cover_picture(s, image)
    glyphs = [GLYPH["search"], GLYPH["process"], GLYPH["chart"], GLYPH["check"]]
    n = len(points)
    margin = 0.32
    arrow_w = 0.34
    usable = 13.333333 - margin * 2
    col_w = (usable - (n - 1) * arrow_w) / n
    max_lines = 1
    for _, desc in points:
        max_lines = max(max_lines, desc_lines(desc, col_w - 0.08, 12))
    max_lines = min(max_lines, 3)

    icon = 0.34
    line_h = 0.26
    text_bottom = 0.96 + icon + 0.10 + max_lines * line_h + 0.14
    solid_band(s, 0, text_bottom, 1.0)
    fade_band(s, text_bottom, 0.42)
    rect(s, 0, Inches(text_bottom), SW, Inches(0.012), MINT)

    text(s, Inches(0.32), Inches(0.08), Inches(10.0), Inches(0.40), title, 24, True, WHITE, margin=0)
    text(s, Inches(10.4), Inches(0.10), Inches(2.6), Inches(0.36), f"{page:02d}   /   {total:02d}", 13, True, MINT, align="right", margin=0)
    text(s, Inches(margin), Inches(0.52), Inches(8.0), Inches(0.28), lead, 14, True, MINT, margin=0)
    text(s, Inches(8.3), Inches(0.52), Inches(4.7), Inches(0.28), path, 12, False, "C9D6E2", align="right", margin=0)

    y = 0.88
    for i, (name, desc) in enumerate(points):
        x = margin + i * (col_w + arrow_w)
        badge(s, x, y, icon, glyphs[i % len(glyphs)], TEAL if i % 2 == 0 else CYAN, glyph_pt=12)
        text(
            s, Inches(x + icon + 0.06), Inches(y), Inches(col_w - icon - 0.12), Inches(icon),
            name, 14, True, WHITE, anchor="middle", margin=0,
        )
        text(
            s, Inches(x), Inches(y + icon + 0.06), Inches(col_w - 0.06), Inches(max_lines * 0.26 + 0.02),
            desc, 12, False, "D5E4EA", anchor="top", margin=0,
        )
        if i < n - 1:
            arrow(s, x + col_w + 0.02, y + 0.09, arrow_w - 0.06, 0.16, MINT)
    return s


# (title, image, path, lead, points)
TOUR = [
    ("登录", "01-login.png", "打开系统地址即进入登录页", "先登录，再进业务", [
        ("账号密码", "填写用户名或邮箱和密码。登录页不校验授权文件。"),
        ("首次改密", "初始密码或密码过期时，先到「账号与改密」改完再用。"),
        ("默认入口", "有态势权限进入漏洞态势；没有则进入我的待办。"),
        ("会话超时", "空闲超过密码策略时限后回到登录页，需重新登录。"),
    ]),
    ("漏洞态势", "02a-posture.png", "顶栏 · 漏洞态势", "看范围内的风险，不铺明细", [
        ("六个指标", "待跟踪、高危未关闭、新增、监管未闭环、超期工单、门禁失败。"),
        ("点数字下钻", "点指标进入已带筛选的列表；趋势图本身只读。"),
        ("范围与时间", "右上可选数据范围，时间窗为近 7、30、90 天。"),
        ("不是驾驶舱", "本页是存量概览。无权限的账号从待办进入。"),
    ]),
    ("我的待办", "02-todos.png", "工作台 · 我的待办", "工单从这里办", [
        ("四个页签", "我的待办、我参与的、我创建的；进行中仅管理员可见。"),
        ("一行一张单", "看工单号、漏洞数、阶段、负责人。进行中点办理。"),
        ("拆单标记", "漏洞数旁出现「拆单」时，通过后会按子项结论拆出新单。"),
        ("刷新", "页签之间数据范围不同，点刷新重新拉取当前页。"),
    ]),
    ("工单详情", "02c-work-order-detail.png", "从待办点办理进入", "一张工单带着多条漏洞", [
        ("子项结论", "每条可选随单推进、未完成续修，或本单关闭。"),
        ("审批与转派", "待审批可填意见后通过或驳回；有权限时可转派。"),
        ("附件", "流程要求必须上传时，先传附件再点流转按钮。"),
        ("进度", "另一页签只看阶段、下一步和时间线，不改数据。"),
    ]),
    ("消息", "02b-messages.png", "工作台 · 消息", "站内信提醒相关人", [
        ("未读角标", "顶栏铃铛显示未读数，可预览最近几条。"),
        ("点行跳转", "点开即标已读，并按事件跳到对应页面。"),
        ("只看未读", "可勾选仅未读，或一次全部标为已读。"),
        ("文案可配", "事件和模板在系统管理的消息通知里维护。"),
    ]),
    ("漏洞列表", "03-vuln-list.png", "漏洞中心 · 漏洞数据 · 漏洞列表", "资产漏洞的主清单", [
        ("筛选", "级别、处置状态、基线、白名单、监管、资产、工具、时间。"),
        ("发起处置", "可勾选，或按当前筛选批量发起，须在同一系统模块。"),
        ("行内操作", "详情、修改、发起整改、标记已修、关闭。删除前须结束工单。"),
        ("列设置", "齿轮可调显示列，含字段目录里勾了列表可见的扩展字段。"),
    ]),
    ("漏洞详情", "03e-vuln-detail.png", "从列表点详情进入", "一条漏洞的完整档案", [
        ("状态标签", "级别、处置状态，以及误报、基线、加白、监管等标记。"),
        ("基本信息", "资产归属、CVSS、描述、影响、证据、修复建议和参考链接。"),
        ("处置动作", "按状态出现发起整改、推进、关闭、加白或加入基线。"),
        ("过程", "处置流程页签可看阶段和工单，并跳去办理。"),
    ]),
    ("AI 解读", "03h-vuln-detail-ai.png", "漏洞详情 · AI解读", "生成建议，写入前由人确认", [
        ("入口条件", "大模型配置启用并接通后，详情才出现这个页签。"),
        ("按类型出词", "该类型有专用提示词就用专用，否则用通用默认。"),
        ("采纳再写入", "勾选要写入的字段后点采纳。生成本身不改正文。"),
        ("不改状态", "不会自动改处置状态、误报或风险接受。"),
    ]),
    ("录入漏洞", "03b-vuln-entry.png", "漏洞列表 · 录入漏洞", "线下发现补进同一本账", [
        ("不在侧栏", "从列表进入。类型来自已启用的平台漏洞类型。"),
        ("挂到资产", "填写项目、应用系统和系统模块后再入库。"),
        ("保存并入库", "与扫描入库共用同一套去重规则。"),
        ("批量", "列表上的 Excel 导入走页面提供的模板。"),
    ]),
    ("漏洞基线", "03c-baseline.png", "漏洞中心 · 漏洞数据 · 漏洞基线", "接受项离开日常清单", [
        ("专项治理", "纳入基线的漏洞不再进入日常待跟踪、待处置。"),
        ("扫描仍保留", "以后扫到仍会留下记录，并在任务里统计基线命中。"),
        ("按范围建", "新建时选应用系统或系统模块，可设生效或失效。"),
        ("成员", "在漏洞列表勾选后加入，也可在详情里加入或移出。"),
    ]),
    ("漏洞白名单", "03d-whitelist.png", "漏洞中心 · 漏洞数据 · 漏洞白名单", "按规则加白，可以撤销", [
        ("三种匹配", "单条漏洞、CVE 或厂商编号，并可限定范围。"),
        ("到期", "可设到期时间，也可以永久有效。过期后不再命中。"),
        ("列表标记", "仍在有效期内的漏洞，列表上带白名单标记。"),
        ("撤销", "行内撤销后规则失效，任务详情不再计这次命中。"),
    ]),
    ("监管台账", "04-regulatory.png", "漏洞中心 · 漏洞数据 · 监管漏洞", "通报单独成账，再关联资产", [
        ("独立台账", "支持手工维护，也支持 Excel 导入导出。"),
        ("通报提取", "从公文里列出多条草稿，核对后再一次入库。"),
        ("自动关联", "按 CVE、厂商编号、CNVD、CNNVD、组件和版本去对资产漏洞。"),
        ("编号要对上", "扫描结果的第三方编号需与台账厂商编号一致。"),
    ]),
    ("扫描任务", "05-scan-tasks.png", "漏洞中心 · 扫描发现 · 任务列表", "一次检测任务的入口", [
        ("发起任务", "从本页进入发起页。Sonar 可直接执行。"),
        ("其他工具", "暂存后回到列表，点重新拉取同步结果。"),
        ("列表能看到", "入库情况、门禁结论，以及基线、白名单、监管命中。"),
        ("导出", "可从任务导出报告，到报告中心下载。"),
    ]),
    ("任务详情", "05b-scan-task-detail.png", "任务列表进入详情", "核对这次扫进来了什么", [
        ("入库统计", "进来多少、跳过多少，打开页签可看到明细。"),
        ("三类命中", "基线、白名单、监管分别统计，监管为 0 时先核对编号。"),
        ("全量发现", "可查看本次上报的发现，以及是否写入漏洞库。"),
        ("门禁结论", "任务结束后按已启用策略给出通过或不通过。"),
    ]),
    ("扫描对比", "05d-scan-compare.png", "漏洞中心 · 扫描发现 · 扫描对比", "看两次结果差在哪里", [
        ("两个维度", "对比两次同步作业，或对比两个任务的全量结果。"),
        ("汇总", "新入库、已修复、仍开放、回归和净变化。"),
        ("漏洞层", "按资产漏洞看进出，可点进详情。"),
        ("发现层", "按工具上报看新增、再次出现和本次未再出现。"),
    ]),
    ("任务门禁", "06-gate.png", "漏洞中心 · 扫描发现 · 任务门禁", "扫完按策略判定", [
        ("新建策略", "范围可以是全平台、项目、应用系统或系统模块。"),
        ("计数条件", "按级别、监管条数或字段包含关系计数，超过阈值即不通过。"),
        ("与 / 或", "任一条件命中即失败，或必须全部命中才失败。"),
        ("自动套用", "发起任务时不用手选策略，结束后按范围自动判定。"),
    ]),
    ("报告中心", "07-reports.png", "漏洞中心 · 报告中心 · 报告列表", "生成之后到这里下载", [
        ("从哪来", "漏洞列表生成报告，任务列表或详情导出扫描报告。"),
        ("类型", "漏洞报告、整改清单、扫描报告、监管报告。"),
        ("回溯来源", "来源列可以跳回对应的漏洞、工单或任务。"),
        ("筛选", "按类型、标题或报告号、生成人和时间查找。"),
    ]),
    ("项目资产", "08-projects.png", "资产库 · 项目 · 项目资产", "三层资产的最上层", [
        ("先有项目", "扫描和漏洞通常再挂到下面的系统模块。"),
        ("维护", "可新增，也可按模板 Excel 导入。"),
        ("筛选", "按编码或名称、状态、类型、业主部门和周期。"),
        ("画像", "行内打开该项目的漏洞画像。"),
    ]),
    ("应用系统", "08b-app-systems.png", "资产库 · 应用 · 应用系统", "挂在项目下面", [
        ("版本", "列表显示最新版本，可打开版本列表维护。"),
        ("画像", "行内进入这个系统的漏洞画像。"),
        ("下钻模块", "从这里进入下属系统模块。"),
        ("筛选", "按状态、系统类型、业务部门和开发部门。"),
    ]),
    ("系统模块", "08c-subsystems.png", "资产库 · 应用 · 系统模块", "漏洞和扫描挂在这一层", [
        ("归属", "模块挂在应用系统下，侧栏缩进显示。"),
        ("整改边界", "批量发起工单不能跨系统模块。"),
        ("画像", "行内查看该模块的概览、趋势和待处置。"),
        ("维护", "支持新增、编辑和 Excel 导入。"),
    ]),
    ("漏洞画像", "08d-security-profile.png", "从项目、系统或模块行内进入", "对着资产看风险", [
        ("不在侧栏", "从资产行打开，看的是这一范围。"),
        ("概览", "范围内的存量、级别和处置情况。"),
        ("趋势", "看这段时间进出，而不是全平台汇总。"),
        ("待处置", "还没办完的问题留在这个视图里。"),
    ]),
    ("组织架构", "09-org.png", "系统管理 · 组织权限 · 组织架构", "先有部门，再挂人员", [
        ("部门树", "按单位实际组织维护，人员可以挂到部门。"),
        ("全新安装", "不预置部门和资产，列表为空是正常的。"),
        ("人员", "在人员维护里建账号、分配部门和角色。"),
        ("数据范围", "角色决定能看哪些部门的数据。"),
    ]),
    ("角色权限", "09c-roles.png", "系统管理 · 组织权限 · 角色权限", "菜单、数据、成员分开授", [
        ("菜单", "顶栏五个模块和侧栏页面按勾选显示。"),
        ("数据范围", "决定态势、列表和待办能看到哪一段。"),
        ("成员", "把账号放进角色，而不是在每个页面单独授权。"),
        ("看不见菜单", "先用管理员在这里补权限，不是功能没做。"),
    ]),
    ("系统信息", "09e-sys-config.png", "系统管理 · 平台配置 · 系统信息配置", "名称、版本和标识", [
        ("品牌", "产品名称、版本、简介和 Logo 显示在登录页和顶栏。"),
        ("授权可选", "可以导入授权文件，但不拦截登录。"),
        ("改完即用", "登录页和顶栏读取的是这里保存的信息。"),
        ("密码策略", "复杂度、过期和会话超时在密码策略管理里另配。"),
    ]),
    ("大模型配置", "09f-ai-config.png", "系统管理 · 平台配置 · 大模型配置", "接通之后才出现 AI 入口", [
        ("兼容接口", "按 OpenAI 兼容方式填写地址和密钥。"),
        ("提示词", "预置用途可改。解读可按漏洞类型单独加一条。"),
        ("未配置类型", "没有专用条目时，沿用通用默认提示词。"),
        ("两个入口", "接通后才有漏洞解读，监管页才有通报提取。"),
    ]),
    ("漏洞信息配置", "10-vuln-config.png", "系统管理 · 平台配置 · 漏洞信息配置", "类型、去重和自动关闭", [
        ("漏洞类型", "SAST、SCA、渗透、Web 扫描等可增删，并映射扫描工具。"),
        ("去重", "配置匹配字段和范围。再次出现可按规则重开。"),
        ("自动关闭", "符合规则且本次不再出现的问题可以自动收敛。"),
        ("监管关联", "拖拽启用用来自动对上台账的字段。"),
    ]),
    ("工具实例", "10e-tools.png", "系统管理 · 检测接入 · 工具实例", "扫描器继续检测，平台来接", [
        ("登记连接", "类型、地址和鉴权按实例保存，可启停。"),
        ("预置适配", "含 SonarQube、Fortify、Checkmarx、Contrast、Trivy、SARIF。"),
        ("Sonar 可执行", "发起任务时，Sonar 类工具才出现执行。"),
        ("能力页", "可查看该实例支持的拉取、导入和字段。"),
    ]),
    ("清洗映射", "10f-cleansing.png", "系统管理 · 检测接入 · 清洗映射配置", "工具字段对齐平台字段", [
        ("按实例绑定", "不同工具用不同映射，不共用一张表硬套。"),
        ("映射", "把扫描结果里的列对到平台漏洞字段。"),
        ("进库之前", "只有清洗通过的记录才写入漏洞库。"),
        ("不合规则", "缺必填或对不上的记录会被跳过并留痕。"),
    ]),
    ("流程管理", "11-workflows.png", "系统管理 · 流程 · 流程管理", "整改按钮从这里来", [
        ("先选流程", "阶段与流转、版本，要先在列表里打开一条流程。"),
        ("发布才生效", "只保存草稿不会改变新工单。发布后新单才走新图。"),
        ("在途不变", "已经在办的工单仍用创建时的流程版本。"),
        ("绑定规则", "按工具类型和部门决定用哪条流程，数字越小越优先。"),
    ]),
    ("日志管理", "11b-logs.png", "系统管理 · 审计 · 日志管理", "谁改过，可以回看", [
        ("登录", "成功和失败都会留下。"),
        ("配置变更", "去重、监管匹配、自动关闭等修改记在这里。"),
        ("筛选", "按分类、等级、关键词、操作人查找。"),
        ("详情", "列表含时间、动作、IP、结果，可打开详情。"),
    ]),
]


def cover(prs, total):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    rect(s, 0, 0, SW, SH, "0B1016")
    rect(s, 0, 0, Inches(0.12), SH, MINT)
    text(s, Inches(0.62), Inches(0.42), Inches(8), Inches(0.34), "对外介绍    ·    功能详解", 15, True, MINT, margin=0)
    text(s, Inches(0.58), Inches(1.05), Inches(10), Inches(1.05), "补阙", 60, True, WHITE, margin=0)
    text(s, Inches(0.62), Inches(2.15), Inches(11), Inches(0.5), "漏洞全生命周期管理平台", 28, True, "E6EDF5", margin=0)
    text(
        s,
        Inches(0.62),
        Inches(2.85),
        Inches(11.2),
        Inches(0.85),
        "下面按现行产品界面讲解：从登录、态势、漏洞和扫描，\n到资产、处置流程和系统配置。说明在画面上方，截图铺满整页。",
        18,
        False,
        MUTED,
        anchor="top",
        margin=0,
    )
    flow = [
        (GLYPH["search"], "发现"),
        (GLYPH["process"], "清洗"),
        (GLYPH["library"], "数据中心"),
        (GLYPH["chart"], "分析"),
        (GLYPH["shield"], "管理"),
    ]
    x = 0.70
    for i, (glyph, name) in enumerate(flow):
        badge(s, x + 0.62, 4.05, 0.62, glyph, TEAL if i % 2 == 0 else CYAN, glyph_pt=18)
        text(s, Inches(x), Inches(4.76), Inches(1.86), Inches(0.36), name, 14, True, WHITE, align="center", margin=0)
        if i < len(flow) - 1:
            arrow(s, x + 1.92, 4.26, 0.36, 0.20, MINT)
        x += 2.36
    rect(s, 0, Inches(6.35), SW, Inches(1.15), "10161F")
    text(s, Inches(0.62), Inches(6.48), Inches(9.5), Inches(0.38), "截图来自现行界面    ·    与使用说明书同一套页面", 14, False, "C9EDE8", margin=0)
    text(s, Inches(0.62), Inches(6.88), Inches(9.5), Inches(0.38), f"共 {total} 页    ·    私有化部署", 14, True, MINT, margin=0)
    text(s, Inches(10.4), Inches(6.55), Inches(2.5), Inches(0.75), "补阙", 28, True, WHITE, align="right", margin=0.08)


def menu(prs, page, total):
    s = blank(prs)
    header(s, "登录之后，五个模块", page, total)
    cols = [
        (TEAL, GLYPH["chart"], "漏洞态势", ["漏洞态势", "默认首页"], "点指标下钻到列表"),
        (CYAN, GLYPH["check"], "工作台", ["我的待办", "消息"], "办理工单，查站内信"),
        (NAVY, GLYPH["library"], "漏洞中心", ["漏洞列表 / 基线 / 白名单", "监管漏洞", "任务 / 对比 / 门禁", "报告中心"], "发现、入库和出报告"),
        (TEAL, GLYPH["layers"], "资产库", ["项目资产", "应用系统", "系统模块"], "画像从资产行进入"),
        (CYAN, GLYPH["settings"], "系统管理", ["组织与角色", "平台与大模型", "工具与清洗", "流程与日志"], "权限、规则和审计"),
    ]
    card_w = 2.36
    x = 0.24
    for i, (color, glyph, title, items, foot) in enumerate(cols):
        rect(s, Inches(x), Inches(0.82), Inches(card_w), Inches(6.36), "121821")
        rect(s, Inches(x), Inches(0.82), Inches(card_w), Inches(1.28), color)
        badge(s, x + 0.90, 0.94, 0.48, glyph, "0B3A38" if color != NAVY else "16344A", glyph_pt=16)
        text(s, Inches(x), Inches(1.48), Inches(card_w), Inches(0.50), title, 16, True, WHITE, align="center", margin=0)
        y = 2.26
        for j, item in enumerate(items):
            rect(s, Inches(x + 0.12), Inches(y), Inches(card_w - 0.24), Inches(0.64), "1A2433")
            text(s, Inches(x + 0.12), Inches(y), Inches(card_w - 0.24), Inches(0.64), item, 13, False, "E6EDF5", align="center", margin=0.04)
            y += 0.72
            if j < len(items) - 1 and y < 6.15:
                arrow(s, x + card_w / 2 - 0.07, y - 0.08, 0.14, 0.08, TEAL, down=True)
        text(s, Inches(x + 0.08), Inches(6.42), Inches(card_w - 0.16), Inches(0.62), foot, 12, True, TEAL, align="center", anchor="middle", margin=0)
        if i < len(cols) - 1:
            arrow(s, x + card_w + 0.02, 1.28, 0.22, 0.16, TEAL)
        x += card_w + 0.26


def order(prs, page, total):
    s = blank(prs)
    header(s, "建议按这个顺序开始", page, total)
    rows = [
        [
            (GLYPH["people"], TEAL, "组织与角色", "部门、人员和菜单权限"),
            (GLYPH["layers"], CYAN, "三级资产", "项目、应用系统、系统模块"),
            (GLYPH["sync"], NAVY, "工具与清洗", "登记实例，对好字段"),
        ],
        [
            (GLYPH["page"], TEAL, "漏洞规则", "类型、去重、监管关联、门禁"),
            (GLYPH["process"], CYAN, "需要时再开 AI", "接通后才有解读和提取"),
            (GLYPH["search"], NAVY, "跑一次扫描", "在任务详情核对入库"),
        ],
        [
            (GLYPH["check"], TEAL, "处置与态势", "列表发起工单，态势看范围"),
            (GLYPH["library"], CYAN, "下载报告", "到报告中心留档"),
            (GLYPH["shield"], NAVY, "监管场景", "先建台账，再扫描，看命中"),
        ],
    ]
    for r, row in enumerate(rows):
        y = 0.80 + r * 2.16
        rect(s, Inches(0.26), Inches(y), Inches(12.80), Inches(2.04), "121821")
        col_w = 3.70
        for c, (glyph, fill, title, desc) in enumerate(row):
            x = 0.42 + c * 4.20
            badge(s, x + 1.45, y + 0.22, 0.56, glyph, fill, glyph_pt=16)
            text(s, Inches(x), Inches(y + 0.86), Inches(col_w), Inches(0.40), title, 16, True, WHITE, align="center", margin=0)
            text(s, Inches(x), Inches(y + 1.28), Inches(col_w), Inches(0.58), desc, 13, False, "C9D6E2", align="center", margin=0)
            if c < 2:
                arrow(s, x + col_w + 0.02, y + 0.40, 0.42, 0.20, TEAL)


def build():
    total = 2 + len(TOUR) + 1  # cover counted inside: cover + menu + tour + order
    # pages: cover is 1, menu 2, tour starts 3, order last
    total = 1 + 1 + len(TOUR) + 1
    prs = Presentation()
    prs.slide_width = SW
    prs.slide_height = SH
    prs.core_properties.title = "补阙 · 对外介绍（功能详解）"
    prs.core_properties.subject = "对照产品使用说明书的界面导览"
    prs.core_properties.author = "补阙"
    cover(prs, total)
    menu(prs, 2, total)
    page = 3
    for title, image, path, lead, points in TOUR:
        shot(prs, title, image, path, points, page, total, lead)
        page += 1
    order(prs, page, total)
    prs.save(OUT)
    print(OUT)
    print("slides", len(prs.slides))


if __name__ == "__main__":
    build()
