package com.vuln.platform.service;

import org.apache.fontbox.ttf.TrueTypeCollection;
import org.apache.fontbox.ttf.TrueTypeFont;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDPageContentStream;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDFont;
import org.apache.pdfbox.pdmodel.font.PDType0Font;
import org.apache.pdfbox.pdmodel.interactive.documentnavigation.destination.PDPageXYZDestination;
import org.apache.pdfbox.pdmodel.interactive.documentnavigation.outline.PDDocumentOutline;
import org.apache.pdfbox.pdmodel.interactive.documentnavigation.outline.PDOutlineItem;
import org.apache.poi.xwpf.usermodel.ParagraphAlignment;
import org.apache.poi.xwpf.usermodel.XWPFDocument;
import org.apache.poi.xwpf.usermodel.XWPFParagraph;
import org.apache.poi.xwpf.usermodel.XWPFRun;
import org.apache.poi.xwpf.usermodel.XWPFStyle;
import org.apache.poi.xwpf.usermodel.XWPFStyles;
import org.apache.poi.xwpf.usermodel.XWPFTable;
import org.apache.poi.xwpf.usermodel.XWPFTableCell;
import org.apache.poi.xwpf.usermodel.XWPFTableRow;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTBorder;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTDecimalNumber;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTFonts;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTPPrGeneral;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTString;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTStyle;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTPageMar;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTPageSz;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTRPr;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTSectPr;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTTblBorders;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTTblGridCol;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTTblLayoutType;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTTblPr;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTTblWidth;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.CTTcPr;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.STBorder;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.STPageOrientation;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.STStyleType;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.STTblLayoutType;
import org.openxmlformats.schemas.wordprocessingml.x2006.main.STTblWidth;

import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * 把同一份报告写成 Word、PDF、Markdown，或打成压缩包。Excel 仍由导出服务按原表格写出。
 */
public final class ReportDocumentWriter {

    private ReportDocumentWriter() {
    }

    public record Pair(String label, String value) {}

    public record Table(String name, String summary, List<String> headers, List<String[]> rows,
                        String[] total, int[] widths) {}

    public record ReportDoc(String title, String subtitle, List<Pair> meta, List<Pair> metrics,
                            String footer, List<Table> tables) {}

    private static final String NAVY = "1B3A5F";
    private static final String NAVY_MID = "244A73";
    private static final String LABEL_BG = "EEF3F8";
    private static final String ROW_ALT = "F3F6FA";
    private static final String TOTAL_BG = "C9DCEE";
    private static final String METRIC_BG = "E8F0F8";
    private static final String INK = "1F2A37";
    private static final String MUTED = "5B6B7C";
    private static final String WHITE = "FFFFFF";
    private static final String LINE = "C5D0DC";
    private static final int PAGE_CONTENT_DXA = 15120;

    public static byte[] docx(ReportDoc doc) throws IOException {
        try (XWPFDocument document = new XWPFDocument(); ByteArrayOutputStream bos = new ByteArrayOutputStream()) {
            landscape(document);
            ensureHeadingStyles(document);
            HeadingNumbers numbers = new HeadingNumbers();
            heading(document, nullToEmpty(doc.title()), 1, numbers);
            if (doc.subtitle() != null && !doc.subtitle().isBlank()) {
                XWPFParagraph sub = document.createParagraph();
                run(sub, doc.subtitle(), 11, false, MUTED, ParagraphAlignment.LEFT);
            }
            kvTable(document, safe(doc.meta()));
            metricTable(document, safe(doc.metrics()));
            for (Table table : safeTables(doc)) {
                heading(document, nullToEmpty(table.name()), 1, numbers);
                if (table.summary() != null && !table.summary().isBlank()) {
                    XWPFParagraph summary = document.createParagraph();
                    run(summary, table.summary(), 10, false, MUTED, ParagraphAlignment.LEFT);
                }
                dataTable(document, table, numbers);
            }
            if (doc.footer() != null && !doc.footer().isBlank()) {
                XWPFParagraph footer = document.createParagraph();
                footer.setSpacingBefore(160);
                run(footer, doc.footer(), 9, false, MUTED, ParagraphAlignment.LEFT);
            }
            document.write(bos);
            return bos.toByteArray();
        }
    }

    public static byte[] pdf(ReportDoc doc) throws IOException {
        try (PDDocument document = new PDDocument()) {
            FontHold font = openFont(document);
            try {
                Drawer drawer = new Drawer(document, font.font());
                drawer.cover(doc);
                for (Table table : safeTables(doc)) {
                    drawer.section(table);
                }
                drawer.finish();
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                document.save(bos);
                return bos.toByteArray();
            } finally {
                font.close();
            }
        }
    }

    public static byte[] markdown(ReportDoc doc) {
        StringBuilder sb = new StringBuilder();
        HeadingNumbers numbers = new HeadingNumbers();
        sb.append("# ").append(mdInline(numbers.next(1, doc.title()))).append("\n\n");
        if (doc.subtitle() != null && !doc.subtitle().isBlank()) {
            sb.append(mdInline(doc.subtitle())).append("\n\n");
        }
        for (Pair pair : safe(doc.meta())) {
            sb.append("- **").append(mdInline(pair.label())).append("**：")
                    .append(mdInline(pair.value())).append('\n');
        }
        if (doc.meta() != null && !doc.meta().isEmpty()) {
            sb.append('\n');
        }
        for (Pair pair : safe(doc.metrics())) {
            sb.append("- **").append(mdInline(pair.label())).append("**：")
                    .append(mdInline(pair.value())).append('\n');
        }
        if (doc.metrics() != null && !doc.metrics().isEmpty()) {
            sb.append('\n');
        }
        for (Table table : safeTables(doc)) {
            sb.append("# ").append(mdInline(numbers.next(1, table.name()))).append("\n\n");
            if (table.summary() != null && !table.summary().isBlank()) {
                sb.append(mdInline(table.summary())).append("\n\n");
            }
            List<String> headers = table.headers() == null ? List.of() : table.headers();
            if (headers.isEmpty()) {
                continue;
            }
            if (headers.size() > 8) {
                int titleIdx = titleColumn(headers);
                for (String[] row : table.rows() == null ? List.<String[]>of() : table.rows()) {
                    sb.append("## ").append(mdInline(numbers.next(2, headingOf(row, titleIdx)))).append("\n\n");
                    for (Pair field : fieldsExcept(headers, row, -1)) {
                        sb.append("- **").append(mdInline(field.label())).append("**：")
                                .append(mdInline(field.value())).append('\n');
                    }
                    sb.append('\n');
                }
                if (table.total() != null && table.total().length > 1) {
                    sb.append("合计 ").append(mdInline(table.total()[1])).append(" 条\n\n");
                }
                continue;
            }
            sb.append("| ");
            for (String header : headers) {
                sb.append(mdInline(header)).append(" | ");
            }
            sb.append("\n| ");
            sb.append("--- | ".repeat(headers.size()));
            sb.append('\n');
            for (String[] row : table.rows() == null ? List.<String[]>of() : table.rows()) {
                appendMdRow(sb, row, headers.size());
            }
            if (table.total() != null) {
                appendMdRow(sb, table.total(), headers.size());
            }
            sb.append('\n');
        }
        if (doc.footer() != null && !doc.footer().isBlank()) {
            sb.append(mdInline(doc.footer())).append('\n');
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public static byte[] zip(List<NamedFile> files) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        try (ZipOutputStream zos = new ZipOutputStream(bos, StandardCharsets.UTF_8)) {
            for (NamedFile file : files) {
                ZipEntry entry = new ZipEntry(file.name());
                zos.putNextEntry(entry);
                zos.write(file.bytes());
                zos.closeEntry();
            }
        }
        return bos.toByteArray();
    }

    public record NamedFile(String name, byte[] bytes) {}

    private static void landscape(XWPFDocument document) {
        CTSectPr sectPr = document.getDocument().getBody().addNewSectPr();
        CTPageSz pageSz = sectPr.addNewPgSz();
        pageSz.setOrient(STPageOrientation.LANDSCAPE);
        pageSz.setW(BigInteger.valueOf(16838));
        pageSz.setH(BigInteger.valueOf(11906));
        CTPageMar mar = sectPr.addNewPgMar();
        mar.setTop(BigInteger.valueOf(680));
        mar.setBottom(BigInteger.valueOf(680));
        mar.setLeft(BigInteger.valueOf(720));
        mar.setRight(BigInteger.valueOf(720));
        mar.setHeader(BigInteger.valueOf(360));
        mar.setFooter(BigInteger.valueOf(360));
    }

    private static void ensureHeadingStyles(XWPFDocument document) {
        XWPFStyles styles = document.createStyles();
        if (styles.getStyle("Heading1") == null) {
            styles.addStyle(headingStyle("Heading1", "heading 1", 0, "1B3A5F", 44));
        }
        if (styles.getStyle("Heading2") == null) {
            styles.addStyle(headingStyle("Heading2", "heading 2", 1, "244A73", 32));
        }
    }

    private static XWPFStyle headingStyle(String styleId, String name, int outlineLevel, String color, int halfPoints) {
        CTStyle ct = CTStyle.Factory.newInstance();
        ct.setStyleId(styleId);
        CTString styleName = CTString.Factory.newInstance();
        styleName.setVal(name);
        ct.setName(styleName);
        CTDecimalNumber priority = CTDecimalNumber.Factory.newInstance();
        priority.setVal(BigInteger.valueOf(9L + outlineLevel));
        ct.setUiPriority(priority);
        ct.addNewUnhideWhenUsed();
        ct.addNewQFormat();
        CTPPrGeneral pPr = ct.addNewPPr();
        pPr.addNewOutlineLvl().setVal(BigInteger.valueOf(outlineLevel));
        CTRPr rPr = ct.addNewRPr();
        rPr.addNewB();
        rPr.addNewColor().setVal(color);
        rPr.addNewSz().setVal(BigInteger.valueOf(halfPoints));
        rPr.addNewSzCs().setVal(BigInteger.valueOf(halfPoints));
        CTFonts fonts = rPr.addNewRFonts();
        fonts.setAscii("微软雅黑");
        fonts.setHAnsi("微软雅黑");
        fonts.setEastAsia("微软雅黑");
        XWPFStyle style = new XWPFStyle(ct);
        style.setType(STStyleType.PARAGRAPH);
        return style;
    }

    /** level 1 = 一级标题「一.」，level 2 = 二级标题「1.1」，前一位跟随所属一级标题。 */
    private static void heading(XWPFDocument document, String text, int level, HeadingNumbers numbers) {
        boolean top = level <= 1;
        XWPFParagraph paragraph = document.createParagraph();
        paragraph.setStyle(top ? "Heading1" : "Heading2");
        var pPr = paragraph.getCTP().isSetPPr() ? paragraph.getCTP().getPPr() : paragraph.getCTP().addNewPPr();
        if (pPr.isSetOutlineLvl()) {
            pPr.getOutlineLvl().setVal(BigInteger.valueOf(top ? 0 : 1));
        } else {
            pPr.addNewOutlineLvl().setVal(BigInteger.valueOf(top ? 0 : 1));
        }
        paragraph.setSpacingBefore(top ? 240 : 180);
        paragraph.setSpacingAfter(80);
        run(paragraph, numbers.next(level, text), top ? 22 : 16, true,
                top ? NAVY : NAVY_MID, ParagraphAlignment.LEFT);
    }

    /** 一级用中文序号，二级用「所属一级的阿拉伯序号.本级序号」。 */
    static final class HeadingNumbers {
        private int h1;
        private int h2;

        String next(int level, String text) {
            String body = text == null || text.isBlank() ? "未命名" : text.trim();
            if (level <= 1) {
                h1++;
                h2 = 0;
                return chinese(h1) + ". " + body;
            }
            h2++;
            return Math.max(h1, 1) + "." + h2 + " " + body;
        }

        private static String chinese(int n) {
            String[] digit = {"", "一", "二", "三", "四", "五", "六", "七", "八", "九"};
            if (n <= 0) {
                return String.valueOf(n);
            }
            if (n < 10) {
                return digit[n];
            }
            if (n < 20) {
                return "十" + digit[n - 10];
            }
            if (n < 100) {
                int tens = n / 10;
                int ones = n % 10;
                return digit[tens] + "十" + (ones == 0 ? "" : digit[ones]);
            }
            return String.valueOf(n);
        }
    }

    private static void bannerTable(XWPFDocument document, String title, String subtitle) {
        XWPFTable table = document.createTable(subtitle.isBlank() ? 1 : 2, 1);
        prepareTable(table, new int[]{PAGE_CONTENT_DXA});
        paintCell(table.getRow(0).getCell(0), title, 18, true, WHITE, NAVY, ParagraphAlignment.CENTER, 120);
        if (!subtitle.isBlank()) {
            paintCell(table.getRow(1).getCell(0), subtitle, 11, false, WHITE, NAVY_MID, ParagraphAlignment.CENTER, 60);
        }
        spacer(document, 80);
    }

    private static void kvTable(XWPFDocument document, List<Pair> pairs) {
        if (pairs.isEmpty()) {
            return;
        }
        int rows = (pairs.size() + 1) / 2;
        XWPFTable table = document.createTable(rows, 4);
        int label = 1700;
        int value = (PAGE_CONTENT_DXA - label * 2) / 2;
        prepareTable(table, new int[]{label, value, label, value});
        for (int i = 0; i < rows; i++) {
            XWPFTableRow row = table.getRow(i);
            putKv(row, 0, pairAt(pairs, i * 2));
            putKv(row, 2, pairAt(pairs, i * 2 + 1));
        }
        spacer(document, 80);
    }

    private static void putKv(XWPFTableRow row, int start, Pair pair) {
        String label = pair == null ? "" : nullToEmpty(pair.label());
        String value = pair == null ? "" : nullToEmpty(pair.value());
        paintCell(row.getCell(start), label, 10, true, NAVY, LABEL_BG, ParagraphAlignment.LEFT, 40);
        paintCell(row.getCell(start + 1), value, 10, false, INK, WHITE, ParagraphAlignment.LEFT, 40);
    }

    private static void metricTable(XWPFDocument document, List<Pair> metrics) {
        if (metrics.isEmpty()) {
            return;
        }
        int cols = metrics.size();
        XWPFTable table = document.createTable(2, cols);
        int[] widths = new int[cols];
        int each = PAGE_CONTENT_DXA / cols;
        for (int i = 0; i < cols; i++) {
            widths[i] = i == cols - 1 ? PAGE_CONTENT_DXA - each * (cols - 1) : each;
        }
        prepareTable(table, widths);
        for (int i = 0; i < cols; i++) {
            Pair pair = metrics.get(i);
            paintCell(table.getRow(0).getCell(i), nullToEmpty(pair.label()), 10, true, WHITE, NAVY,
                    ParagraphAlignment.CENTER, 50);
            paintCell(table.getRow(1).getCell(i), nullToEmpty(pair.value()), 16, true, NAVY, METRIC_BG,
                    ParagraphAlignment.CENTER, 80);
        }
        spacer(document, 120);
    }

    private static void sectionBar(XWPFDocument document, String name, String summary) {
        XWPFTable table = document.createTable(summary == null || summary.isBlank() ? 1 : 2, 1);
        prepareTable(table, new int[]{PAGE_CONTENT_DXA});
        paintCell(table.getRow(0).getCell(0), nullToEmpty(name), 12, true, WHITE, NAVY, ParagraphAlignment.LEFT, 60);
        if (summary != null && !summary.isBlank()) {
            paintCell(table.getRow(1).getCell(0), summary, 9, false, MUTED, "F4F7FA", ParagraphAlignment.LEFT, 30);
        }
    }

    private static void dataTable(XWPFDocument document, Table table, HeadingNumbers numbers) {
        List<String> headers = table.headers() == null ? List.of() : table.headers();
        if (headers.isEmpty()) {
            return;
        }
        int cols = headers.size();
        if (cols > 8) {
            recordCards(document, table, headers, numbers);
            return;
        }
        XWPFTable grid = document.createTable(1, cols);
        int[] widths = columnDxa(table.widths(), cols);
        prepareTable(grid, widths);
        XWPFTableRow head = grid.getRow(0);
        head.setRepeatHeader(true);
        paintRow(head, headers.toArray(String[]::new), widths, 9, true, WHITE, NAVY, ParagraphAlignment.CENTER);
        List<String[]> rows = table.rows() == null ? List.of() : table.rows();
        for (int i = 0; i < rows.size(); i++) {
            XWPFTableRow row = grid.createRow();
            paintRow(row, rows.get(i), widths, 9, false, INK, i % 2 == 0 ? WHITE : ROW_ALT, ParagraphAlignment.LEFT);
        }
        if (table.total() != null) {
            paintRow(grid.createRow(), table.total(), widths, 9, true, NAVY, TOTAL_BG, ParagraphAlignment.LEFT);
        }
        spacer(document, 140);
    }

    /** 列太多时，每条漏洞用漏洞名称做二级标题，下面逐字段列出。 */
    private static void recordCards(XWPFDocument document, Table table, List<String> headers, HeadingNumbers numbers) {
        int titleIdx = titleColumn(headers);
        List<String[]> rows = table.rows() == null ? List.of() : table.rows();
        int[] widths = {2600, PAGE_CONTENT_DXA - 2600};
        for (String[] row : rows) {
            heading(document, headingOf(row, titleIdx), 2, numbers);
            List<Pair> fields = fieldsExcept(headers, row, -1);
            if (fields.isEmpty()) {
                continue;
            }
            XWPFTable body = document.createTable(fields.size(), 2);
            prepareTable(body, widths);
            for (int i = 0; i < fields.size(); i++) {
                Pair pair = fields.get(i);
                boolean alt = i % 2 == 1;
                paintCell(body.getRow(i).getCell(0), pair.label(), 10, true, NAVY,
                        alt ? "E4ECF4" : LABEL_BG, ParagraphAlignment.LEFT, 36);
                paintCell(body.getRow(i).getCell(1), pair.value(), 10, false, INK,
                        alt ? ROW_ALT : WHITE, ParagraphAlignment.LEFT, 36);
            }
            spacer(document, 40);
        }
        if (table.total() != null && table.total().length > 1) {
            XWPFParagraph total = document.createParagraph();
            run(total, "合计 " + nullToEmpty(table.total()[1]) + " 条", 10, true, NAVY, ParagraphAlignment.LEFT);
        }
        spacer(document, 80);
    }

    private static void paintRow(XWPFTableRow row, String[] values, int[] widths, int size, boolean bold,
                                 String color, String fill, ParagraphAlignment align) {
        for (int i = 0; i < widths.length; i++) {
            XWPFTableCell cell = row.getCell(i);
            if (cell == null) {
                cell = row.addNewTableCell();
            }
            CTTcPr tcPr = cellPr(cell);
            CTTblWidth cellW = tcPr.isSetTcW() ? tcPr.getTcW() : tcPr.addNewTcW();
            cellW.setType(STTblWidth.DXA);
            cellW.setW(BigInteger.valueOf(widths[i]));
            String text = values != null && i < values.length ? values[i] : "";
            paintCell(cell, text == null ? "" : text, size, bold, color, fill, align, 28);
        }
    }

    private static void paintCell(XWPFTableCell cell, String text, int size, boolean bold, String color, String fill,
                                  ParagraphAlignment align, int pad) {
        cell.setColor(fill);
        cell.setVerticalAlignment(XWPFTableCell.XWPFVertAlign.CENTER);
        while (cell.getParagraphs().size() > 0) {
            cell.removeParagraph(0);
        }
        XWPFParagraph paragraph = cell.addParagraph();
        paragraph.setAlignment(align);
        paragraph.setSpacingBefore(pad);
        paragraph.setSpacingAfter(pad);
        run(paragraph, text == null ? "" : text, size, bold, color, align);
    }

    private static void prepareTable(XWPFTable table, int[] widths) {
        CTTblPr pr = table.getCTTbl().getTblPr();
        if (pr == null) {
            pr = table.getCTTbl().addNewTblPr();
        }
        if (pr.isSetTblStyle()) {
            pr.unsetTblStyle();
        }
        CTTblWidth width = pr.isSetTblW() ? pr.getTblW() : pr.addNewTblW();
        width.setType(STTblWidth.DXA);
        width.setW(BigInteger.valueOf(PAGE_CONTENT_DXA));
        CTTblLayoutType layout = pr.isSetTblLayout() ? pr.getTblLayout() : pr.addNewTblLayout();
        layout.setType(STTblLayoutType.FIXED);
        CTTblBorders borders = pr.isSetTblBorders() ? pr.getTblBorders() : pr.addNewTblBorders();
        border(borders.isSetTop() ? borders.getTop() : borders.addNewTop());
        border(borders.isSetBottom() ? borders.getBottom() : borders.addNewBottom());
        border(borders.isSetLeft() ? borders.getLeft() : borders.addNewLeft());
        border(borders.isSetRight() ? borders.getRight() : borders.addNewRight());
        border(borders.isSetInsideH() ? borders.getInsideH() : borders.addNewInsideH());
        border(borders.isSetInsideV() ? borders.getInsideV() : borders.addNewInsideV());
        var grid = table.getCTTbl().getTblGrid() == null
                ? table.getCTTbl().addNewTblGrid()
                : table.getCTTbl().getTblGrid();
        while (grid.sizeOfGridColArray() > 0) {
            grid.removeGridCol(0);
        }
        for (int col : widths) {
            CTTblGridCol item = grid.addNewGridCol();
            item.setW(BigInteger.valueOf(col));
        }
        for (XWPFTableRow row : table.getRows()) {
            for (int i = 0; i < row.getTableCells().size() && i < widths.length; i++) {
                CTTcPr tcPr = cellPr(row.getCell(i));
                CTTblWidth cellW = tcPr.isSetTcW() ? tcPr.getTcW() : tcPr.addNewTcW();
                cellW.setType(STTblWidth.DXA);
                cellW.setW(BigInteger.valueOf(widths[i]));
            }
        }
    }

    private static CTTcPr cellPr(XWPFTableCell cell) {
        if (cell.getCTTc().getTcPr() == null) {
            cell.getCTTc().addNewTcPr();
        }
        return cell.getCTTc().getTcPr();
    }

    private static void border(CTBorder border) {
        border.setVal(STBorder.SINGLE);
        border.setSz(BigInteger.valueOf(4));
        border.setColor(LINE);
    }

    private static int[] columnDxa(int[] weights, int cols) {
        int[] out = new int[cols];
        int sum = 0;
        if (weights != null) {
            for (int i = 0; i < cols && i < weights.length; i++) {
                sum += Math.max(weights[i], 1);
            }
        }
        if (sum <= 0) {
            int each = PAGE_CONTENT_DXA / cols;
            for (int i = 0; i < cols; i++) {
                out[i] = i == cols - 1 ? PAGE_CONTENT_DXA - each * (cols - 1) : each;
            }
            return out;
        }
        int used = 0;
        for (int i = 0; i < cols; i++) {
            int weight = weights != null && i < weights.length ? Math.max(weights[i], 1) : 1;
            out[i] = i == cols - 1 ? PAGE_CONTENT_DXA - used : PAGE_CONTENT_DXA * weight / sum;
            used += out[i];
        }
        return out;
    }

    private static void spacer(XWPFDocument document, int before) {
        XWPFParagraph paragraph = document.createParagraph();
        paragraph.setSpacingBefore(before);
        paragraph.setSpacingAfter(0);
        run(paragraph, "", 2, false, WHITE, ParagraphAlignment.LEFT);
    }

    private static Pair pairAt(List<Pair> pairs, int index) {
        return index >= 0 && index < pairs.size() ? pairs.get(index) : null;
    }

    private static int titleColumn(List<String> headers) {
        for (String name : List.of("漏洞名称", "标题")) {
            for (int i = 0; i < headers.size(); i++) {
                if (name.equals(headers.get(i))) {
                    return i;
                }
            }
        }
        return 0;
    }

    private static String headingOf(String[] row, int titleIdx) {
        String title = cellAt(row, titleIdx);
        return title.isBlank() || "—".equals(title) ? "（无漏洞名称）" : title;
    }

    private static List<Pair> fieldsExcept(List<String> headers, String[] row, int skip) {
        List<Pair> fields = new java.util.ArrayList<>();
        for (int i = 0; i < headers.size(); i++) {
            if (i == skip) {
                continue;
            }
            String value = cellAt(row, i);
            fields.add(new Pair(headers.get(i), value.isBlank() ? "—" : value));
        }
        return fields;
    }

    private static String cellAt(String[] row, int index) {
        if (row == null || index < 0 || index >= row.length || row[index] == null) {
            return "";
        }
        return row[index].replace("\r", " ").replace("\n", " ").trim();
    }

    private static void run(XWPFParagraph paragraph, String text, int size, boolean bold, String color,
                            ParagraphAlignment align) {
        paragraph.setAlignment(align);
        XWPFRun run = paragraph.createRun();
        run.setFontFamily("微软雅黑");
        run.setFontSize(size);
        run.setBold(bold);
        run.setColor(color);
        run.setText(text == null ? "" : text);
        CTRPr rPr = run.getCTR().isSetRPr() ? run.getCTR().getRPr() : run.getCTR().addNewRPr();
        CTFonts fonts = rPr.sizeOfRFontsArray() > 0 ? rPr.getRFontsArray(0) : rPr.addNewRFonts();
        fonts.setAscii("微软雅黑");
        fonts.setHAnsi("微软雅黑");
        fonts.setEastAsia("微软雅黑");
        fonts.setCs("微软雅黑");
    }

    private static void appendMdRow(StringBuilder sb, String[] row, int cols) {
        sb.append("| ");
        for (int i = 0; i < cols; i++) {
            String text = row != null && i < row.length ? row[i] : "";
            sb.append(mdInline(text)).append(" | ");
        }
        sb.append('\n');
    }

    private static String mdInline(String text) {
        if (text == null) {
            return "";
        }
        return text.replace("\r", " ").replace("\n", " ").replace("|", "\\|");
    }

    private static String nullToEmpty(String text) {
        return text == null ? "" : text;
    }

    private static <T> List<T> safe(List<T> list) {
        return list == null ? List.of() : list;
    }

    private static List<Table> safeTables(ReportDoc doc) {
        return doc.tables() == null ? List.of() : doc.tables();
    }

    private static FontHold openFont(PDDocument document) throws IOException {
        File hei = new File("C:/Windows/Fonts/simhei.ttf");
        if (hei.isFile()) {
            return new FontHold(PDType0Font.load(document, hei), null);
        }
        File yahei = new File("C:/Windows/Fonts/msyh.ttc");
        if (yahei.isFile()) {
            TrueTypeCollection collection = new TrueTypeCollection(yahei);
            TrueTypeFont ttf = collection.getFontByName("MicrosoftYaHei");
            if (ttf == null) {
                collection.close();
                throw new IOException("未找到微软雅黑，无法导出 PDF");
            }
            return new FontHold(PDType0Font.load(document, ttf, true), collection);
        }
        throw new IOException("服务器未找到中文字体，无法导出 PDF");
    }

    private record FontHold(PDFont font, TrueTypeCollection collection) implements Closeable {
        @Override
        public void close() throws IOException {
            if (collection != null) {
                collection.close();
            }
        }
    }

    private static final class Drawer {
        private static final float MARGIN = 32f;
        private static final float BOTTOM = 36f;
        private final PDDocument document;
        private final PDFont font;
        private final PDRectangle pageSize = new PDRectangle(841.89f, 595.28f);
        private final float width = pageSize.getWidth() - MARGIN * 2;
        private PDPageContentStream stream;
        private PDPage page;
        private PDDocumentOutline outline;
        private final HeadingNumbers numbers = new HeadingNumbers();
        private PDOutlineItem sectionItem;
        private float y;
        private int pageNo;

        private Drawer(PDDocument document, PDFont font) throws IOException {
            this.document = document;
            this.font = font;
            this.outline = new PDDocumentOutline();
            document.getDocumentCatalog().setDocumentOutline(outline);
            nextPage(false);
        }

        private void bookmark(String title, boolean child) {
            PDOutlineItem item = new PDOutlineItem();
            item.setTitle(title == null || title.isBlank() ? "未命名" : title);
            PDPageXYZDestination dest = new PDPageXYZDestination();
            dest.setPage(page);
            dest.setLeft((int) MARGIN);
            dest.setTop((int) Math.max(0, y));
            item.setDestination(dest);
            if (child && sectionItem != null) {
                sectionItem.addLast(item);
                sectionItem.openNode();
            } else {
                outline.addLast(item);
                sectionItem = item;
            }
            outline.openNode();
        }

        private void cover(ReportDoc doc) throws IOException {
            float titleH = 36f;
            float subH = doc.subtitle() == null || doc.subtitle().isBlank() ? 0 : 20f;
            fill(MARGIN, y - titleH - subH, width, titleH + subH, 27, 58, 95);
            if (subH > 0) {
                fill(MARGIN, y - titleH - subH, width, subH, 36, 74, 115);
                text(MARGIN, y - titleH - subH + 6, width, nullToEmpty(doc.subtitle()), 10, 255, 255, 255, true);
            }
            String title = numbers.next(1, nullToEmpty(doc.title()));
            text(MARGIN, y - titleH + 10, width, title, 16, 255, 255, 255, true);
            bookmark(title, false);
            y -= titleH + subH + 12;
            kvGrid(safe(doc.meta()));
            metricCards(safe(doc.metrics()));
            if (doc.footer() != null && !doc.footer().isBlank()) {
                y -= 4;
                text(MARGIN, y - 12, width, doc.footer(), 8, 91, 107, 124, false);
                y -= 16;
            }
        }

        private void kvGrid(List<Pair> pairs) throws IOException {
            if (pairs.isEmpty()) {
                return;
            }
            float rowH = 20f;
            float labelW = 92f;
            float valueW = (width - 8) / 2 - labelW;
            int rows = (pairs.size() + 1) / 2;
            for (int i = 0; i < rows; i++) {
                ensure(rowH + 2);
                float x = MARGIN;
                drawKv(x, y - rowH, labelW, valueW, rowH, pairAt(pairs, i * 2));
                drawKv(x + labelW + valueW + 8, y - rowH, labelW, valueW, rowH, pairAt(pairs, i * 2 + 1));
                y -= rowH;
            }
            y -= 10;
        }

        private void drawKv(float x, float bottom, float labelW, float valueW, float h, Pair pair) throws IOException {
            fill(x, bottom, labelW, h, 238, 243, 248);
            fill(x + labelW, bottom, valueW, h, 255, 255, 255);
            strokeRect(x, bottom, labelW + valueW, h);
            String label = pair == null ? "" : nullToEmpty(pair.label());
            String value = pair == null ? "" : nullToEmpty(pair.value());
            text(x + 6, bottom + 5, labelW - 10, label, 9, 27, 58, 95, false);
            text(x + labelW + 6, bottom + 5, valueW - 10, value, 9, 31, 42, 55, false);
        }

        private void metricCards(List<Pair> metrics) throws IOException {
            if (metrics.isEmpty()) {
                return;
            }
            float gap = 8f;
            float cardW = (width - gap * (metrics.size() - 1)) / metrics.size();
            float h = 42f;
            ensure(h + 8);
            float x = MARGIN;
            for (Pair pair : metrics) {
                fill(x, y - h, cardW, h - 16, 232, 240, 248);
                fill(x, y - 16, cardW, 16, 27, 58, 95);
                strokeRect(x, y - h, cardW, h);
                text(x, y - 12, cardW, nullToEmpty(pair.label()), 8, 255, 255, 255, true);
                text(x, y - h + 8, cardW, nullToEmpty(pair.value()), 12, 27, 58, 95, true);
                x += cardW + gap;
            }
            y -= h + 14;
        }

        private void section(Table table) throws IOException {
            List<String> headers = table.headers() == null ? List.of() : table.headers();
            if (headers.isEmpty()) {
                return;
            }
            float bar = 22f;
            ensure(bar + 18);
            String title = numbers.next(1, nullToEmpty(table.name()));
            bookmark(title, false);
            fill(MARGIN, y - bar, width, bar, 27, 58, 95);
            text(MARGIN + 8, y - 15, width - 16, title, 11, 255, 255, 255, false);
            y -= bar;
            if (table.summary() != null && !table.summary().isBlank()) {
                float sub = 16f;
                fill(MARGIN, y - sub, width, sub, 244, 247, 250);
                text(MARGIN + 8, y - 12, width - 16, table.summary(), 8, 91, 107, 124, false);
                y -= sub;
            }
            if (headers.size() > 8) {
                recordCards(table, headers);
                return;
            }
            float[] widths = columnWidths(table.widths(), headers.size());
            drawDataRow(headers.toArray(String[]::new), widths, true, false);
            List<String[]> rows = table.rows() == null ? List.of() : table.rows();
            for (int i = 0; i < rows.size(); i++) {
                if (y - 18 < BOTTOM) {
                    nextPage(true);
                    drawDataRow(headers.toArray(String[]::new), widths, true, false);
                }
                drawDataRow(rows.get(i), widths, false, i % 2 == 1);
            }
            if (table.total() != null) {
                if (y - 18 < BOTTOM) {
                    nextPage(true);
                    drawDataRow(headers.toArray(String[]::new), widths, true, false);
                }
                drawDataRow(table.total(), widths, false, false, true);
            }
            y -= 14;
        }

        private void recordCards(Table table, List<String> headers) throws IOException {
            int titleIdx = titleColumn(headers);
            List<String[]> rows = table.rows() == null ? List.of() : table.rows();
            for (String[] row : rows) {
                ensure(24);
                String heading = numbers.next(2, headingOf(row, titleIdx));
                bookmark(heading, true);
                fill(MARGIN, y - 22, width, 22, 36, 74, 115);
                text(MARGIN + 8, y - 16, width - 16, heading, 11, 255, 255, 255, false);
                y -= 22;
                for (Pair field : fieldsExcept(headers, row, -1)) {
                    drawField(field);
                }
                y -= 10;
            }
            if (table.total() != null && table.total().length > 1) {
                ensure(16);
                text(MARGIN, y - 12, width, "合计 " + nullToEmpty(table.total()[1]) + " 条", 9, 27, 58, 95, false);
                y -= 18;
            }
        }

        private void drawField(Pair field) throws IOException {
            float labelW = 88f;
            float valueW = width - labelW;
            List<String> lines = wrap(nullToEmpty(field.value()), 9, valueW - 12);
            float h = Math.max(18f, lines.size() * 12f + 6f);
            ensure(h);
            float bottom = y - h;
            fill(MARGIN, bottom, labelW, h, 238, 243, 248);
            fill(MARGIN + labelW, bottom, valueW, h, 255, 255, 255);
            strokeRect(MARGIN, bottom, width, h);
            text(MARGIN + 6, bottom + h - 14, labelW - 10, nullToEmpty(field.label()), 8, 27, 58, 95, false);
            float baseline = bottom + h - 14;
            for (String line : lines) {
                text(MARGIN + labelW + 6, baseline, valueW - 12, line, 9, 31, 42, 55, false);
                baseline -= 12;
            }
            y = bottom;
        }

        private List<String> wrap(String text, float size, float maxWidth) throws IOException {
            String value = text == null ? "" : text.replace("\r", " ").replace("\n", " ").trim();
            if (value.isEmpty()) {
                return List.of("—");
            }
            List<String> lines = new java.util.ArrayList<>();
            int start = 0;
            while (start < value.length() && lines.size() < 30) {
                int fitEnd = start;
                int end = start + 1;
                while (end <= value.length() && textWidth(value.substring(start, end), size) <= maxWidth) {
                    fitEnd = end;
                    end++;
                }
                if (fitEnd == start) {
                    fitEnd = Math.min(value.length(), start + 1);
                }
                if (lines.size() == 29 && fitEnd < value.length()) {
                    lines.add(fit(value.substring(start), size, maxWidth));
                    break;
                }
                lines.add(value.substring(start, fitEnd));
                start = fitEnd;
            }
            return lines;
        }

        private void drawDataRow(String[] values, float[] widths, boolean header, boolean alt) throws IOException {
            drawDataRow(values, widths, header, alt, false);
        }

        private void drawDataRow(String[] values, float[] widths, boolean header, boolean alt, boolean total)
                throws IOException {
            float h = 18f;
            float x = MARGIN;
            for (int i = 0; i < widths.length; i++) {
                if (header) {
                    fill(x, y - h, widths[i], h, 27, 58, 95);
                } else if (total) {
                    fill(x, y - h, widths[i], h, 201, 220, 238);
                } else if (alt) {
                    fill(x, y - h, widths[i], h, 243, 246, 250);
                } else {
                    fill(x, y - h, widths[i], h, 255, 255, 255);
                }
                strokeRect(x, y - h, widths[i], h);
                String text = values != null && i < values.length && values[i] != null ? values[i] : "";
                int r = header ? 255 : 31;
                int g = header ? 255 : 42;
                int b = header ? 255 : 55;
                text(x + 3, y - h + 5, widths[i] - 6, text.replace("\r", " ").replace("\n", " "),
                        header ? 8 : 8, r, g, b, header);
                x += widths[i];
            }
            y -= h;
        }

        private void ensure(float needed) throws IOException {
            if (y - needed < BOTTOM) {
                nextPage(true);
            }
        }

        private void fill(float x, float bottom, float w, float h, int r, int g, int b) throws IOException {
            stream.setNonStrokingColor(r, g, b);
            stream.addRect(x, bottom, w, h);
            stream.fill();
        }

        private void strokeRect(float x, float bottom, float w, float h) throws IOException {
            stream.setStrokingColor(197, 208, 220);
            stream.setLineWidth(0.4f);
            stream.addRect(x, bottom, w, h);
            stream.stroke();
        }

        private void text(float x, float baseline, float maxWidth, String value, float size,
                          int r, int g, int b, boolean center) throws IOException {
            String shown = fit(value == null ? "" : value, size, maxWidth);
            float drawX = x;
            if (center) {
                drawX = x + Math.max(0, (maxWidth - textWidth(shown, size)) / 2f);
            }
            stream.setNonStrokingColor(r, g, b);
            stream.beginText();
            stream.setFont(font, size);
            stream.newLineAtOffset(drawX, baseline);
            stream.showText(shown);
            stream.endText();
        }

        private float[] columnWidths(int[] weights, int cols) {
            float[] out = new float[cols];
            int sum = 0;
            if (weights != null) {
                for (int i = 0; i < cols && i < weights.length; i++) {
                    sum += Math.max(weights[i], 1);
                }
            }
            if (sum <= 0) {
                float each = width / cols;
                for (int i = 0; i < cols; i++) {
                    out[i] = each;
                }
                return out;
            }
            float used = 0;
            for (int i = 0; i < cols; i++) {
                int weight = weights != null && i < weights.length ? Math.max(weights[i], 1) : 1;
                out[i] = i == cols - 1 ? width - used : width * weight / sum;
                used += out[i];
            }
            return out;
        }

        private String fit(String text, float size, float maxWidth) throws IOException {
            if (text == null || text.isEmpty()) {
                return "";
            }
            if (textWidth(text, size) <= maxWidth) {
                return text;
            }
            String ellipsis = "...";
            int end = text.length();
            while (end > 0 && textWidth(text.substring(0, end) + ellipsis, size) > maxWidth) {
                end--;
            }
            return (end <= 0 ? "" : text.substring(0, end)) + ellipsis;
        }

        private float textWidth(String text, float size) throws IOException {
            try {
                return font.getStringWidth(text) / 1000f * size;
            } catch (IllegalArgumentException ex) {
                return maxWidthFallback(text, size);
            }
        }

        private float maxWidthFallback(String text, float size) {
            return text.length() * size;
        }

        private void nextPage(boolean continued) throws IOException {
            if (stream != null) {
                stream.close();
            }
            pageNo++;
            page = new PDPage(pageSize);
            document.addPage(page);
            stream = new PDPageContentStream(document, page);
            y = pageSize.getHeight() - MARGIN;
            if (continued) {
                text(MARGIN, 16, width, "补阙  ·  第 " + pageNo + " 页", 8, 91, 107, 124, false);
            }
        }

        private void finish() throws IOException {
            if (stream != null) {
                text(MARGIN, 16, width, "补阙  ·  第 " + pageNo + " 页", 8, 91, 107, 124, false);
                stream.close();
                stream = null;
            }
        }
    }
}
