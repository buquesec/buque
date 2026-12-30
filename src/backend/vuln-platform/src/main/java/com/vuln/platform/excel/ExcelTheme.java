package com.vuln.platform.excel;

import org.apache.poi.ss.usermodel.BorderStyle;
import org.apache.poi.ss.usermodel.FillPatternType;
import org.apache.poi.ss.usermodel.HorizontalAlignment;
import org.apache.poi.ss.usermodel.VerticalAlignment;
import org.apache.poi.ss.util.CellRangeAddress;
import org.apache.poi.xssf.usermodel.DefaultIndexedColorMap;
import org.apache.poi.xssf.usermodel.XSSFCell;
import org.apache.poi.xssf.usermodel.XSSFCellStyle;
import org.apache.poi.xssf.usermodel.XSSFColor;
import org.apache.poi.xssf.usermodel.XSSFFont;
import org.apache.poi.xssf.usermodel.XSSFRow;
import org.apache.poi.xssf.usermodel.XSSFSheet;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;

import java.util.List;

/**
 * Excel 视觉主题：深蓝横幅、白字表头、斑马行，对齐业务报告封面/明细表样式。
 */
public final class ExcelTheme {

    public record Kv(String label, String value) {}

    public record Metric(String label, String value) {}

    private static final byte[] NAVY = rgb(0x1B, 0x3A, 0x5F);
    private static final byte[] NAVY_MID = rgb(0x24, 0x4A, 0x73);
    private static final byte[] WHITE = rgb(0xFF, 0xFF, 0xFF);
    private static final byte[] INK = rgb(0x1F, 0x2A, 0x37);
    private static final byte[] MUTED = rgb(0x5B, 0x6B, 0x7C);
    private static final byte[] LABEL_BG = rgb(0xEE, 0xF3, 0xF8);
    private static final byte[] ROW_ALT = rgb(0xF3, 0xF6, 0xFA);
    private static final byte[] TOTAL_BG = rgb(0xC9, 0xDC, 0xEE);
    private static final byte[] BORDER = rgb(0xC5, 0xD0, 0xDC);
    private static final String FONT = "微软雅黑";

    private final XSSFWorkbook wb;
    private final XSSFCellStyle bannerTitle;
    private final XSSFCellStyle bannerSub;
    private final XSSFCellStyle sectionTitle;
    private final XSSFCellStyle sectionSub;
    private final XSSFCellStyle kvLabel;
    private final XSSFCellStyle kvValue;
    private final XSSFCellStyle kvLabelAlt;
    private final XSSFCellStyle kvValueAlt;
    private final XSSFCellStyle metricHead;
    private final XSSFCellStyle metricValue;
    private final XSSFCellStyle tableHead;
    private final XSSFCellStyle body;
    private final XSSFCellStyle bodyAlt;
    private final XSSFCellStyle total;
    private final XSSFCellStyle footer;
    private final XSSFCellStyle tipIndex;
    private final XSSFCellStyle tipText;

    private ExcelTheme(XSSFWorkbook wb) {
        this.wb = wb;
        XSSFFont whiteBold18 = font(wb, FONT, 18, true, WHITE);
        XSSFFont white11 = font(wb, FONT, 11, false, WHITE);
        XSSFFont whiteBold11 = font(wb, FONT, 11, true, WHITE);
        XSSFFont whiteBold12 = font(wb, FONT, 12, true, WHITE);
        XSSFFont ink10 = font(wb, FONT, 10, false, INK);
        XSSFFont inkBold10 = font(wb, FONT, 10, true, INK);
        XSSFFont inkBold14 = font(wb, FONT, 14, true, INK);
        XSSFFont muted10 = font(wb, FONT, 10, false, MUTED);
        XSSFFont navyBold10 = font(wb, FONT, 10, true, NAVY);

        bannerTitle = fill(wb, NAVY, whiteBold18, HorizontalAlignment.CENTER, true);
        bannerSub = fill(wb, NAVY_MID, white11, HorizontalAlignment.CENTER, true);
        sectionTitle = fill(wb, NAVY, whiteBold12, HorizontalAlignment.LEFT, true);
        sectionSub = fill(wb, rgb(0xF4, 0xF7, 0xFA), muted10, HorizontalAlignment.LEFT, true);
        kvLabel = bordered(fill(wb, LABEL_BG, navyBold10, HorizontalAlignment.LEFT, false));
        kvValue = bordered(fill(wb, WHITE, ink10, HorizontalAlignment.LEFT, true));
        kvLabelAlt = bordered(fill(wb, rgb(0xE4, 0xEC, 0xF4), navyBold10, HorizontalAlignment.LEFT, false));
        kvValueAlt = bordered(fill(wb, ROW_ALT, ink10, HorizontalAlignment.LEFT, true));
        metricHead = fill(wb, NAVY, whiteBold11, HorizontalAlignment.CENTER, true);
        metricValue = bordered(fill(wb, rgb(0xE8, 0xF0, 0xF8), inkBold14, HorizontalAlignment.CENTER, true));
        tableHead = bordered(fill(wb, NAVY, whiteBold11, HorizontalAlignment.CENTER, true));
        body = bordered(fill(wb, WHITE, ink10, HorizontalAlignment.LEFT, true));
        bodyAlt = bordered(fill(wb, ROW_ALT, ink10, HorizontalAlignment.LEFT, true));
        total = bordered(fill(wb, TOTAL_BG, inkBold10, HorizontalAlignment.LEFT, true));
        footer = fill(wb, WHITE, muted10, HorizontalAlignment.LEFT, true);
        tipIndex = bordered(fill(wb, LABEL_BG, navyBold10, HorizontalAlignment.CENTER, false));
        tipText = bordered(fill(wb, WHITE, ink10, HorizontalAlignment.LEFT, true));
        body.setVerticalAlignment(VerticalAlignment.CENTER);
        bodyAlt.setVerticalAlignment(VerticalAlignment.CENTER);
        total.setVerticalAlignment(VerticalAlignment.CENTER);
        tableHead.setVerticalAlignment(VerticalAlignment.CENTER);
    }

    public static ExcelTheme of(XSSFWorkbook wb) {
        return new ExcelTheme(wb);
    }

    public void writeCover(XSSFSheet sheet, String title, String subtitle,
                           List<Kv> meta, List<Metric> metrics, String footerText) {
        sheet.setDisplayGridlines(false);
        sheet.setDefaultRowHeightInPoints(20);
        sheet.setColumnWidth(0, 5200);
        sheet.setColumnWidth(1, 7200);
        sheet.setColumnWidth(2, 5200);
        sheet.setColumnWidth(3, 7200);

        XSSFRow titleRow = sheet.createRow(0);
        titleRow.setHeightInPoints(36);
        cell(titleRow, 0, title == null ? "" : title, bannerTitle);
        for (int i = 1; i <= 3; i++) {
            cell(titleRow, i, "", bannerTitle);
        }
        merge(sheet, 0, 0, 0, 3);

        XSSFRow subRow = sheet.createRow(1);
        subRow.setHeightInPoints(22);
        cell(subRow, 0, subtitle == null ? "" : subtitle, bannerSub);
        for (int i = 1; i <= 3; i++) {
            cell(subRow, i, "", bannerSub);
        }
        merge(sheet, 1, 1, 0, 3);

        XSSFRow bar = sheet.createRow(2);
        bar.setHeightInPoints(6);
        for (int i = 0; i <= 3; i++) {
            cell(bar, i, "", bannerTitle);
        }
        merge(sheet, 2, 2, 0, 3);

        int r = 4;
        if (meta != null) {
            boolean alt = false;
            for (Kv kv : meta) {
                XSSFRow row = sheet.createRow(r);
                row.setHeightInPoints(22);
                XSSFCellStyle lab = alt ? kvLabelAlt : kvLabel;
                XSSFCellStyle val = alt ? kvValueAlt : kvValue;
                cell(row, 0, dash(kv.label()), lab);
                cell(row, 1, dash(kv.value()), val);
                cell(row, 2, "", val);
                cell(row, 3, "", val);
                merge(sheet, r, r, 1, 3);
                alt = !alt;
                r++;
            }
        }

        if (metrics != null && !metrics.isEmpty()) {
            r++;
            XSSFRow head = sheet.createRow(r);
            head.setHeightInPoints(22);
            cell(head, 0, "关键指标", sectionTitle);
            for (int i = 1; i <= 3; i++) {
                cell(head, i, "", sectionTitle);
            }
            merge(sheet, r, r, 0, 3);
            r++;
            for (int i = 0; i < metrics.size(); i += 2) {
                Metric a = metrics.get(i);
                Metric b = i + 1 < metrics.size() ? metrics.get(i + 1) : new Metric("", "");
                XSSFRow h = sheet.createRow(r);
                h.setHeightInPoints(20);
                cell(h, 0, dash(a.label()), metricHead);
                cell(h, 1, "", metricHead);
                cell(h, 2, dash(b.label()), metricHead);
                cell(h, 3, "", metricHead);
                merge(sheet, r, r, 0, 1);
                merge(sheet, r, r, 2, 3);
                r++;
                XSSFRow v = sheet.createRow(r);
                v.setHeightInPoints(28);
                cell(v, 0, dash(a.value()), metricValue);
                cell(v, 1, "", metricValue);
                cell(v, 2, dash(b.value()), metricValue);
                cell(v, 3, "", metricValue);
                merge(sheet, r, r, 0, 1);
                merge(sheet, r, r, 2, 3);
                r++;
            }
        }

        if (footerText != null && !footerText.isBlank()) {
            r += 2;
            XSSFRow f = sheet.createRow(r);
            cell(f, 0, footerText, footer);
            for (int i = 1; i <= 3; i++) {
                cell(f, i, "", footer);
            }
            merge(sheet, r, r, 0, 3);
        }
    }

    /** @return 冻结行数（表头下一行） */
    public int writeTable(XSSFSheet sheet, String sectionTitleText, String sectionSubText,
                          List<String> headers, List<String[]> rows, String[] totalRow, int[] widths) {
        sheet.setDisplayGridlines(false);
        int cols = headers.size();
        if (widths != null) {
            for (int i = 0; i < Math.min(cols, widths.length); i++) {
                sheet.setColumnWidth(i, widths[i]);
            }
        } else {
            for (int i = 0; i < cols; i++) {
                sheet.setColumnWidth(i, 4200);
            }
        }

        int r = 0;
        XSSFRow banner = sheet.createRow(r);
        banner.setHeightInPoints(26);
        fillRow(banner, cols, sectionTitle, sectionTitleText);
        merge(sheet, r, r, 0, Math.max(cols - 1, 0));
        r++;

        if (sectionSubText != null && !sectionSubText.isBlank()) {
            XSSFRow sub = sheet.createRow(r);
            sub.setHeightInPoints(18);
            fillRow(sub, cols, sectionSub, sectionSubText);
            merge(sheet, r, r, 0, Math.max(cols - 1, 0));
            r++;
        }

        XSSFRow head = sheet.createRow(r);
        head.setHeightInPoints(22);
        for (int i = 0; i < cols; i++) {
            cell(head, i, headers.get(i), tableHead);
        }
        int headerRow = r;
        r++;

        int seq = 0;
        for (String[] vals : rows) {
            XSSFRow row = sheet.createRow(r++);
            row.setHeightInPoints(18);
            XSSFCellStyle st = seq % 2 == 0 ? body : bodyAlt;
            for (int i = 0; i < cols; i++) {
                String v = i < vals.length ? vals[i] : "";
                cell(row, i, v == null ? "" : v, st);
            }
            seq++;
        }
        if (totalRow != null) {
            XSSFRow row = sheet.createRow(r);
            row.setHeightInPoints(20);
            for (int i = 0; i < cols; i++) {
                String v = i < totalRow.length ? totalRow[i] : "";
                cell(row, i, v == null ? "" : v, total);
            }
        }
        sheet.createFreezePane(0, headerRow + 1);
        sheet.setAutoFilter(new CellRangeAddress(headerRow, headerRow + Math.max(rows.size(), 1), 0, Math.max(cols - 1, 0)));
        return headerRow + 1;
    }

    public void writeInstructions(XSSFSheet sheet, String title, String subtitle, String[] tips) {
        sheet.setDisplayGridlines(false);
        sheet.setColumnWidth(0, 1800);
        sheet.setColumnWidth(1, 16000);
        XSSFRow titleRow = sheet.createRow(0);
        titleRow.setHeightInPoints(32);
        cell(titleRow, 0, title, bannerTitle);
        cell(titleRow, 1, "", bannerTitle);
        merge(sheet, 0, 0, 0, 1);
        XSSFRow sub = sheet.createRow(1);
        sub.setHeightInPoints(20);
        cell(sub, 0, subtitle, bannerSub);
        cell(sub, 1, "", bannerSub);
        merge(sheet, 1, 1, 0, 1);
        int r = 3;
        for (int i = 0; i < tips.length; i++) {
            XSSFRow row = sheet.createRow(r++);
            row.setHeightInPoints(22);
            cell(row, 0, String.valueOf(i + 1), tipIndex);
            cell(row, 1, tips[i], tipText);
        }
    }

    public XSSFWorkbook workbook() {
        return wb;
    }

    private static void fillRow(XSSFRow row, int cols, XSSFCellStyle style, String text) {
        for (int i = 0; i < cols; i++) {
            cell(row, i, i == 0 ? text : "", style);
        }
    }

    private static XSSFCell cell(XSSFRow row, int col, String text, XSSFCellStyle style) {
        XSSFCell c = row.getCell(col);
        if (c == null) {
            c = row.createCell(col);
        }
        c.setCellValue(text == null ? "" : text);
        c.setCellStyle(style);
        return c;
    }

    private static void merge(XSSFSheet sheet, int r1, int r2, int c1, int c2) {
        if (c2 > c1 || r2 > r1) {
            sheet.addMergedRegion(new CellRangeAddress(r1, r2, c1, c2));
        }
    }

    private static String dash(String s) {
        return s == null || s.isBlank() ? "—" : s;
    }

    private static XSSFFont font(XSSFWorkbook wb, String name, int size, boolean bold, byte[] color) {
        XSSFFont f = wb.createFont();
        f.setFontName(name);
        f.setFontHeightInPoints((short) size);
        f.setBold(bold);
        f.setColor(color(color));
        return f;
    }

    private static XSSFCellStyle fill(XSSFWorkbook wb, byte[] bg, XSSFFont font,
                                      HorizontalAlignment align, boolean wrap) {
        XSSFCellStyle s = wb.createCellStyle();
        s.setFillForegroundColor(color(bg));
        s.setFillPattern(FillPatternType.SOLID_FOREGROUND);
        s.setFont(font);
        s.setAlignment(align);
        s.setVerticalAlignment(VerticalAlignment.CENTER);
        s.setWrapText(wrap);
        return s;
    }

    private static XSSFCellStyle bordered(XSSFCellStyle s) {
        XSSFColor b = color(BORDER);
        s.setBorderTop(BorderStyle.THIN);
        s.setBorderBottom(BorderStyle.THIN);
        s.setBorderLeft(BorderStyle.THIN);
        s.setBorderRight(BorderStyle.THIN);
        s.setTopBorderColor(b);
        s.setBottomBorderColor(b);
        s.setLeftBorderColor(b);
        s.setRightBorderColor(b);
        return s;
    }

    private static XSSFColor color(byte[] rgb) {
        return new XSSFColor(rgb, new DefaultIndexedColorMap());
    }

    private static byte[] rgb(int r, int g, int b) {
        return new byte[]{(byte) r, (byte) g, (byte) b};
    }
}
