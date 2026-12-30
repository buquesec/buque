package com.vuln.platform.service.ai;

import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.text.PDFTextStripper;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.DataFormatter;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.apache.poi.xwpf.extractor.XWPFWordExtractor;
import org.apache.poi.xwpf.usermodel.XWPFDocument;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

import java.io.ByteArrayInputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/** Pull plain text from PDF / Word / Excel / text for bulletin extract. */
public final class DocumentTextExtractor {

    public static final int MAX_CHARS = 24_000;
    public static final int MAX_BYTES = 20 * 1024 * 1024;

    private DocumentTextExtractor() {
    }

    public static String extract(String filename, byte[] bytes) {
        if (bytes == null || bytes.length == 0) {
            return "";
        }
        if (bytes.length > MAX_BYTES) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "文件超过 20MB，请裁剪后重试或粘贴正文");
        }
        String name = filename == null ? "" : filename.toLowerCase(Locale.ROOT);
        try {
            String text;
            if (name.endsWith(".pdf")) {
                text = fromPdf(bytes);
            } else if (name.endsWith(".docx")) {
                text = fromDocx(bytes);
            } else if (name.endsWith(".xlsx") || name.endsWith(".xls")) {
                text = fromSpreadsheet(bytes);
            } else {
                text = decodeText(bytes);
            }
            return clip(normalize(text));
        } catch (ResponseStatusException e) {
            throw e;
        } catch (Exception e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "无法解析该文件，请改用 txt/docx/pdf 或粘贴正文");
        }
    }

    private static String fromPdf(byte[] bytes) throws Exception {
        try (PDDocument doc = PDDocument.load(bytes)) {
            PDFTextStripper stripper = new PDFTextStripper();
            stripper.setSortByPosition(true);
            return stripper.getText(doc);
        }
    }

    private static String fromDocx(byte[] bytes) throws Exception {
        try (XWPFDocument doc = new XWPFDocument(new ByteArrayInputStream(bytes));
             XWPFWordExtractor extractor = new XWPFWordExtractor(doc)) {
            return extractor.getText();
        }
    }

    private static String fromSpreadsheet(byte[] bytes) throws Exception {
        DataFormatter fmt = new DataFormatter();
        StringBuilder sb = new StringBuilder();
        try (Workbook wb = WorkbookFactory.create(new ByteArrayInputStream(bytes))) {
            int sheets = Math.min(wb.getNumberOfSheets(), 12);
            for (int i = 0; i < sheets; i++) {
                Sheet sheet = wb.getSheetAt(i);
                sb.append(sheet.getSheetName()).append('\n');
                int last = Math.min(sheet.getLastRowNum(), 400);
                for (int r = 0; r <= last; r++) {
                    Row row = sheet.getRow(r);
                    if (row == null) {
                        continue;
                    }
                    int lastCell = Math.min(row.getLastCellNum(), 40);
                    for (int c = 0; c < lastCell; c++) {
                        Cell cell = row.getCell(c);
                        if (cell == null) {
                            continue;
                        }
                        String v = fmt.formatCellValue(cell).trim();
                        if (!v.isEmpty()) {
                            if (sb.length() > 0 && sb.charAt(sb.length() - 1) != '\n') {
                                sb.append('\t');
                            }
                            sb.append(v);
                        }
                    }
                    sb.append('\n');
                }
            }
        }
        return sb.toString();
    }

    static String decodeText(byte[] bytes) {
        String utf8 = new String(bytes, StandardCharsets.UTF_8);
        int replacement = 0;
        for (int i = 0; i < utf8.length(); i++) {
            if (utf8.charAt(i) == '\uFFFD') {
                replacement++;
            }
        }
        if (replacement > 8) {
            return new String(bytes, Charset.forName("GBK"));
        }
        return utf8;
    }

    static String normalize(String text) {
        if (text == null) {
            return "";
        }
        return text.replace("\r\n", "\n").replace('\r', '\n').replace("\u0000", "").trim();
    }

    static String clip(String text) {
        if (text == null) {
            return "";
        }
        if (text.length() <= MAX_CHARS) {
            return text;
        }
        return text.substring(0, MAX_CHARS) + "\n…(正文已截断)";
    }
}
