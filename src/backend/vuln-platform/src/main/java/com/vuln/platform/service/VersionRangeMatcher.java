package com.vuln.platform.service;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * 判断某个版本是否落在监管台账的版本范围内。
 * 支持：{@code >=2.0.0,<2.17.0}、{@code [2.0.0,2.17.0)}、{@code <3.1.1}、{@code 2.14.1}、{@code 2.0.0-2.16.3}。
 */
public final class VersionRangeMatcher {

    private static final Pattern BRACKET = Pattern.compile(
            "^([\\[\\(])\\s*([^,\\]\\)]*)\\s*,\\s*([^,\\]\\)]*)\\s*([\\]\\)])$");
    private static final Pattern OP = Pattern.compile("^(>=|<=|>|<|==|=)\\s*(.+)$");
    private static final Pattern DASH = Pattern.compile("^(.+?)\\s*[-~～至到]\\s*(\\d.*)$");
    private static final Pattern HAS_OP = Pattern.compile("[<>=\\[\\](),]");

    private VersionRangeMatcher() {
    }

    public static boolean matches(String catalogRange, String... versions) {
        if (versions == null || versions.length == 0) {
            return false;
        }
        Interval range = parseRange(catalogRange);
        if (range == null) {
            return false;
        }
        for (String raw : versions) {
            if (raw == null || raw.isBlank()) {
                continue;
            }
            String spec = raw.trim();
            if (looksLikeRange(spec)) {
                Interval other = parseRange(spec);
                if (other != null && range.overlaps(other)) {
                    return true;
                }
                continue;
            }
            Version ver = Version.parse(spec);
            if (ver != null && range.contains(ver)) {
                return true;
            }
        }
        return false;
    }

    static boolean looksLikeRange(String raw) {
        if (raw == null) {
            return false;
        }
        String s = raw.trim();
        return HAS_OP.matcher(s).find() || DASH.matcher(s).matches();
    }

    static Interval parseRange(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String s = raw.trim()
                .replace('，', ',')
                .replace("&&", ",")
                .replace("且", ",")
                .replace("以及", ",");
        Matcher bracket = BRACKET.matcher(s);
        if (bracket.matches()) {
            boolean loInc = "[".equals(bracket.group(1));
            boolean hiInc = "]".equals(bracket.group(4));
            Version lo = Version.parse(bracket.group(2));
            Version hi = Version.parse(bracket.group(3));
            if (lo == null && hi == null) {
                return null;
            }
            return new Interval(lo, loInc, hi, hiInc);
        }
        Interval acc = Interval.unbounded();
        boolean any = false;
        for (String part : s.split("[,;]+")) {
            String p = part.trim();
            if (p.isEmpty()) {
                continue;
            }
            Interval one = parseConstraint(p);
            if (one == null) {
                return null;
            }
            acc = acc.intersect(one);
            any = true;
        }
        return any ? acc : null;
    }

    private static Interval parseConstraint(String raw) {
        String s = raw.trim();
        Matcher op = OP.matcher(s);
        if (op.matches()) {
            Version v = Version.parse(op.group(2));
            if (v == null) {
                return null;
            }
            return switch (op.group(1)) {
                case ">" -> new Interval(v, false, null, false);
                case ">=" -> new Interval(v, true, null, false);
                case "<" -> new Interval(null, false, v, false);
                case "<=" -> new Interval(null, false, v, true);
                default -> new Interval(v, true, v, true);
            };
        }
        Matcher dash = DASH.matcher(s);
        if (dash.matches()) {
            Version lo = Version.parse(dash.group(1));
            Version hi = Version.parse(dash.group(2));
            if (lo == null && hi == null) {
                return null;
            }
            return new Interval(lo, true, hi, true);
        }
        Version exact = Version.parse(s);
        if (exact == null) {
            return null;
        }
        return new Interval(exact, true, exact, true);
    }

    static final class Interval {
        final Version lower;
        final boolean lowerInc;
        final Version upper;
        final boolean upperInc;

        Interval(Version lower, boolean lowerInc, Version upper, boolean upperInc) {
            this.lower = lower;
            this.lowerInc = lowerInc;
            this.upper = upper;
            this.upperInc = upperInc;
        }

        static Interval unbounded() {
            return new Interval(null, false, null, false);
        }

        boolean contains(Version v) {
            if (v == null) {
                return false;
            }
            if (lower != null) {
                int c = v.compareTo(lower);
                if (c < 0 || (c == 0 && !lowerInc)) {
                    return false;
                }
            }
            if (upper != null) {
                int c = v.compareTo(upper);
                if (c > 0 || (c == 0 && !upperInc)) {
                    return false;
                }
            }
            return true;
        }

        boolean overlaps(Interval o) {
            if (o == null) {
                return false;
            }
            if (upper != null && o.lower != null) {
                int c = upper.compareTo(o.lower);
                if (c < 0 || (c == 0 && !(upperInc && o.lowerInc))) {
                    return false;
                }
            }
            if (o.upper != null && lower != null) {
                int c = o.upper.compareTo(lower);
                if (c < 0 || (c == 0 && !(o.upperInc && lowerInc))) {
                    return false;
                }
            }
            return true;
        }

        Interval intersect(Interval o) {
            Version lo = lower;
            boolean loInc = lowerInc;
            if (o.lower != null && (lo == null || o.lower.compareTo(lo) > 0
                    || (o.lower.compareTo(lo) == 0 && !o.lowerInc))) {
                lo = o.lower;
                loInc = o.lowerInc;
            }
            Version hi = upper;
            boolean hiInc = upperInc;
            if (o.upper != null && (hi == null || o.upper.compareTo(hi) < 0
                    || (o.upper.compareTo(hi) == 0 && !o.upperInc))) {
                hi = o.upper;
                hiInc = o.upperInc;
            }
            return new Interval(lo, loInc, hi, hiInc);
        }
    }

    static final class Version implements Comparable<Version> {
        final List<Item> items;

        private Version(List<Item> items) {
            this.items = items;
        }

        static Version parse(String raw) {
            if (raw == null) {
                return null;
            }
            String s = raw.trim();
            if (s.isEmpty() || "*".equals(s)) {
                return null;
            }
            if (s.length() > 1 && (s.charAt(0) == 'v' || s.charAt(0) == 'V') && Character.isDigit(s.charAt(1))) {
                s = s.substring(1);
            }
            List<Item> items = new ArrayList<>();
            StringBuilder buf = new StringBuilder();
            boolean digit = false;
            boolean started = false;
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                boolean d = Character.isDigit(c);
                if (!started && !d && !Character.isLetter(c)) {
                    continue;
                }
                if (!started) {
                    digit = d;
                    started = true;
                    buf.append(c);
                    continue;
                }
                if (d == digit && (d || Character.isLetter(c))) {
                    buf.append(c);
                    continue;
                }
                flush(items, buf, digit);
                digit = d;
                if (d || Character.isLetter(c)) {
                    buf.append(c);
                }
            }
            flush(items, buf, digit);
            while (!items.isEmpty() && items.get(items.size() - 1).isZero()) {
                items.remove(items.size() - 1);
            }
            return items.isEmpty() ? null : new Version(items);
        }

        private static void flush(List<Item> items, StringBuilder buf, boolean digit) {
            if (buf.isEmpty()) {
                return;
            }
            String t = buf.toString();
            buf.setLength(0);
            if (digit) {
                try {
                    items.add(Item.num(Long.parseLong(t)));
                } catch (NumberFormatException e) {
                    items.add(Item.num(Long.MAX_VALUE));
                }
            } else {
                items.add(Item.qual(t.toLowerCase(Locale.ROOT)));
            }
        }

        @Override
        public int compareTo(Version o) {
            int n = Math.max(items.size(), o.items.size());
            for (int i = 0; i < n; i++) {
                Item a = i < items.size() ? items.get(i) : Item.num(0);
                Item b = i < o.items.size() ? o.items.get(i) : Item.num(0);
                int c = a.compareTo(b);
                if (c != 0) {
                    return c;
                }
            }
            return 0;
        }
    }

    private record Item(boolean numeric, long num, String qual) {
        static Item num(long n) {
            return new Item(true, n, "");
        }

        static Item qual(String q) {
            return new Item(false, 0, q);
        }

        boolean isZero() {
            return numeric && num == 0;
        }

        int compareTo(Item o) {
            if (numeric && o.numeric) {
                return Long.compare(num, o.num);
            }
            if (numeric != o.numeric) {
                return numeric ? 1 : -1;
            }
            return Integer.compare(qualRank(qual), qualRank(o.qual));
        }

        private static int qualRank(String q) {
            return switch (q) {
                case "alpha", "a" -> 1;
                case "beta", "b" -> 2;
                case "milestone", "m" -> 3;
                case "rc", "cr", "preview" -> 4;
                case "snapshot" -> 5;
                case "", "ga", "final", "release", "sp" -> 6;
                default -> 7;
            };
        }
    }
}
