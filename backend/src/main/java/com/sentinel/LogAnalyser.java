package com.sentinel;

import java.time.Duration;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.time.format.ResolverStyle;
import java.util.*;
import java.util.regex.Pattern;

/** Parses log lines and detects brute-force patterns with a sliding window. */
public class LogAnalyser {
    public record Entry(LocalDateTime timestamp, String ip, String username, String status) {}
    public record Event(String ip, String username, int failedAttempts, int timeWindow, String risk) {}
    public record Result(List<Entry> entries, int invalidLines, List<Event> events) {}

    private static final Pattern IP =
            Pattern.compile("((25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1?\\d?\\d)");
    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("uuuu-MM-dd HH:mm:ss").withResolverStyle(ResolverStyle.STRICT);

    public static Result analyse(String text, int threshold, int windowSeconds) {
        List<Entry> entries = new ArrayList<>();
        int invalid = 0;

        for (String line : text.split("\\R")) {
            if (line.isBlank()) continue;
            String[] p = line.split(",");
            if (p.length < 4) { invalid++; continue; }
            String ip = p[1].trim(), user = p[2].trim(), status = p[3].trim();
            if (!IP.matcher(ip).matches() || user.isEmpty() || user.length() > 100
                    || !(status.equals("SUCCESS") || status.equals("FAILED"))) {
                invalid++;
                continue;
            }
            try {
                entries.add(new Entry(LocalDateTime.parse(p[0].trim(), TIME), ip, user, status));
            } catch (DateTimeParseException e) {
                invalid++;
            }
        }

        // Group failed attempts by IP and username
        Map<List<String>, List<LocalDateTime>> failures = new LinkedHashMap<>();
        for (Entry e : entries) {
            if (e.status().equals("FAILED")) {
                failures.computeIfAbsent(List.of(e.ip(), e.username()), k -> new ArrayList<>())
                        .add(e.timestamp());
            }
        }

        List<Event> events = new ArrayList<>();
        failures.forEach((key, times) -> {
            Collections.sort(times);
            int best = 0, bestSpan = 0, start = 0;
            for (int end = 0; end < times.size(); end++) {
                while (Duration.between(times.get(start), times.get(end)).getSeconds() > windowSeconds) start++;
                if (end - start + 1 > best) {
                    best = end - start + 1;
                    bestSpan = (int) Duration.between(times.get(start), times.get(end)).getSeconds();
                }
            }
            if (best >= threshold) {
                events.add(new Event(key.get(0), key.get(1), best, bestSpan, best >= 10 ? "CRITICAL" : "HIGH"));
            }
        });

        return new Result(entries, invalid, events);
    }
}
