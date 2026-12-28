package com.sentinel;

import java.sql.*;
import java.time.format.DateTimeFormatter;
import java.util.*;

/** All SQL lives here. */
public class Database {
    private final String url = env("DB_URL", "jdbc:mysql://localhost:3306/sentinel");
    private final String user = env("DB_USER", "root");
    private final String password = env("DB_PASSWORD", "");

    private static String env(String name, String fallback) {
        String value = System.getenv(name);
        return value == null ? fallback : value;
    }

    private Connection connect() throws SQLException {
        return DriverManager.getConnection(url, user, password);
    }

    private static PreparedStatement prepare(Connection con, String sql, Object... args) throws SQLException {
        PreparedStatement ps = con.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS);
        for (int i = 0; i < args.length; i++) ps.setObject(i + 1, args[i]);
        return ps;
    }

    private static List<Map<String, Object>> rows(ResultSet rs) throws SQLException {
        List<Map<String, Object>> list = new ArrayList<>();
        ResultSetMetaData meta = rs.getMetaData();
        while (rs.next()) {
            Map<String, Object> row = new LinkedHashMap<>();
            for (int i = 1; i <= meta.getColumnCount(); i++) row.put(meta.getColumnLabel(i), rs.getObject(i));
            list.add(row);
        }
        return list;
    }

    private List<Map<String, Object>> query(String sql, Object... args) throws SQLException {
        try (Connection con = connect(); PreparedStatement ps = prepare(con, sql, args);
             ResultSet rs = ps.executeQuery()) {
            return rows(rs);
        }
    }

    private int update(String sql, Object... args) throws SQLException {
        try (Connection con = connect(); PreparedStatement ps = prepare(con, sql, args)) {
            return ps.executeUpdate();
        }
    }

    // CREATE: one transaction, so a failure saves nothing
    public long save(String filename, int threshold, int window, LogAnalyser.Result result) throws SQLException {
        try (Connection con = connect()) {
            con.setAutoCommit(false);
            long id;
            try (PreparedStatement ps = prepare(con,
                    "INSERT INTO uploads (filename, total_entries, invalid_lines, threshold_count, window_seconds) "
                            + "VALUES (?, ?, ?, ?, ?)",
                    filename, result.entries().size(), result.invalidLines(), threshold, window)) {
                ps.executeUpdate();
                try (ResultSet keys = ps.getGeneratedKeys()) {
                    keys.next();
                    id = keys.getLong(1);
                }
            }
            try (PreparedStatement ps = con.prepareStatement(
                    "INSERT INTO log_entries (upload_id, logged_at, ip, username, status) VALUES (?, ?, ?, ?, ?)")) {
                for (var e : result.entries()) {
                    ps.setLong(1, id);
                    ps.setObject(2, e.timestamp());
                    ps.setString(3, e.ip());
                    ps.setString(4, e.username());
                    ps.setString(5, e.status());
                    ps.addBatch();
                }
                ps.executeBatch();
            }
            for (var e : result.events()) {
                try (PreparedStatement ps = prepare(con,
                        "INSERT INTO security_events (upload_id, ip, username, failed_attempts, time_window, risk) "
                                + "VALUES (?, ?, ?, ?, ?, ?)",
                        id, e.ip(), e.username(), e.failedAttempts(), e.timeWindow(), e.risk())) {
                    ps.executeUpdate();
                }
            }
            con.commit();
            return id;
        } // closing without commit rolls back
    }

    // READ
    public List<Map<String, Object>> history() throws SQLException {
        return query("SELECT u.id, u.filename, u.total_entries AS total, COUNT(e.id) AS incidents "
                + "FROM uploads u LEFT JOIN security_events e ON e.upload_id = u.id "
                + "GROUP BY u.id, u.filename, u.total_entries ORDER BY u.id DESC LIMIT 10");
    }

    public Map<String, Object> find(long id) throws SQLException {
        var uploads = query("SELECT filename, invalid_lines FROM uploads WHERE id = ?", id);
        if (uploads.isEmpty()) return null;

        List<LogAnalyser.Entry> entries = new ArrayList<>();
        try (Connection con = connect();
             PreparedStatement ps = prepare(con,
                     "SELECT logged_at, ip, username, status FROM log_entries WHERE upload_id = ? ORDER BY id", id);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                entries.add(new LogAnalyser.Entry(rs.getTimestamp(1).toLocalDateTime(),
                        rs.getString(2), rs.getString(3), rs.getString(4)));
            }
        }
        var events = query("SELECT id, ip, username, failed_attempts AS failedAttempts, "
                + "time_window AS timeWindow, risk, status, 'Possible Brute-Force Attack' AS detection "
                + "FROM security_events WHERE upload_id = ? ORDER BY failed_attempts DESC", id);

        long failed = entries.stream().filter(e -> e.status().equals("FAILED")).count();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", id);
        body.put("filename", uploads.get(0).get("filename"));
        body.put("entries", entries.stream().map(e -> Map.of(
                "timestamp", e.timestamp().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME),
                "ip", e.ip(), "username", e.username(), "status", e.status())).toList());
        body.put("invalidLines", uploads.get(0).get("invalid_lines"));
        body.put("total", entries.size());
        body.put("successful", entries.size() - failed);
        body.put("failed", failed);
        body.put("suspiciousIps", events.stream().map(e -> e.get("ip")).distinct().count());
        body.put("bruteForce", events.size());
        body.put("events", events);
        return body;
    }

    // UPDATE
    public boolean setStatus(long eventId, String status) throws SQLException {
        return update("UPDATE security_events SET status = ? WHERE id = ?", status, eventId) > 0;
    }

    // DELETE (entries and events are removed by ON DELETE CASCADE)
    public boolean delete(long id) throws SQLException {
        return update("DELETE FROM uploads WHERE id = ?", id) > 0;
    }

    // Stored procedure
    public List<Map<String, Object>> topIps() throws SQLException {
        try (Connection con = connect(); CallableStatement call = con.prepareCall("{CALL top_attacking_ips(?)}")) {
            call.setInt(1, 5);
            try (ResultSet rs = call.executeQuery()) {
                return rows(rs);
            }
        }
    }
}
