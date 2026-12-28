package com.sentinel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.util.Map;

/** A small REST API using the web server built into Java. */
public class Server {
    private static final int MAX_BYTES = 12 * 1024 * 1024;
    private static final Database DB = new Database();
    private static final ObjectMapper JSON = new ObjectMapper();

    public static void main(String[] args) throws IOException {
        // Listens on this computer only
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 8080), 0);
        server.createContext("/api/", Server::handle);
        server.start();
        System.out.println("Back end running at http://127.0.0.1:8080");
    }

    private static void handle(HttpExchange x) throws IOException {
        try {
            String method = x.getRequestMethod();
            String path = x.getRequestURI().getPath();

            if (method.equals("POST") && path.equals("/api/analyses")) {
                create(x);
            } else if (method.equals("GET") && path.equals("/api/analyses")) {
                send(x, 200, DB.history());
            } else if (method.equals("GET") && path.matches("/api/analyses/\\d+")) {
                var found = DB.find(lastId(path));
                if (found == null) error(x, 404, "Analysis not found");
                else send(x, 200, found);
            } else if (method.equals("DELETE") && path.matches("/api/analyses/\\d+")) {
                if (DB.delete(lastId(path))) send(x, 204, null);
                else error(x, 404, "Analysis not found");
            } else if (method.equals("PATCH") && path.matches("/api/events/\\d+")) {
                String status = body(x).path("status").asText();
                if (!status.equals("OPEN") && !status.equals("RESOLVED")) error(x, 400, "Invalid status");
                else if (DB.setStatus(lastId(path), status)) send(x, 204, null);
                else error(x, 404, "Event not found");
            } else if (method.equals("GET") && path.equals("/api/top-ips")) {
                send(x, 200, DB.topIps());
            } else {
                error(x, 404, "Not found");
            }
        } catch (IllegalArgumentException | com.fasterxml.jackson.core.JacksonException e) {
            error(x, 400, "Invalid request");
        } catch (Exception e) {
            e.printStackTrace();
            error(x, 500, "Server error");
        } finally {
            x.close();
        }
    }

    private static void create(HttpExchange x) throws Exception {
        JsonNode req = body(x);
        String filename = req.path("filename").asText();
        if (filename.isBlank() || filename.length() > 255 || !req.path("text").isTextual()) {
            error(x, 400, "Invalid file");
            return;
        }
        int threshold = Math.max(2, Math.min(50, req.path("threshold").asInt(5)));
        int window = Math.max(10, Math.min(3600, req.path("windowSeconds").asInt(60)));
        var result = LogAnalyser.analyse(req.path("text").asText(), threshold, window);
        send(x, 200, DB.find(DB.save(filename, threshold, window, result)));
    }

    private static JsonNode body(HttpExchange x) throws IOException {
        // Requiring JSON stops other websites from posting simple forms to this API
        String type = x.getRequestHeaders().getFirst("Content-Type");
        if (type == null || !type.startsWith("application/json")) throw new IllegalArgumentException();
        byte[] bytes = x.getRequestBody().readNBytes(MAX_BYTES + 1);
        if (bytes.length > MAX_BYTES) throw new IllegalArgumentException();
        return JSON.readTree(bytes);
    }

    private static long lastId(String path) {
        return Long.parseLong(path.substring(path.lastIndexOf('/') + 1));
    }

    private static void error(HttpExchange x, int code, String message) throws IOException {
        send(x, code, Map.of("error", message));
    }

    private static void send(HttpExchange x, int code, Object data) throws IOException {
        if (data == null) {
            x.sendResponseHeaders(code, -1);
            return;
        }
        byte[] bytes = JSON.writeValueAsBytes(data);
        x.getResponseHeaders().set("Content-Type", "application/json");
        x.sendResponseHeaders(code, bytes.length);
        x.getResponseBody().write(bytes);
    }
}
