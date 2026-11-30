// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT
package com.iyasec.oidc.demo;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * The demo as it runs: {@code Demo.main} in a JVM of its own, started with a
 * configuration file, {@code --public-url} and {@code PORT}, the way the image
 * starts it. Each fixture gets a fresh process, so no state carries over.
 */
final class DemoProcess implements AutoCloseable {
    final String origin;
    private final Process process;
    private final Path log;

    private DemoProcess(String origin, Process process, Path log) {
        this.origin = origin;
        this.process = process;
        this.log = log;
    }

    /** A free loopback port for the demo. */
    static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    static DemoProcess start(Path config, int port) throws Exception {
        String origin = "http://127.0.0.1:" + port;
        Path log = Files.createTempFile("oidc-demo-", ".log");
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        ProcessBuilder builder = new ProcessBuilder(List.of(java, "-cp", System.getProperty("java.class.path"),
                "com.iyasec.oidc.demo.Demo", "--config", config.toAbsolutePath().toString(), "--public-url", origin));
        Map<String, String> env = builder.environment();
        env.remove("OIDC_CONFIG");
        env.remove("OIDC_METADATA_FILE");
        env.remove("PUBLIC_URL");
        env.put("PORT", String.valueOf(port));
        builder.redirectErrorStream(true).redirectOutput(log.toFile());
        DemoProcess demo = new DemoProcess(origin, builder.start(), log);
        demo.awaitHealthy();
        return demo;
    }

    private void awaitHealthy() throws Exception {
        HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
        long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
        while (System.nanoTime() < deadline) {
            if (!process.isAlive()) throw new AssertionError("the demo exited: " + output());
            try {
                HttpResponse<String> answer = http.send(HttpRequest.newBuilder(URI.create(origin + "/healthz")).timeout(Duration.ofSeconds(2)).build(),
                        HttpResponse.BodyHandlers.ofString());
                if (answer.statusCode() == 200) return;
            } catch (IOException notYet) {
                // Not listening yet.
            }
            Thread.sleep(100);
        }
        close();
        throw new AssertionError("the demo never answered /healthz: " + output());
    }

    String output() {
        try {
            return Files.readString(log);
        } catch (IOException err) {
            return String.valueOf(err);
        }
    }

    @Override
    public void close() {
        process.destroy();
        try {
            if (!process.waitFor(20, TimeUnit.SECONDS)) process.destroyForcibly().waitFor(10, TimeUnit.SECONDS);
        } catch (InterruptedException err) {
            Thread.currentThread().interrupt();
            process.destroyForcibly();
        }
        try {
            Files.deleteIfExists(log);
        } catch (IOException ignored) {
            // A temporary file.
        }
    }
}
