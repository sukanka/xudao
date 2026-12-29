package io.xudao.android;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;

/** Linux fixture for the service ABI, including callbacks from a Rust-created thread. */
public final class NativeBridge {
    private static native int nativeValidateConfig(String directory, String profile, int mtu);
    private static native String nativeProfileInfo(String root, String profile, int mtu);
    private static native int nativeSubscriptionStatus(String root, String profile, int mtu);
    private static native int nativeStart(long generation, String root, String profile, int fd, int mtu);
    private static native int nativeStartGlobalNodes(long generation, String root, String profile, int fd, int mtu);
    private static native int nativeStartChecked(long generation, String root, String profile, int fd, int mtu,
                                                 boolean globalNodes, boolean dnsEnabled);
    private static native int nativeUpdateGlobalNodes(long generation, String profile);
    private static native int nativeStop(long generation);
    private static native int nativeUpdateConfig(long generation, String profile);
    private static native String nativeStats(long generation);
    private static native String nativeControl(long generation, String request);
    private static native int nativeInstallSocketProtector();
    private static native boolean nativeInstallOwnerUid(String ipv4, String ipv6);
    private static native int nativeRevokeSocketProtector();
    private static final LinkedBlockingQueue<String> events = new LinkedBlockingQueue<>();

    private static final Semaphore protecting = new Semaphore(0);
    private static final Semaphore release = new Semaphore(0);
    private static volatile boolean ownerFound;
    private static volatile boolean probing;
    private static volatile boolean probeProtected;
    private static final String LEGACY_NAME = "/profile-global-0123456789abcdef0123456789abcdef.yaml";
    private static final String[] NEED_POLICY = { "/group-only.yaml", "/aliases.toml", "/direct-alias.toml",
        "/reject-alias.toml", "/global-direct.toml", "/global-node.yaml", "/fixed.yaml", "/group.yaml" };
    private static final String DASHBOARD = "{\"op\":\"dashboard\"}";
    private static final String STOPPED = "{\"code\":4}";
    private static final String OK = "{\"code\":0}";

    public static boolean protectFd(int fd) throws InterruptedException {
        if (probing) {
            probeProtected = fd >= 0;
            return probeProtected;
        }
        expect(fd >= 0);
        protecting.release();
        expect(release.tryAcquire(20, TimeUnit.SECONDS));
        return false;
    }

    private static CompletableFuture<String> blockProbe(long generation) throws Exception {
        var probe = CompletableFuture.supplyAsync(() ->
            nativeControl(generation, "{\"op\":\"probe\",\"name\":\"local\"}"));
        expect(protecting.tryAcquire(3, TimeUnit.SECONDS));
        return probe;
    }

    public static int lookupConnectionOwnerUid(int proto, String local, int lp, String remote, int rp) {
        ownerFound = proto == 17 && local.equals("10.111.0.1") && lp == 34567 && remote.equals("127.0.0.1") && rp == 39001;
        return ownerFound ? 42 : -1;
    }
    public static void onNativeEvent(long generation, int code) {
        // A synchronous reentry must see the retired session without deadlocking.
        expect(nativeStats(generation).equals(STOPPED));
        expect(nativeControl(generation, DASHBOARD).equals(STOPPED));
        events.add(generation + "/" + code);
    }

    private static void expect(boolean value) {
        if (!value) throw new AssertionError();
    }

    private static void expectProfile(String root, String file, int code, boolean dns, boolean routing) {
        String profile = root + "/" + file;
        String expected = "{\"code\":" + code + ",\"dns\":" + dns + ",\"fakeIpRange\":null,\"routing\":" + routing + "}";
        expect(expected.equals(nativeProfileInfo(root, profile, 1500)));
        expect(nativeValidateConfig(root, profile, 1500) == code);
    }

    private static long aliases(int fd) throws Exception {
        Path directory = Path.of("/proc/self/fd");
        Path inode = Files.readSymbolicLink(directory.resolve(Integer.toString(fd)));
        try (var entries = Files.list(directory)) {
            return entries.filter(path -> {
                try { return inode.equals(Files.readSymbolicLink(path)); }
                catch (java.io.IOException closed) { return false; }
            }).count();
        }
    }

    private static void checkDnsReplacement(long id, String root, int fd, boolean dns, boolean global) throws Exception {
        String nodes = Files.readString(Path.of(root, "proxy-only.yaml"));
        Path profile = Files.createTempFile(Path.of(root), "active", ".yaml");
        Files.writeString(profile, nodes + "dns: {enable: " + dns + "}\n");
        expectProfile(root, profile.getFileName().toString(), 0, dns, true);
        Path next = Files.createTempFile(Path.of(root), "next", ".yaml");
        Files.writeString(next, nodes + "dns: {enable: " + !dns + "}\n");
        Files.move(next, profile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);

        // Even a bad descriptor must not be touched until the topology matches.
        String path = profile.toString();
        expect(nativeStartChecked(id, root, path, Integer.MAX_VALUE, 1500, global, dns) == 2);
        expect(nativeStartChecked(id, root, path, fd, 1500, global, dns) == 2);
        expect(aliases(fd) == 1 && STOPPED.equals(nativeControl(id, DASHBOARD)));
        expectProfile(root, profile.getFileName().toString(), 0, !dns, true);
        expect(nativeStartChecked(id, root, path, fd, 1500, global, !dns) == 0);
        expect(aliases(fd) == 2 && nativeControl(id, DASHBOARD).contains(global ? "\"mode\":\"global\"" : "\"mode\":\"rule\""));
        expect(nativeStop(id) == 0 && (id + "/0").equals(events.poll(5, TimeUnit.SECONDS)) && aliases(fd) == 1);
    }

    private static void checkRequest(BufferedReader reader, String firstLine) throws Exception {
        expect(firstLine.equals(reader.readLine()));
        while (!reader.readLine().isEmpty()) { /* consume headers */ }
    }

    private static void checkControlsAndStop(String root) throws Exception {
        expect(STOPPED.equals(nativeControl(2, DASHBOARD)));
        for (String invalid : new String[] { null, "", "{", DASHBOARD + " ".repeat(8192), "\ud800",
                "{\"op\":\"mode\",\"mode\":12}", "{\"op\":\"probe\",\"name\":\"DIRECT\",\"url\":\"private\"}" }) {
            expect("{\"code\":1}".equals(nativeControl(3, invalid)));
        }
        expect(OK.equals(nativeControl(3, "{\"op\":\"mode\",\"mode\":\"global\"}")));
        String live = nativeControl(3, DASHBOARD);
        expect(live.contains("\"mode\":\"global\""));
        expectProfile(root, "dns.yaml", 0, true, true);
        expectProfile(root, "bad.yaml", 2, false, false);
        expectProfile(root, "bad-dns.yaml", 2, false, false);
        expect(live.equals(nativeControl(3, DASHBOARD)));
        expect(nativeInstallSocketProtector() == 3);
        expect(OK.equals(nativeControl(3, "{\"op\":\"closeAll\"}")));

        // Terminate CONNECT locally. The bridge must use the protected proxy and
        // the fixed health target without contacting an external endpoint.
        try (var proxy = new ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            proxy.setSoTimeout(3000);
            String node = "test-\ud83d\ude80";
            Path profile = Files.createTempFile(Path.of(root), "probe", ".yaml");
            Files.writeString(profile, """
                dns: {enable: false}
                proxies:
                  - {name: %s, type: http, server: 127.0.0.1, port: %d, username: local, password: secret}
                rules: ['MATCH,DIRECT']
                """.formatted(node, proxy.getLocalPort()));
            expect(nativeUpdateConfig(3, profile.toString()) == 0);
            String probe = "{\"op\":\"probe\",\"name\":\"" + node + "\"}";
            expect(OK.equals(nativeControl(3, "{\"op\":\"select\",\"group\":\"GLOBAL\",\"name\":\"" + node + "\"}")));
            probing = true;
            var success = CompletableFuture.supplyAsync(() -> nativeControl(3, probe));
            try (var socket = proxy.accept()) {
                socket.setSoTimeout(3000);
                var reader = new BufferedReader(new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
                var out = socket.getOutputStream();
                checkRequest(reader, "CONNECT www.gstatic.com:80 HTTP/1.1");
                out.write("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                checkRequest(reader, "GET /generate_204 HTTP/1.1");
                out.write("HTTP/1.1 204 No Content\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                expect(probeProtected && success.get(2, TimeUnit.SECONDS).matches("\\{\"code\":0,\"delay\":[1-9][0-9]*\\}"));
            }
            String groups = nativeControl(3, "{\"op\":\"groups\"}");
            expect(groups.contains("\"now\":\"" + node + "\"") && groups.matches(".*\"delay\":[1-9][0-9]*.*"));
            expect(!groups.contains("secret") && !groups.contains("127.0.0.1"));
            var timeout = CompletableFuture.supplyAsync(() -> nativeControl(3, probe));
            try (var silent = proxy.accept()) {
                expect("{\"code\":11}".equals(timeout.get(7, TimeUnit.SECONDS)));
            }
            var pending = CompletableFuture.supplyAsync(() -> nativeControl(3, probe));
            try (var held = proxy.accept()) {
                expect(nativeControl(3, DASHBOARD).contains("\"code\":0"));
                expect(CompletableFuture.supplyAsync(() -> nativeStop(3)).get(2, TimeUnit.SECONDS) == 0);
                expect(STOPPED.equals(pending.get(2, TimeUnit.SECONDS)));
            }
        } finally {
            probing = false;
        }
    }

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        String root = args[1];
        String profile = root + "/vpn.yaml";
        int idle = Integer.parseInt(args[2]);
        int hangup = Integer.parseInt(args[3]);
        int blocking = Integer.parseInt(args[4]);
        int traffic = Integer.parseInt(args[5]);
        expect(nativeStop(1) == 0 && nativeUpdateConfig(1, profile) == 4);
        expect(STOPPED.equals(nativeControl(1, DASHBOARD)));
        // Offline preflight must work before socket protection is registered.
        expectProfile(root, "vpn.yaml", 0, false, true);
        expectProfile(root, "dns-only.yaml", 0, true, false);
        expectProfile(root, "fake-disabled.yaml", 0, false, false);
        expect(nativeProfileInfo(root, root + "/fake.yaml", 1500).contains("\"fakeIpRange\":\"198.18.0.0/15\""));
        expect(nativeProfileInfo(root, root + "/custom.yaml", 1500).contains("\"fakeIpRange\":\"192.168.50.0/24\""));
        expectProfile(root, "proxy-only.yaml", 0, false, true);
        expectProfile(root, "group-only.yaml", 0, false, true);
        expectProfile(root, "defaults.yaml", 0, false, false);
        expectProfile(root, "expired.yaml", 0, false, false);
        expectProfile(root, "bad-dns.yaml", 2, false, false);
        expectProfile(root, "unsupported.yaml", 10, false, false);
        for (String file : new String[] { "/proxy-only.yaml", LEGACY_NAME, "/nodes.toml" }) {
            expect(nativeSubscriptionStatus(root, root + file, 1500) == 13);
        }
        for (String file : new String[] { "/vpn.yaml", "/direct.yaml", "/global.yaml", "/reject.yaml" }) {
            expect(nativeSubscriptionStatus(root, root + file, 1500) == 0);
        }
        for (String file : NEED_POLICY) {
            expect(nativeSubscriptionStatus(root, root + file, 1500) == 14);
        }
        for (String file : new String[] { "/expired.yaml", "/invalid-node.yaml" }) {
            expect(nativeSubscriptionStatus(root, root + file, 1500) == 2);
        }
        expect(nativeSubscriptionStatus(root, root + "/unsupported.yaml", 1500) == 10);
        expect(nativeSubscriptionStatus(root, profile, 0) == 1);
        expect("{\"code\":1,\"dns\":false,\"fakeIpRange\":null,\"routing\":false}".equals(nativeProfileInfo(root, profile, 0)));
        expect(nativeValidateConfig(null, profile, 1500) == 1);
        expect(nativeValidateConfig(root, "/" + "a".repeat(4096), 1500) == 1);
        expect(nativeValidateConfig(root, root + "/" + (char) 0xd800, 1500) == 1);
        expect(nativeValidateConfig(root, root + "/alias.yaml", 1500) == 2);
        expect(nativeValidateConfig(root, root + "/../vpn.yaml", 1500) == 2);
        expect(nativeStart(1, root, profile, idle, 1500) == 8);
        expect(aliases(idle) == 1 && nativeInstallSocketProtector() == 0);
        expect(nativeInstallOwnerUid("10.111.0.1", "fd00:111::1"));
        expect(nativeStart(2, root, root + "/bad.yaml", idle, 1500) == 2);
        expect(nativeStart(2, root, profile, Integer.MAX_VALUE, 1500) == 1);
        expect(nativeStart(2, root, profile, blocking, 1500) == 1);
        expect(aliases(blocking) == 1 && nativeStop(2) == 0);

        expect(nativeStart(3, root, profile, idle, 1500) == 0 && aliases(idle) == 2);
        expect(nativeStart(4, root, profile, idle, 1500) == 3);
        expect(nativeStop(2) == 0 && nativeUpdateConfig(2, profile) == 4);
        expect(nativeUpdateConfig(3, root + "/bad.yaml") == 2);
        expect(nativeUpdateConfig(3, root + "/dns.yaml") == 7);
        expect(nativeUpdateConfig(3, profile) == 0);
        String stats = nativeStats(3);
        expect(stats.length() < 2048 && stats.contains("\"tcp\":{") && stats.contains("\"flows_opened\":0"));
        checkControlsAndStop(root);
        expect(nativeStop(3) == 0 && aliases(idle) == 1);
        expect("3/0".equals(events.poll(5, TimeUnit.SECONDS)));

        expect(nativeStart(4, root, profile, hangup, 1500) == 0);
        expect("4/5".equals(events.poll(5, TimeUnit.SECONDS)));
        expect(aliases(hangup) == 1 && nativeStop(4) == 0);
        expect(nativeStart(5, root, root + "/flow.yaml", traffic, 1500) == 0);
        try {
            expect(protecting.tryAcquire(5, TimeUnit.SECONDS) && ownerFound);
            String flows = nativeControl(5, "{\"op\":\"connections\"}");
            expect(flows.contains("\"chain\":[\"DIRECT\",\"Inner\",\"Outer\"]"));
            expect(flows.contains("\"target\":\"127.0.0.1:39001\"") && !flows.contains("10.111.0.1"));
            expect(flows.contains("\"network\":\"udp\"") && flows.contains("\"id\":1"));
            expect(OK.equals(nativeControl(5, "{\"op\":\"close\",\"id\":1}")));
            // Both runtime threads are in protectFd. A queued reload must give
            // the lifecycle executor back to stop before either callback returns.
            var probe = blockProbe(5);
            var stop = CompletableFuture.supplyAsync(() -> {
                expect(nativeUpdateConfig(5, profile) == 11);
                return nativeStop(5);
            });
            expect(stop.get(8, TimeUnit.SECONDS) == 12);
            expect(nativeStop(5) == 12 && aliases(traffic) == 1);
            expect(STOPPED.equals(probe.get(2, TimeUnit.SECONDS)));
            expect(STOPPED.equals(nativeControl(5, DASHBOARD)));
            expect(nativeRevokeSocketProtector() == 0 && nativeInstallSocketProtector() == 3);
            expect(nativeStart(6, root, profile, idle, 1500) == 3);
        } finally {
            release.release(2);
        }
        expect("5/0".equals(events.poll(6, TimeUnit.SECONDS)) && aliases(traffic) == 1);
        expect(nativeInstallSocketProtector() == 0);
        expect(nativeStartGlobalNodes(6, root, root + "/global-direct.toml", idle, 1500) == 2);
        expect(aliases(idle) == 1);
        expect(nativeStart(6, root, root + LEGACY_NAME, idle, 1500) == 0 && nativeStop(5) == 0);
        expect(nativeControl(6, DASHBOARD).contains("\"mode\":\"rule\""));
        expect(nativeUpdateGlobalNodes(6, root + "/proxy-only.yaml") == 0);
        expect(nativeControl(6, DASHBOARD).contains("\"mode\":\"global\""));
        expect(nativeControl(6, "{\"op\":\"groups\"}").contains("\"now\":\"local\""));
        // Let the same generation resume. A rejected topology change behind the
        // cancelled reload proves the worker drained it without changing mode.
        var first = blockProbe(6);
        var second = blockProbe(6);
        try {
            expect(nativeUpdateConfig(6, root + "/direct.yaml") == 11);
            expect(nativeUpdateConfig(6, root + "/dns.yaml") == 11); // Queue still full.
        } finally {
            release.release(2);
        }
        expect("{\"code\":11}".equals(first.get(3, TimeUnit.SECONDS)));
        expect("{\"code\":11}".equals(second.get(3, TimeUnit.SECONDS)));
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
        int code;
        while ((code = nativeUpdateConfig(6, root + "/dns.yaml")) == 11 && System.nanoTime() < deadline) {
            Thread.sleep(1);
        }
        expect(code == 7);
        expect(nativeControl(6, DASHBOARD).contains("\"mode\":\"global\""));
        for (String file : NEED_POLICY) expect(nativeUpdateGlobalNodes(6, root + file) == 2);
        for (String file : new String[] { "/direct.yaml", "/global.yaml", "/reject.yaml" }) {
            expect(nativeUpdateGlobalNodes(6, root + file) == 2);
        }
        expect(nativeControl(6, DASHBOARD).contains("\"mode\":\"global\""));
        expect(nativeUpdateConfig(6, root + LEGACY_NAME) == 0);
        expect(nativeControl(6, DASHBOARD).contains("\"mode\":\"rule\""));
        expect(Files.mismatch(Path.of(root + LEGACY_NAME), Path.of(root + "/proxy-only.yaml")) == -1);
        expect(nativeStop(6) == 0 && "6/0".equals(events.poll(5, TimeUnit.SECONDS)));
        expect(nativeRevokeSocketProtector() == 0 && nativeRevokeSocketProtector() == 0);
        expect(nativeInstallSocketProtector() == 0);
        expect(nativeStartChecked(7, root, profile, idle, 1500, true, false) == 2);
        checkDnsReplacement(7, root, idle, true, true);
        checkDnsReplacement(8, root, idle, false, false);
        expect(nativeStartGlobalNodes(9, root, root + "/nodes.toml", idle, 1500) == 0);
        expect(nativeControl(9, DASHBOARD).contains("\"mode\":\"global\""));
        expect(aliases(idle) == 2);
        // The parent checks peer EOF after an exit with both descriptors live.
        Runtime.getRuntime().halt(0);
    }
}
