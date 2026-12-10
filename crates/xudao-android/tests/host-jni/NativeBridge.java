package io.xudao.android;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/** Linux fixture for the service ABI, including callbacks from a Rust-created thread. */
public final class NativeBridge {
    private static native int nativeValidateConfig(String directory, String profile, int mtu);
    private static native int nativeStart(long generation, String root, String profile, int fd, int mtu);
    private static native int nativeStop(long generation);
    private static native int nativeUpdateConfig(long generation, String profile);
    private static native String nativeStats(long generation);
    private static native int nativeInstallSocketProtector();
    private static native boolean nativeInstallOwnerUid(String ipv4, String ipv6);
    private static native int nativeRevokeSocketProtector();
    private static final LinkedBlockingQueue<String> events = new LinkedBlockingQueue<>();

    private static final CountDownLatch protecting = new CountDownLatch(1);
    private static final CountDownLatch release = new CountDownLatch(1);
    private static volatile boolean ownerFound;

    public static boolean protectFd(int fd) throws InterruptedException {
        expect(fd >= 0 && ownerFound);
        protecting.countDown();
        expect(release.await(20, TimeUnit.SECONDS));
        return false;
    }

    public static int lookupConnectionOwnerUid(int proto, String local, int lp, String remote, int rp) {
        ownerFound = proto == 17 && local.equals("10.111.0.1") && lp == 34567 && remote.equals("127.0.0.1") && rp == 39001;
        return ownerFound ? 42 : -1;
    }
    public static void onNativeEvent(long generation, int code) {
        // A synchronous reentry must see the retired session without deadlocking.
        expect(nativeStats(generation).equals("{\"code\":4}"));
        events.add(generation + "/" + code);
    }

    private static void expect(boolean value) {
        if (!value) throw new AssertionError();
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

    public static void main(String[] args) throws Exception {
        System.load(args[0]);
        String root = args[1];
        String profile = root + "/vpn.yaml";
        int idle = Integer.parseInt(args[2]);
        int hangup = Integer.parseInt(args[3]);
        int blocking = Integer.parseInt(args[4]);
        int traffic = Integer.parseInt(args[5]);
        expect(nativeStop(1) == 0 && nativeUpdateConfig(1, profile) == 4);
        expect(nativeValidateConfig(root, profile, 1500) == 0);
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
        expect(nativeStop(3) == 0 && nativeStop(3) == 0 && aliases(idle) == 1);
        expect("3/0".equals(events.poll(5, TimeUnit.SECONDS)));

        expect(nativeStart(4, root, profile, hangup, 1500) == 0);
        expect("4/5".equals(events.poll(5, TimeUnit.SECONDS)));
        expect(aliases(hangup) == 1 && nativeStop(4) == 0);
        expect(nativeStart(5, root, profile, traffic, 1500) == 0);
        try {
            expect(protecting.await(5, TimeUnit.SECONDS));
            expect(nativeStop(5) == 12 && nativeStop(5) == 12);
            expect(nativeRevokeSocketProtector() == 0 && nativeInstallSocketProtector() == 3);
            expect(nativeStart(6, root, profile, idle, 1500) == 3);
        } finally {
            release.countDown();
        }
        expect("5/0".equals(events.poll(6, TimeUnit.SECONDS)) && aliases(traffic) == 1);
        expect(nativeInstallSocketProtector() == 0);
        expect(nativeStart(6, root, profile, idle, 1500) == 0 && nativeStop(5) == 0);
        expect(nativeStop(6) == 0 && "6/0".equals(events.poll(5, TimeUnit.SECONDS)));
        expect(nativeRevokeSocketProtector() == 0 && nativeRevokeSocketProtector() == 0);
        expect(nativeInstallSocketProtector() == 0 && nativeStart(7, root, profile, idle, 1500) == 0);
        expect(aliases(idle) == 2);
        // The parent checks peer EOF after an exit with both descriptors live.
        Runtime.getRuntime().halt(0);
    }
}
