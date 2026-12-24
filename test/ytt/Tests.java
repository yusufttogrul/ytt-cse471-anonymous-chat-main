package ytt;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.BooleanSupplier;
import ytt.chat.ChatListener;
import ytt.chat.ChatSession;
import ytt.chat.Peer;
import ytt.crypto.Envelope;
import ytt.crypto.Hello;
import ytt.crypto.Identity;
import ytt.net.Assembler;
import ytt.net.DuplicateFilter;
import ytt.net.GatewayList;
import ytt.net.Ipv4;
import ytt.net.Overlay;
import ytt.net.Packet;
import ytt.net.Segment;

/** Runs without a test framework: java -cp ... ytt.Tests. The tests run side by side. */
public final class Tests {
    private interface Test {
        void run() throws Exception;
    }

    public static void main(String[] args) throws Exception {
        Map<String, Test> tests = new LinkedHashMap<>();
        tests.put("packet format", Tests::packetFormat);
        tests.put("duplicate filter", Tests::duplicateFilter);
        tests.put("multi-part messages", Tests::multiPart);
        tests.put("RSA envelope", Tests::envelope);
        tests.put("gateway list", Tests::gatewayList);
        tests.put("three subnets in a loop", Tests::threeSubnetsInALoop);
        tests.put("chain of six subnets", Tests::chainOfSubnets);
        tests.put("client does not relay", Tests::clientDoesNotRelay);
        tests.put("replays and forgeries", Tests::replays);
        tests.put("lost hello is repaired", Tests::lostHello);
        tests.put("lost part is reported", Tests::lostPart);
        tests.put("lost parts are repeated", Tests::lostPartsAreRepeated);
        tests.put("missing parts are listed", Tests::missingParts);
        tests.put("silent peer times out", Tests::silentPeer);
        tests.put("disconnect stops a file", Tests::disconnectDuringFile);

        ExecutorService pool = Executors.newFixedThreadPool(6);
        Map<String, Future<?>> results = new LinkedHashMap<>();
        tests.forEach((name, test) -> results.put(name, pool.submit(() -> {
            test.run();
            return null;
        })));
        int failed = 0;
        for (var result : results.entrySet()) {
            try {
                result.getValue().get();
                System.out.println("ok    " + result.getKey());
            } catch (java.util.concurrent.ExecutionException e) {
                failed++;
                System.out.println("FAIL  " + result.getKey());
                e.getCause().printStackTrace(System.out);
            }
        }
        System.out.println(failed == 0 ? "all " + tests.size() + " tests passed" : failed + " FAILED");
        System.exit(failed == 0 ? 0 : 1);
    }

    // ---- building blocks ----

    private static void packetFormat() {
        byte[] message = randomBytes(3000);
        List<Packet> packets = Packet.split(Packet.SEALED, message, new Random(1));
        check(packets.size() == 3, "3000 bytes need 3 packets");
        for (Packet packet : packets) {
            byte[] raw = packet.encode();
            check(raw.length <= 1472, "fits one Ethernet frame");
            Packet back = Packet.decode(raw);
            check(back.id() == packet.id() && back.index() == packet.index()
                    && back.count() == 3 && Arrays.equals(back.data(), packet.data()), "survives a round trip");
            for (int cut = 0; cut < raw.length; cut++) {
                check(Packet.decode(Arrays.copyOf(raw, cut)) == null, "truncated packet refused");
            }
        }
        Random random = new Random(2);
        for (int i = 0; i < 100_000; i++) {
            byte[] junk = packets.get(0).encode();
            for (int j = 0; j < 4; j++) junk[random.nextInt(20)] = (byte) random.nextInt();
            Packet.decode(junk);                // must never throw
        }
    }

    private static void duplicateFilter() {
        long[] time = {0};
        DuplicateFilter filter = new DuplicateFilter(1000, () -> time[0]);
        List<Packet> packets = Packet.split(Packet.SEALED, new byte[2000], new Random(1));
        check(filter.firstTime(packets.get(0)) && filter.firstTime(packets.get(1)), "parts are different packets");
        time[0] = 999;
        check(!filter.firstTime(packets.get(0).nextHop()), "same packet over another path");
        check(filter.firstTime(packets.get(0).again(2)), "a repeated part may pass");
        time[0] = 1000;
        check(filter.firstTime(packets.get(0)), "forgotten after the time window");
    }

    private static void multiPart() {
        long[] time = {0};
        Assembler assembler = new Assembler(first -> first.data()[0] == 1, 1000, () -> time[0]);
        byte[] a = randomBytes(100_000), b = randomBytes(50_000), other = randomBytes(50_000);
        a[0] = b[0] = 1;
        other[0] = 2;
        List<Packet> mixed = new ArrayList<>();
        for (byte[] message : List.of(a, b, other)) mixed.addAll(Packet.split(Packet.SEALED, message, new Random()));
        mixed.addAll(mixed.subList(0, 20));     // some duplicates
        Collections.shuffle(mixed, new Random(3));
        List<byte[]> complete = new ArrayList<>();
        for (Packet packet : mixed) {
            byte[] message = assembler.add(packet);
            if (message != null) complete.add(message);
        }
        check(complete.size() == 2, "the two messages for us are complete, got " + complete.size());
        check(complete.stream().anyMatch(m -> Arrays.equals(m, a)), "first message");
        check(complete.stream().anyMatch(m -> Arrays.equals(m, b)), "second message");
        time[0] = 5000;
        assembler.expire();
        Packet.split(Packet.SEALED, a, new Random()).stream().limit(5).forEach(assembler::add);
        check(assembler.expire().isEmpty(), "not expired yet");
        time[0] = 7000;
        check(assembler.expire().size() == 1 && assembler.expire().isEmpty(), "expired once");
    }

    private static void envelope() throws Exception {
        Identity alice = Identity.generate(), bob = Identity.generate(), eve = Identity.generate();
        for (int size : new int[] {0, 1, 172, 173, 174, 190, 5000}) {
            byte[] content = randomBytes(size);
            byte[] sealed = Envelope.seal(alice, bob.publicKey(), Envelope.Type.PRIVATE, content);
            check(sealed.length % 256 == 0, "only whole RSA blocks");
            Envelope opened = Envelope.open(bob, sealed);
            check(opened.type() == Envelope.Type.PRIVATE && Arrays.equals(opened.content(), content), "opens");
            check(opened.signedBy(alice.publicKey(), bob), "signature");
            check(!opened.signedBy(eve.publicKey(), bob), "not signed by eve");
            check(!opened.signedBy(alice.publicKey(), eve), "bob cannot pass it on to eve as alice's");
            check(Envelope.peek(eve, sealed) == null && Envelope.peek(bob, sealed).type() == Envelope.Type.PRIVATE && Envelope.open(eve, sealed) == null, "eve cannot read it");
            sealed[sealed.length - 1] ^= 1;
            check(Envelope.open(bob, sealed) == null, "damage is noticed");
        }
        byte[] hello = Hello.encode(alice, "alice");
        check(Hello.decode(hello).nickname().equals("alice"), "hello");
        for (int i = 0; i < hello.length; i += 5) {
            byte[] forged = hello.clone();
            forged[i] ^= 1;
            check(Hello.decode(forged) == null, "changed hello refused");
        }
        for (int cut = 0; cut < hello.length; cut++) {
            check(Hello.decode(Arrays.copyOf(hello, cut)) == null, "truncated hello refused");
        }
    }

    private static void gatewayList() {
        Set<Integer> list = GatewayList.parse("# gateways\n10.0.1.1\n\n10.0.2.9 # lab\n10.0.1.7\n");
        check(list.size() == 3, "three addresses");
        Ipv4.Card subnet = new Ipv4.Card("eth0", Ipv4.parse("192.168.1.4"), 24);
        Ipv4.Card link = new Ipv4.Card("eth1", Ipv4.parse("10.0.1.1"), 24);
        var neighbours = GatewayList.neighbours(list, List.of(subnet, link));
        check(neighbours.equals(Map.of(link, List.of(Ipv4.parse("10.0.1.7")))), "only the direct neighbour, not us");
        for (String bad : List.of("10.0.0", "10.0.0.256", "a.b.c.d", "10.0.0.1.2")) {
            try {
                GatewayList.parse(bad);
            } catch (IllegalArgumentException expected) {
                continue;
            }
            throw new AssertionError(bad + " accepted");
        }
    }

    // ---- whole network ----

    private static final class User implements ChatListener {
        final Identity identity = Identity.generate();
        final ChatSession session;
        volatile List<Peer> online = List.of();
        final List<String> log = new CopyOnWriteArrayList<>();
        final List<byte[]> files = new CopyOnWriteArrayList<>();

        User(String name, VirtualLan lan, VirtualLan... links) throws Exception {
            List<Segment> uplinks = Arrays.stream(links).map(VirtualLan::attach).toList();
            session = new ChatSession(identity, name, new Overlay(lan.attach(), uplinks), this);
            session.start();
        }

        boolean sees(int count) {
            return online.size() == count;
        }

        Peer find(String name) {
            return online.stream().filter(p -> p.toString().startsWith(name + "#")).findFirst().orElseThrow();
        }

        boolean got(String entry) {
            return log.contains(entry);
        }

        @Override public void joined(Peer peer) {}

        @Override public void left(Peer peer, String reason) {
            log.add("left " + name(peer) + ": " + reason);
        }

        @Override public void online(List<Peer> peers) {
            online = peers;
        }

        @Override public void message(Peer from, String text, boolean isPrivate) {
            log.add((isPrivate ? "private " : "all ") + name(from) + ": " + text);
        }

        @Override public void file(Peer from, String name, byte[] content) {
            log.add("file " + name(from) + ": " + name);
            files.add(content);
        }

        @Override public void transfer(Peer peer, boolean sending, int done, int total) {
            if (done == total) log.add((sending ? "sent to " : "received from ") + name(peer));
        }

        @Override public void transferFailed(Peer peer) {
            log.add("failed from " + name(peer));
        }

        @Override public void notice(String text) {
            log.add("notice " + text);
        }

        private static String name(Peer peer) {
            return peer.toString().split("#")[0];
        }
    }

    private static void threeSubnetsInALoop() throws Exception {
        VirtualLan a = new VirtualLan(), b = new VirtualLan(), c = new VirtualLan();
        VirtualLan ab = new VirtualLan(), bc = new VirtualLan(), ca = new VirtualLan();
        User gwA = new User("gwA", a, ab, ca), gwB = new User("gwB", b, ab, bc), gwC = new User("gwC", c, bc, ca);
        User alice = new User("alice", a), bob = new User("bob", a), carol = new User("carol", b), dave = new User("dave", c);
        List<User> all = List.of(gwA, gwB, gwC, alice, bob, carol, dave);
        await("everybody knows everybody", 15, () -> all.stream().allMatch(u -> u.sees(6)));

        alice.session.sendToAll("hello everyone, çğış");
        await("chat reaches all subnets", 5, () -> all.stream().filter(u -> u != alice)
                .allMatch(u -> u.got("all alice: hello everyone, çğış")));

        String longText = "0123456789".repeat(6000);
        carol.session.sendToAll(longText);
        await("60 KB message", 20, () -> all.stream().filter(u -> u != carol)
                .allMatch(u -> u.got("all carol: " + longText)));

        alice.session.sendPrivate(alice.find("dave"), "only for dave");
        await("private chat", 5, () -> dave.got("private alice: only for dave"));

        byte[] file = randomBytes(1024 * 1024);
        dave.session.sendFile(dave.find("alice"), "../../photo.png", file);
        await("file arrives unchanged", 40, () -> alice.files.size() == 1 && Arrays.equals(alice.files.get(0), file));
        check(alice.got("file dave: photo.png"), "file name cannot leave the folder");
        for (User user : all) {
            if (user != dave) check(!user.log.toString().contains("only for dave"), "nobody else reads it");
            if (user != alice) check(user.files.isEmpty(), "nobody else gets the file");
        }

        Thread.sleep(500);
        for (VirtualLan lan : List.of(a, b, c, ab, bc, ca)) {
            check(!contains(lan.wire, "only for dave") && !contains(lan.wire, "hello everyone")
                    && !contains(lan.wire, "photo.png"), "nothing readable on the wire");
        }
        check(gwA.session.stats().duplicates() > 0, "the loop did produce duplicates");
        // Each packet crosses a subnet once, plus at most once per neighbouring gateway on a link.
        Map<String, Integer> copies = new java.util.HashMap<>();
        for (byte[] raw : a.wire) {
            Packet packet = Packet.decode(raw);
            copies.merge(packet.id() + "/" + packet.index() + "/" + packet.round(), 1, Integer::sum);
        }
        check(copies.values().stream().allMatch(n -> n == 1), "every packet appears once in subnet A");

        bob.session.quit();
        await("quit is seen everywhere", 5, () -> all.stream().filter(u -> u != bob)
                .allMatch(u -> u.sees(5) && u.got("left bob: signed off")));
        for (User user : all) user.session.quit();
        for (User user : all) check(!user.log.toString().contains("notice"), "no errors: " + user.log.size());
    }

    private static void chainOfSubnets() throws Exception {
        int length = 6;
        VirtualLan[] lans = new VirtualLan[length], links = new VirtualLan[length - 1];
        Arrays.setAll(lans, i -> new VirtualLan());
        Arrays.setAll(links, i -> new VirtualLan());
        List<User> all = new ArrayList<>();
        for (int i = 0; i < length; i++) {
            VirtualLan[] mine = java.util.stream.Stream.of(i - 1, i).filter(l -> l >= 0 && l < length - 1)
                    .map(l -> links[l]).toArray(VirtualLan[]::new);
            all.add(new User("gw" + i, lans[i], mine));
        }
        User first = new User("first", lans[0]), last = new User("last", lans[length - 1]);
        all.add(first);
        all.add(last);
        await("everybody knows everybody", 25, () -> all.stream().allMatch(u -> u.sees(length + 1)));
        first.session.sendPrivate(first.find("last"), "far away");
        await("message crosses all subnets", 5, () -> last.got("private first: far away"));
        for (User user : all) user.session.quit();
    }

    private static void clientDoesNotRelay() throws Exception {
        VirtualLan a = new VirtualLan(), b = new VirtualLan();
        User alice = new User("alice", a), bob = new User("bob", b);
        Thread.sleep(1500);
        check(alice.sees(0) && bob.sees(0), "no gateway, no contact");
        alice.session.quit();
        check(a.wire.stream().anyMatch(raw -> Packet.decode(raw).kind() == Packet.SEALED),
                "the quit message is broadcast even if nobody is there");
        bob.session.quit();
    }

    private static void replays() throws Exception {
        VirtualLan lan = new VirtualLan();
        User alice = new User("alice", lan), bob = new User("bob", lan);
        await("they meet", 15, () -> alice.sees(1) && bob.sees(1));
        alice.session.sendToAll("once");
        await("message", 5, () -> bob.got("all alice: once"));
        replayEverything(lan);
        Thread.sleep(700);
        check(Collections.frequency(bob.log, "all alice: once") == 1, "a replayed message is not shown again");
        alice.session.quit();
        await("quit", 5, () -> bob.sees(0));
        replayEverything(lan);
        Thread.sleep(700);
        check(bob.sees(0), "a replayed hello does not bring alice back");
        bob.session.quit();
    }

    /** The attacker gives every recorded packet a new id, so the duplicate filter cannot help. */
    private static void replayEverything(VirtualLan lan) {
        for (byte[] raw : List.copyOf(lan.wire)) {
            Packet p = Packet.decode(raw);
            lan.inject(new Packet(p.kind(), p.ttl(), p.round(), ~p.id(), p.index(), p.count(), p.data()).encode());
        }
    }

    private static void lostHello() throws Exception {
        VirtualLan lan = new VirtualLan();
        lan.loss = raw -> true;
        User alice = new User("alice", lan), bob = new User("bob", lan);
        Thread.sleep(500);
        lan.loss = raw -> false;
        await("the next hello repairs it", 15, () -> alice.sees(1) && bob.sees(1));
        alice.session.quit();
        bob.session.quit();
    }

    private static void lostPart() throws Exception {
        VirtualLan lan = new VirtualLan();
        User alice = new User("alice", lan), bob = new User("bob", lan);
        await("they meet", 15, () -> alice.sees(1) && bob.sees(1));
        lan.loss = raw -> Packet.decode(raw).index() == 3;
        alice.session.sendPrivate(alice.find("bob"), "x".repeat(20_000));
        await("bob is told", 30, () -> bob.log.toString().contains("incoming message(s) lost"));
        alice.session.quit();
        bob.session.quit();
    }

    /** Two subnets, and every tenth packet is lost on each of the three networks in between. */
    private static void lostPartsAreRepeated() throws Exception {
        VirtualLan a = new VirtualLan(), b = new VirtualLan(), ab = new VirtualLan();
        User gwA = new User("gwA", a, ab), gwB = new User("gwB", b, ab);
        User alice = new User("alice", a), bob = new User("bob", b);
        await("they meet", 15, () -> alice.sees(3) && bob.sees(3));
        Random random = new Random(5);
        for (VirtualLan lan : List.of(a, b, ab)) {
            lan.loss = raw -> {
                synchronized (random) {
                    return random.nextInt(10) == 0;
                }
            };
        }
        byte[] file = randomBytes(500_000);
        alice.session.sendFile(alice.find("bob"), "photo.jpg", file);
        await("the file is complete in spite of the losses", 40,
                () -> bob.files.size() == 1 && Arrays.equals(bob.files.get(0), file));
        check(alice.got("sent to bob") && bob.got("received from alice"), "progress reaches the end");
        check(!gwA.log.toString().contains("received from"), "gateways do not notice a file");
        for (VirtualLan lan : List.of(a, b, ab)) lan.loss = raw -> false;
        Thread.sleep(4000);
        int before = a.wire.size();
        Thread.sleep(3000);
        check(a.wire.size() - before < 20, "nobody keeps asking after the file is complete");
        check(bob.files.size() == 1, "the file arrives once");
        for (User user : List.of(gwA, gwB, alice, bob)) user.session.quit();
    }

    private static void missingParts() {
        long[] time = {0};
        Assembler assembler = new Assembler(first -> first.data()[0] == 1, 20_000, () -> time[0]);
        byte[] mine = new byte[10 * Packet.MAX_DATA], other = new byte[10 * Packet.MAX_DATA];
        mine[0] = 1;
        List<Packet> packets = Packet.split(Packet.SEALED, mine, new Random(1));
        for (Packet packet : packets) if (packet.index() % 4 != 3) assembler.add(packet);
        for (Packet packet : Packet.split(Packet.SEALED, other, new Random(2))) if (packet.index() != 5) assembler.add(packet);
        time[0] = 1499;
        check(assembler.stalled(1500, 100, 2).isEmpty(), "still arriving");
        time[0] = 1500;
        check(assembler.stalled(1500, 100, 2).equals(List.of(new Assembler.Gap(packets.get(0).id(), List.of(3, 7)))),
                "only our message, only the missing parts");
        check(assembler.stalled(1500, 100, 2).isEmpty(), "not twice at the same time");
        time[0] = 3000;
        check(assembler.stalled(1500, 1, 2).get(0).missing().equals(List.of(3)), "limited number of parts");
        time[0] = 9000;
        check(assembler.stalled(1500, 100, 2).isEmpty(), "gives up without an answer");
        check(assembler.add(packets.get(3).again(2)) == null && assembler.received(packets.get(0).id()) == 9, "progress");
        check(Arrays.equals(assembler.add(packets.get(7).again(2)), mine), "complete");
        check(assembler.add(packets.get(0).again(1)) == null, "a late copy does not start it again");
        time[0] = 12_000;
        check(assembler.stalled(1500, 100, 2).isEmpty(), "nothing is missing any more");
    }

    private static void silentPeer() throws Exception {
        VirtualLan lan = new VirtualLan();
        User alice = new User("alice", lan), bob = new User("bob", lan);
        await("they meet", 15, () -> alice.sees(1) && bob.sees(1));
        lan.loss = raw -> true;                 // like pulling the cable
        await("both time out", 45, () -> alice.got("left bob: timed out") && bob.got("left alice: timed out"));
        lan.loss = raw -> false;
        await("they find each other again", 15, () -> alice.sees(1) && bob.sees(1));
        alice.session.quit();
        bob.session.quit();
    }

    private static void disconnectDuringFile() throws Exception {
        VirtualLan lan = new VirtualLan();
        User alice = new User("alice", lan), bob = new User("bob", lan);
        await("they meet", 15, () -> alice.sees(1) && bob.sees(1));
        alice.session.sendFile(alice.find("bob"), "big.bin", randomBytes(ChatSession.MAX_FILE));
        await("sending", 15, () -> lan.wire.size() > 200);
        alice.session.quit();
        int size = lan.wire.size();
        check(size < 4000, "the rest of the file is not sent");
        await("quit overtakes the file", 5, () -> bob.got("left alice: signed off"));
        bob.session.quit();
    }

    // ---- helpers ----

    private static void check(boolean condition, String what) {
        if (!condition) throw new AssertionError(what);
    }

    private static void await(String what, int seconds, BooleanSupplier condition) throws InterruptedException {
        long end = System.nanoTime() + seconds * 1_000_000_000L;
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > end) throw new AssertionError("timeout: " + what);
            Thread.sleep(20);
        }
    }

    private static byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        new Random().nextBytes(bytes);
        return bytes;
    }

    private static boolean contains(List<byte[]> wire, String text) {
        String needle = new String(text.getBytes(StandardCharsets.UTF_8), StandardCharsets.ISO_8859_1);
        return wire.stream().anyMatch(raw -> new String(raw, StandardCharsets.ISO_8859_1).contains(needle));
    }
}
