package ytt.chat;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import ytt.crypto.Envelope;
import ytt.crypto.Envelope.Type;
import ytt.crypto.Hello;
import ytt.crypto.Identity;
import ytt.net.Assembler;
import ytt.net.Overlay;
import ytt.net.Packet;

/** One stay on the chat network, from Connect to Disconnect. All state is used by one thread. */
public final class ChatSession {
    public static final int MAX_FILE = 5 * 1024 * 1024;
    public static final int MAX_TEXT = 64 * 1024;
    private static final int HELLO_MILLIS = 10_000;
    private static final int OFFLINE_MILLIS = 35_000;
    private static final int PART_TIMEOUT_MILLIS = 20_000;
    private static final int RESEND_MILLIS = 1500;
    private static final int RESEND_PARTS = 300;
    private static final int RESEND_ATTEMPTS = 5;
    private static final int MAX_ROUND = 120;
    private static final int KEEP_SENT_MILLIS = 120_000;
    private static final long KEEP_SENT_BYTES = 40L * 1024 * 1024;
    private static final int PROGRESS_STEP = 16;
    private static final int MAX_PEERS = 500;

    /** A long message we sent. Its packets are kept for a while in case some have to be repeated. */
    private static final class Outgoing {
        final Peer to;
        final Type type;
        final List<Packet> packets;
        long lastUsed = now();
        int round = 1;

        Outgoing(Peer to, Type type, List<Packet> packets) {
            this.to = to;
            this.type = type;
            this.packets = packets;
        }
    }

    private final Identity me;
    private final String nickname;
    private final Overlay overlay;
    private final ChatListener listener;
    private final Assembler assembler;
    private final Map<String, Peer> peers = new LinkedHashMap<>();
    private final Map<String, Long> departed = new HashMap<>();
    private final Map<Long, Outgoing> outgoing = new LinkedHashMap<>();
    private final Map<Long, Envelope.Head> incoming = new HashMap<>();
    private final Random random = new Random();
    private final ScheduledExecutorService worker = Executors.newSingleThreadScheduledExecutor(task -> {
        Thread thread = new Thread(task, "chat-session");
        thread.setDaemon(true);
        return thread;
    });
    private boolean replyPlanned;

    public ChatSession(Identity me, String nickname, Overlay overlay, ChatListener listener) {
        this.me = me;
        this.nickname = nickname;
        this.overlay = overlay;
        this.listener = listener;
        this.assembler = new Assembler(this::isForUs, PART_TIMEOUT_MILLIS, ChatSession::now);
    }

    public void start() {
        overlay.watchSending(packet -> {
            if (packet.count() > 1 && packet.round() == 0 && isProgressStep(packet.index() + 1, packet.count())) {
                run(() -> reportSending(packet));
            }
        });
        overlay.start(packet -> run(() -> receive(packet)));
        run(this::heartbeat);
        worker.scheduleWithFixedDelay(guarded(this::checkTimeouts), 1, 1, TimeUnit.SECONDS);
    }

    public void sendToAll(String text) {
        byte[] content = text.getBytes(StandardCharsets.UTF_8);
        run(() -> sealToEverybody(Type.CHAT, content));
    }

    public void sendPrivate(Peer to, String text) {
        run(() -> seal(to, Type.PRIVATE, text.getBytes(StandardCharsets.UTF_8)));
    }

    public void sendFile(Peer to, String name, byte[] content) {
        if (content.length > MAX_FILE) throw new IllegalArgumentException("file too large");
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        run(() -> seal(to, Type.FILE, ByteBuffer.allocate(2 + nameBytes.length + content.length)
                .putShort((short) nameBytes.length).put(nameBytes).put(content).array()));
    }

    /** Broadcasts the quit message and leaves. Blocks for a moment: do not call it from the GUI. */
    public synchronized void quit() {
        if (worker.isShutdown()) return;
        try {
            worker.submit(guarded(() -> sealToEverybody(Type.QUIT, new byte[0]))).get(5, TimeUnit.SECONDS);
        } catch (ExecutionException | TimeoutException e) {
            listener.notice("The quit message could not be sent.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        worker.shutdownNow();       // also cancels the next hello
        overlay.close();
    }

    public Overlay.Stats stats() {
        return overlay.stats();
    }

    // ---- everything below runs on the worker thread ----

    private interface Task {
        void run() throws GeneralSecurityException;
    }

    private void run(Task task) {
        try {
            worker.execute(guarded(task));
        } catch (RejectedExecutionException e) {
            // we are signing off
        }
    }

    /** One bad packet must not stop the session. */
    private Runnable guarded(Task task) {
        return () -> {
            try {
                task.run();
            } catch (GeneralSecurityException | RuntimeException e) {
                listener.notice("Internal error: " + e);
            }
        };
    }

    private static long now() {
        return System.nanoTime() / 1_000_000;
    }

    /** Repeated announcements repair a lost one, and show that we are still online. */
    private void heartbeat() throws GeneralSecurityException {
        sayHello();
        int delay = HELLO_MILLIS * 8 / 10 + random.nextInt(HELLO_MILLIS * 4 / 10);
        worker.schedule(guarded(this::heartbeat), delay, TimeUnit.MILLISECONDS);
    }

    private void sayHello() throws GeneralSecurityException {
        overlay.broadcast(Packet.HELLO, Hello.encode(me, nickname));
    }

    private void seal(Peer to, Type type, byte[] content) throws GeneralSecurityException {
        List<Packet> packets = overlay.broadcast(Packet.SEALED, Envelope.seal(me, to.key, type, content));
        if (packets.size() > 1) outgoing.put(packets.get(0).id(), new Outgoing(to, type, packets));
    }

    /** RSA encrypts for one key only, so everybody gets a copy of their own. */
    private void sealToEverybody(Type type, byte[] content) throws GeneralSecurityException {
        for (Peer peer : peers.values()) seal(peer, type, content);
        // Alone on the network: still send, so that silence does not tell anything either.
        if (peers.isEmpty()) {
            overlay.broadcast(Packet.SEALED, Envelope.seal(me, me.publicKey(), type, content));
        }
    }

    private void receive(Packet packet) throws GeneralSecurityException {
        byte[] message = assembler.add(packet);
        if (packet.count() > 1) reportReceiving(packet, message != null);
        if (message == null) return;
        if (packet.kind() == Packet.HELLO) receiveHello(message);
        else receiveSealed(message);
    }

    private void receiveHello(byte[] message) {
        Hello hello = Hello.decode(message);
        if (hello == null || hello.key().equals(me.publicKey())) return;
        String id = Identity.fingerprint(hello.key());
        Peer peer = peers.get(id);
        if (peer != null) {
            if (hello.counter() > peer.lastHello) {
                peer.lastHello = hello.counter();
                peer.lastSeenMillis = now();
            }
            return;
        }
        if (peers.size() >= MAX_PEERS || hello.counter() <= departed.getOrDefault(id, 0L)) return;
        peer = new Peer(id, hello.nickname(), hello.key(), hello.counter());
        peer.lastSeenMillis = now();
        peers.put(id, peer);
        listener.joined(peer);
        listener.online(List.copyOf(peers.values()));
        introduceOurselves();
    }

    /** A newcomer needs our key. The random delay keeps all nodes from answering at once. */
    private void introduceOurselves() {
        if (replyPlanned) return;
        replyPlanned = true;
        worker.schedule(guarded(() -> {
            replyPlanned = false;
            sayHello();
        }), 100 + random.nextInt(900), TimeUnit.MILLISECONDS);
    }

    private void receiveSealed(byte[] message) {
        Envelope envelope = Envelope.open(me, message);
        if (envelope == null) return;
        Peer from = peers.get(envelope.sender());
        if (from == null || !envelope.signedBy(from.key, me) || !from.accept(envelope.counter())) return;
        from.lastSeenMillis = now();
        switch (envelope.type()) {
            case CHAT, PRIVATE -> listener.message(from,
                    new String(envelope.content(), StandardCharsets.UTF_8), envelope.type() == Type.PRIVATE);
            case FILE -> receiveFile(from, envelope.content());
            case QUIT -> remove(from, envelope.counter(), "signed off");
            case RESEND -> repeat(from, envelope.content());
        }
    }

    // ---- long messages: progress, and asking for parts that got lost ----

    /** Called for the first part of a message. */
    private boolean isForUs(Packet first) {
        if (first.kind() == Packet.HELLO) return true;
        Envelope.Head head = Envelope.peek(me, first.data());
        if (head != null && first.count() > 1) incoming.put(first.id(), head);
        return head != null;
    }

    private static boolean isProgressStep(int done, int total) {
        return done % PROGRESS_STEP == 0 || done == total;
    }

    private void reportSending(Packet packet) {
        Outgoing message = outgoing.get(packet.id());
        if (message != null && message.type == Type.FILE) {
            listener.transfer(message.to, true, packet.index() + 1, packet.count());
        }
    }

    private void reportReceiving(Packet packet, boolean complete) {
        Envelope.Head head = complete ? incoming.remove(packet.id()) : incoming.get(packet.id());
        if (head == null || head.type() != Type.FILE) return;
        Peer from = peers.get(head.sender());
        int done = complete ? packet.count() : assembler.received(packet.id());
        if (from != null && isProgressStep(done, packet.count())) {
            listener.transfer(from, false, done, packet.count());
        }
    }

    /** The request is an ordinary sealed message, so nobody else learns who is missing what. */
    private void askForMissingParts() throws GeneralSecurityException {
        for (Assembler.Gap gap : assembler.stalled(RESEND_MILLIS, RESEND_PARTS, RESEND_ATTEMPTS)) {
            Envelope.Head head = incoming.get(gap.id());
            Peer from = head == null ? null : peers.get(head.sender());
            if (from == null) continue;
            ByteBuffer request = ByteBuffer.allocate(8 + 2 * gap.missing().size()).putLong(gap.id());
            gap.missing().forEach(index -> request.putShort(index.shortValue()));
            seal(from, Type.RESEND, request.array());
        }
    }

    private void repeat(Peer from, byte[] request) {
        if (request.length < 8) return;
        ByteBuffer in = ByteBuffer.wrap(request);
        Outgoing message = outgoing.get(in.getLong());
        // Only the person it was written to may ask, and not without end.
        if (message == null || !message.to.id().equals(from.id()) || message.round >= MAX_ROUND) return;
        message.round++;
        message.lastUsed = now();
        for (int n = 0; n < RESEND_PARTS && in.remaining() >= 2; n++) {
            int index = in.getShort() & 0xffff;
            if (index < message.packets.size()) overlay.send(message.packets.get(index).again(message.round));
        }
    }

    private void forgetOldMessages() {
        outgoing.values().removeIf(message -> now() - message.lastUsed > KEEP_SENT_MILLIS);
        long parts = outgoing.values().stream().mapToLong(message -> message.packets.size()).sum();
        for (Iterator<Outgoing> i = outgoing.values().iterator(); parts * Packet.MAX_DATA > KEEP_SENT_BYTES; ) {
            parts -= i.next().packets.size();
            i.remove();
        }
    }

    private void receiveFile(Peer from, byte[] content) {
        try {
            ByteBuffer in = ByteBuffer.wrap(content);
            byte[] name = new byte[in.getShort() & 0xffff];
            in.get(name);
            byte[] file = new byte[in.remaining()];
            in.get(file);
            listener.file(from, safeFileName(new String(name, StandardCharsets.UTF_8)), file);
        } catch (BufferUnderflowException e) {
            listener.notice("Received a damaged file from " + from);
        }
    }

    /** The name comes from another person: it must not be able to point to another folder. */
    static String safeFileName(String name) {
        String safe = name.replaceAll(".*[/\\\\]", "").replaceAll("[\\p{C}:*?\"<>|]", "_").strip();
        return safe.isEmpty() || safe.matches("\\.+") ? "file" : safe;
    }

    private void remove(Peer peer, long lastCounter, String reason) {
        peers.remove(peer.id());
        departed.put(peer.id(), lastCounter);      // an old, replayed hello cannot bring them back
        listener.left(peer, reason);
        listener.online(List.copyOf(peers.values()));
    }

    private void checkTimeouts() throws GeneralSecurityException {
        askForMissingParts();
        List<Long> lost = assembler.expire();
        for (long id : lost) {
            Envelope.Head head = incoming.remove(id);
            Peer from = head == null ? null : peers.get(head.sender());
            if (from != null && head.type() == Type.FILE) listener.transferFailed(from);
        }
        if (!lost.isEmpty()) listener.notice(lost.size() + " incoming message(s) lost: some parts never arrived.");
        forgetOldMessages();
        for (Peer peer : List.copyOf(peers.values())) {
            if (now() - peer.lastSeenMillis > OFFLINE_MILLIS) remove(peer, peer.lastHello, "timed out");
        }
    }
}
