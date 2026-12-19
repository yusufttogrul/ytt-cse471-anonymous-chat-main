package ytt.net;

import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Connects one node to the overlay network. A client only has its local subnet. A gateway also
 * has uplinks, and forwards every new packet between them. It never needs to decrypt anything.
 */
public final class Overlay {
    /** Counters shown in the status bar. */
    public record Stats(long sent, long received, long relayed, long duplicates, long lost) {}

    private static final long DUPLICATE_WINDOW_MILLIS = 60_000;

    private record Port(Segment segment, PacedSender sender) {}

    private final Port local;
    private final List<Port> uplinks = new ArrayList<>();
    private final DuplicateFilter filter =
            new DuplicateFilter(DUPLICATE_WINDOW_MILLIS, () -> System.nanoTime() / 1_000_000);
    private volatile Consumer<Packet> watcher = packet -> {};
    private final SecureRandom random = new SecureRandom();
    private final AtomicLong sent = new AtomicLong(), received = new AtomicLong(),
            relayed = new AtomicLong(), duplicates = new AtomicLong(), lost = new AtomicLong();

    public Overlay(Segment local, List<? extends Segment> uplinks) {
        this.local = new Port(local, new PacedSender(local, lost, packet -> watcher.accept(packet)));
        for (Segment uplink : uplinks) this.uplinks.add(new Port(uplink, new PacedSender(uplink, lost, packet -> {})));
    }

    /** {@code receiver} gets every new packet, from several threads. */
    public void start(Consumer<Packet> receiver) {
        local.segment.start(raw -> receive(raw, false, receiver));
        for (Port uplink : uplinks) uplink.segment.start(raw -> receive(raw, true, receiver));
    }

    /** {@code watcher} is told about every packet at the moment it leaves for the local subnet. */
    public void watchSending(Consumer<Packet> watcher) {
        this.watcher = watcher;
    }

    /** Splits a message into packets, sends them to everybody and returns them. */
    public List<Packet> broadcast(byte kind, byte[] message) {
        List<Packet> packets = Packet.split(kind, message, random);
        packets.forEach(this::send);
        // Only the first part tells the receiver that a message is theirs, so it is sent twice.
        if (packets.size() > 1) send(packets.get(0).again(1));
        return packets;
    }

    public void send(Packet packet) {
        filter.firstTime(packet);              // our own packet may come back through a loop
        sent.incrementAndGet();
        local.sender.add(packet);
        for (Port uplink : uplinks) uplink.sender.add(packet);
    }

    private void receive(byte[] raw, boolean fromUplink, Consumer<Packet> receiver) {
        Packet packet = Packet.decode(raw);
        if (packet == null) return;
        if (!filter.firstTime(packet)) {
            duplicates.incrementAndGet();
            return;
        }
        received.incrementAndGet();
        receiver.accept(packet);
        if (uplinks.isEmpty() || packet.ttl() <= 1) return;

        // Sources are spoofed, so we cannot tell which neighbour sent it. It goes to all of
        // them, and the one that already has it drops the duplicate.
        Packet next = packet.nextHop();
        relayed.incrementAndGet();
        if (fromUplink) local.sender.add(next);
        for (Port uplink : uplinks) uplink.sender.add(next);
    }

    public Stats stats() {
        return new Stats(sent.get(), received.get(), relayed.get(), duplicates.get(), lost.get());
    }

    /** Sends the remaining short messages, then closes the sockets. */
    public void close() {
        List<Port> all = new ArrayList<>(uplinks);
        all.add(local);
        for (Port port : all) port.sender.finish();
        for (Port port : all) port.segment.close();
    }
}
