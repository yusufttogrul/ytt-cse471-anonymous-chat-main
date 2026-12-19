package ytt.net;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/** Puts multi-part messages back together. Parts may arrive in any order. Not thread safe. */
public final class Assembler {
    /** Parts of a message that should have arrived by now. */
    public record Gap(long id, List<Integer> missing) {}

    private static final long MAX_BYTES = 64L * 1024 * 1024;

    private static final class Partial {
        byte[][] parts;             // null when complete, or when it is for somebody else
        boolean ours;
        int missing;
        long bytes;
        long lastPart;
        long lastAsked;
        int asked;                  // requests since the last new part
    }

    private final Map<Long, Partial> partials = new HashMap<>();
    private final Predicate<Packet> wanted;
    private final long timeoutMillis;
    private final LongSupplier clock;
    private long bytes;

    /** {@code wanted} looks at the first part and tells whether the message is for this node. */
    public Assembler(Predicate<Packet> wanted, long timeoutMillis, LongSupplier clock) {
        this.wanted = wanted;
        this.timeoutMillis = timeoutMillis;
        this.clock = clock;
    }

    /** Returns the whole message when this packet completes one we want, otherwise null. */
    public byte[] add(Packet packet) {
        if (packet.count() == 1) return wanted.test(packet) ? packet.data() : null;

        Partial partial = partials.computeIfAbsent(packet.id(), id -> {
            Partial created = new Partial();
            created.parts = new byte[packet.count()][];
            created.missing = packet.count();
            return created;
        });
        partial.lastPart = clock.getAsLong();
        if (partial.parts == null) return null;
        if (partial.parts.length != packet.count() || partial.parts[packet.index()] != null) return null;
        if (packet.index() == 0) partial.ours = wanted.test(packet);
        boolean notForUs = packet.index() == 0 && !partial.ours;
        if (notForUs || bytes + packet.data().length > MAX_BYTES) {
            release(partial);
            return null;
        }
        partial.parts[packet.index()] = packet.data();
        partial.missing--;
        partial.asked = 0;
        partial.bytes += packet.data().length;
        bytes += packet.data().length;
        if (partial.missing > 0) return null;

        ByteArrayOutputStream message = new ByteArrayOutputStream((int) partial.bytes);
        for (byte[] part : partial.parts) message.writeBytes(part);
        // The entry stays until it expires, so that a repeated part does not start it again.
        partial.ours = false;
        release(partial);
        return message.toByteArray();
    }

    /** How many parts of an unfinished message have arrived. */
    public int received(long id) {
        Partial partial = partials.get(id);
        return partial == null || partial.parts == null ? 0 : partial.parts.length - partial.missing;
    }

    /**
     * Messages for us that stopped arriving {@code idleMillis} ago. Each is reported again after
     * the same interval, at most {@code maxAsks} times in a row without any answer.
     */
    public List<Gap> stalled(long idleMillis, int maxParts, int maxAsks) {
        List<Gap> gaps = new ArrayList<>();
        long now = clock.getAsLong();
        partials.forEach((id, partial) -> {
            if (!partial.ours || partial.parts == null || partial.asked >= maxAsks) return;
            if (now - partial.lastPart < idleMillis) return;
            if (partial.asked > 0 && now - partial.lastAsked < idleMillis) return;
            List<Integer> missing = new ArrayList<>();
            for (int i = 0; i < partial.parts.length && missing.size() < maxParts; i++) {
                if (partial.parts[i] == null) missing.add(i);
            }
            partial.asked++;
            partial.lastAsked = now;
            gaps.add(new Gap(id, missing));
        });
        return gaps;
    }

    /** Gives up on messages that made no progress for too long. Returns the ones meant for us. */
    public List<Long> expire() {
        List<Long> lost = new ArrayList<>();
        long limit = clock.getAsLong() - timeoutMillis;
        for (Iterator<Map.Entry<Long, Partial>> i = partials.entrySet().iterator(); i.hasNext(); ) {
            Map.Entry<Long, Partial> entry = i.next();
            if (entry.getValue().lastPart > limit) continue;
            if (entry.getValue().ours) lost.add(entry.getKey());
            release(entry.getValue());
            i.remove();
        }
        return lost;
    }

    private void release(Partial partial) {
        bytes -= partial.bytes;
        partial.bytes = 0;
        partial.parts = null;
    }
}
