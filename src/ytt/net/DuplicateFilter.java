package ytt.net;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Remembers which packets were seen in the last time window. A packet that comes back over
 * another path is recognised and stops here, so loops between subnets cannot build up.
 */
public final class DuplicateFilter {
    private static final int MAX_ENTRIES = 200_000;

    private record Key(long id, int index, int round) {}

    private final Map<Key, Long> seen = new LinkedHashMap<>();
    private final long windowMillis;
    private final LongSupplier clock;

    public DuplicateFilter(long windowMillis, LongSupplier clock) {
        this.windowMillis = windowMillis;
        this.clock = clock;
    }

    /** True only for the first sighting within the window. */
    public synchronized boolean firstTime(Packet packet) {
        long now = clock.getAsLong();
        Iterator<Long> oldest = seen.values().iterator();
        while (oldest.hasNext() && (oldest.next() <= now - windowMillis || seen.size() >= MAX_ENTRIES)) {
            oldest.remove();
        }
        return seen.putIfAbsent(new Key(packet.id(), packet.index(), packet.round()), now) == null;
    }
}
