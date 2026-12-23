package ytt;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import java.util.function.Predicate;
import ytt.net.Segment;

/** A pretend Ethernet segment: whatever one station sends, all the others receive. */
final class VirtualLan {
    private final List<Station> stations = new CopyOnWriteArrayList<>();
    final List<byte[]> wire = new CopyOnWriteArrayList<>();
    /** Packets for which this is true disappear. */
    volatile Predicate<byte[]> loss = raw -> false;

    Segment attach() {
        Station station = new Station();
        stations.add(station);
        return station;
    }

    /** Puts a packet on the wire from outside, like an attacker would. */
    void inject(byte[] raw) {
        deliver(raw, null);
    }

    private void deliver(byte[] raw, Station from) {
        wire.add(raw);
        if (loss.test(raw)) return;
        for (Station station : stations) {
            Consumer<byte[]> receiver = station.receiver;
            if (station != from && receiver != null) receiver.accept(raw.clone());
        }
    }

    private final class Station implements Segment {
        volatile Consumer<byte[]> receiver;

        @Override public void start(Consumer<byte[]> receiver) {
            this.receiver = receiver;
        }

        @Override public void send(byte[] data) throws IOException {
            deliver(data, this);
        }

        @Override public void close() {
            stations.remove(this);
        }
    }
}
