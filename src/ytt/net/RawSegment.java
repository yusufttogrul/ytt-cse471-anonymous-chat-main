package ytt.net;

import java.io.IOException;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

/**
 * A segment on a real network card. The local subnet uses broadcast; an uplink sends direct
 * UDP to each neighbouring gateway. Both go out with spoofed MAC and IP source addresses.
 */
public final class RawSegment implements Segment {
    private static final int SUBNET_PORT = 47100;
    private static final int UPLINK_PORT = 47101;
    private static final long RESOLVE_MILLIS = 5000;

    private final long handle;
    private final List<Integer> neighbours;
    private final Map<Integer, byte[]> macs = new ConcurrentHashMap<>();
    private final DatagramSocket reserved;
    private volatile boolean open = true;
    private Thread reader, resolver;

    private RawSegment(Ipv4.Card card, int port, List<Integer> neighbours) throws IOException {
        this.neighbours = neighbours;
        // Never read. It only stops the kernel from answering "port unreachable", which would
        // carry our real address.
        this.reserved = new DatagramSocket(null);
        reserved.setReuseAddress(true);
        reserved.bind(new InetSocketAddress(port));
        try {
            this.handle = RawSocket.open(card.name(), port);
        } catch (IOException | LinkageError e) {
            reserved.close();
            throw e;
        }
    }

    public static RawSegment subnet(Ipv4.Card card) throws IOException {
        return new RawSegment(card, SUBNET_PORT, List.of());
    }

    public static RawSegment uplink(Ipv4.Card card, List<Integer> neighbours) throws IOException {
        return new RawSegment(card, UPLINK_PORT, neighbours);
    }

    @Override public void start(Consumer<byte[]> receiver) {
        reader = daemon("reader", () -> {
            byte[] data = RawSocket.receive(handle);
            if (data != null) receiver.accept(data);
        });
        if (!neighbours.isEmpty()) resolver = daemon("resolver", this::resolveNeighbours);
    }

    /** Runs a step again and again until the segment is closed. An error only delays it. */
    private Thread daemon(String name, Step step) {
        Thread thread = new Thread(() -> {
            while (open) {
                try {
                    step.run();
                } catch (InterruptedException e) {
                    return;
                } catch (IOException | RuntimeException e) {
                    System.err.println(name + ": " + e.getMessage());
                    try {
                        Thread.sleep(500);
                    } catch (InterruptedException stop) {
                        return;
                    }
                }
            }
        }, name);
        thread.setDaemon(true);
        thread.start();
        return thread;
    }

    private interface Step {
        void run() throws IOException, InterruptedException;
    }

    /** Repeated so that a gateway started later, or restarted with a new card, is found. */
    private void resolveNeighbours() throws IOException, InterruptedException {
        for (int ip : neighbours) {
            if (!open) return;
            byte[] mac = RawSocket.resolve(handle, ip);
            if (mac != null) macs.put(ip, mac);
        }
        Thread.sleep(RESOLVE_MILLIS);
    }

    @Override public void send(byte[] data) throws IOException {
        if (neighbours.isEmpty()) {
            RawSocket.send(handle, null, 0, data);
            return;
        }
        for (int ip : neighbours) {
            byte[] mac = macs.get(ip);
            if (mac != null) RawSocket.send(handle, mac, ip, data);
        }
    }

    @Override public void close() {
        open = false;
        try {
            if (resolver != null) {
                resolver.interrupt();
                resolver.join();
            }
            if (reader != null) reader.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return;             // a thread may still use the handle, so leave it open
        }
        RawSocket.close(handle);
        reserved.close();
    }
}
