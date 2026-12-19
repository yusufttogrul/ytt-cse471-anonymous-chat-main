package ytt.net;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.Queue;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/**
 * Leaves a fixed time interval between two packets on a segment, whatever the load is, so one
 * node can never flood the network. Short messages and repeated parts overtake long ones.
 */
final class PacedSender {
    private static final long INTERVAL_MILLIS = 2;
    private static final int SHORT_MESSAGE = 8;
    private static final int MAX_QUEUE = 20_000;

    private final Segment segment;
    private final AtomicLong lost;
    private final Consumer<Packet> sent;
    private final Queue<Packet> shortMessages = new ArrayDeque<>();
    private final Queue<Packet> longMessages = new ArrayDeque<>();
    private final Thread thread = new Thread(this::run, "paced-sender");
    private boolean closing;

    PacedSender(Segment segment, AtomicLong lost, Consumer<Packet> sent) {
        this.segment = segment;
        this.sent = sent;
        this.lost = lost;
        thread.setDaemon(true);
        thread.start();
    }

    synchronized void add(Packet packet) {
        Queue<Packet> queue = packet.count() <= SHORT_MESSAGE || packet.round() > 1 ? shortMessages : longMessages;
        if (closing || queue.size() >= MAX_QUEUE) {
            lost.incrementAndGet();
            return;
        }
        queue.add(packet);
        notifyAll();
    }

    /** Abandons long transfers, sends what is left of the short messages (the quit) and stops. */
    void finish() {
        synchronized (this) {
            closing = true;
            longMessages.clear();
            notifyAll();
        }
        try {
            thread.join(2000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private synchronized Packet next() throws InterruptedException {
        while (shortMessages.isEmpty() && longMessages.isEmpty()) {
            if (closing) return null;
            wait();
        }
        return shortMessages.isEmpty() ? longMessages.poll() : shortMessages.poll();
    }

    private void run() {
        try {
            for (Packet packet = next(); packet != null; packet = next()) {
                try {
                    segment.send(packet.encode());
                    sent.accept(packet);
                } catch (IOException e) {
                    lost.incrementAndGet();
                }
                Thread.sleep(INTERVAL_MILLIS);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
