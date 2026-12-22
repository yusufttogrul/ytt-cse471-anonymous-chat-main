package ytt.chat;

import java.security.PublicKey;
import java.util.TreeSet;

/** Another user who is online, with the public key needed to write to them. */
public final class Peer {
    private static final int REPLAY_WINDOW = 1000;

    private final String id;
    private final String nickname;
    final PublicKey key;
    long lastHello;
    long lastSeenMillis;

    private final TreeSet<Long> counters = new TreeSet<>();
    private long floor;

    Peer(String id, String nickname, PublicKey key, long counter) {
        this.id = id;
        this.nickname = nickname;
        this.key = key;
        this.lastHello = counter;
        this.floor = counter;
    }

    /**
     * True once per message counter. A small window is needed instead of "larger than the last
     * one", because a short message may overtake a file that was sent earlier.
     */
    boolean accept(long counter) {
        if (counter <= floor || !counters.add(counter)) return false;
        if (counters.size() > REPLAY_WINDOW) floor = counters.pollFirst();
        return true;
    }

    public String id() {
        return id;
    }

    /** The key fingerprint is part of the name, so nobody can pose as someone else. */
    @Override public String toString() {
        return nickname + "#" + id.substring(0, 4);
    }
}
