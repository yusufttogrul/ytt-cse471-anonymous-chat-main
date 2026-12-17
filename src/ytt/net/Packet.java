package ytt.net;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * The overlay packet carried in one UDP datagram. A long message is split into {@code count}
 * packets sharing the same {@code id}.
 *
 * <pre>magic(2) version(1) kind(1) ttl(1) round(1) id(8) index(2) count(2) length(2) data</pre>
 *
 * {@code round} is 0 at first and grows when a part is sent again. Without it, gateways would take the
 * repeated part for a duplicate and drop it.
 */
public record Packet(byte kind, int ttl, int round, long id, int index, int count, byte[] data) {
    /** Public identity of a user: the only thing that travels unencrypted. */
    public static final byte HELLO = 1;
    /** RSA encrypted. Whether it is chat, file or quit is only visible after decryption. */
    public static final byte SEALED = 2;

    public static final int MAX_TTL = 16;
    public static final int MAX_DATA = 1280;
    public static final int MAX_COUNT = 8192;
    private static final short MAGIC = 0x5954;
    private static final byte VERSION = 1;
    private static final int HEADER = 20;

    public static List<Packet> split(byte kind, byte[] message, Random random) {
        int count = Math.max(1, (message.length + MAX_DATA - 1) / MAX_DATA);
        if (count > MAX_COUNT) throw new IllegalArgumentException("message too large");
        long id = random.nextLong();
        List<Packet> packets = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            int from = i * MAX_DATA;
            byte[] part = new byte[Math.min(MAX_DATA, message.length - from)];
            System.arraycopy(message, from, part, 0, part.length);
            packets.add(new Packet(kind, MAX_TTL, 0, id, i, count, part));
        }
        return packets;
    }

    public Packet nextHop() {
        return new Packet(kind, ttl - 1, round, id, index, count, data);
    }

    public Packet again(int newRound) {
        return new Packet(kind, ttl, newRound, id, index, count, data);
    }

    public byte[] encode() {
        return ByteBuffer.allocate(HEADER + data.length)
                .putShort(MAGIC).put(VERSION).put(kind).put((byte) ttl).put((byte) round)
                .putLong(id).putShort((short) index).putShort((short) count)
                .putShort((short) data.length).put(data).array();
    }

    /** Returns null for anything that is not a well-formed packet of ours. */
    public static Packet decode(byte[] raw) {
        if (raw.length < HEADER) return null;
        ByteBuffer in = ByteBuffer.wrap(raw);
        if (in.getShort() != MAGIC || in.get() != VERSION) return null;
        byte kind = in.get();
        int ttl = in.get();
        int round = in.get();
        long id = in.getLong();
        int index = in.getShort() & 0xffff;
        int count = in.getShort() & 0xffff;
        int length = in.getShort() & 0xffff;
        if (kind != HELLO && kind != SEALED) return null;
        if (ttl < 1 || ttl > MAX_TTL || round < 0 || count < 1 || count > MAX_COUNT || index >= count) return null;
        if (length > MAX_DATA || length != in.remaining()) return null;
        byte[] data = new byte[length];
        in.get(data);
        return new Packet(kind, ttl, round, id, index, count, data);
    }
}
