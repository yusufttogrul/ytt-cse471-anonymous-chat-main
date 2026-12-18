package ytt.net;

import java.io.IOException;
import java.util.function.Consumer;

/** One place a node is attached to: its own subnet, or a link to neighbouring gateways. */
public interface Segment {
    void start(Consumer<byte[]> receiver);

    void send(byte[] data) throws IOException;

    void close();
}
