package ytt.net;

import java.io.IOException;

/** Java face of the C library in native/. Addresses are never real: see spoofnet.c. */
final class RawSocket {
    static {
        System.loadLibrary("spoofnet");
    }

    private RawSocket() {}

    static native long open(String card, int port) throws IOException;

    /** Sends to one MAC/IP, or to the whole subnet when {@code dstMac} is null. */
    static native void send(long handle, byte[] dstMac, int dstIp, byte[] data) throws IOException;

    /** Waits up to 300 ms. Returns null if nothing for our port arrived. */
    static native byte[] receive(long handle) throws IOException;

    static native byte[] resolve(long handle, int ip) throws IOException;

    static native void close(long handle);
}
