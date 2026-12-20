package ytt.net;

import java.net.Inet4Address;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.ArrayList;
import java.util.List;

/** IPv4 addresses as plain ints, and the network cards that have one. */
public final class Ipv4 {
    private Ipv4() {}

    public record Card(String name, int ip, int prefix) {
        public boolean reaches(int other) {
            int mask = prefix == 0 ? 0 : -1 << (32 - prefix);
            return (ip & mask) == (other & mask);
        }

        @Override public String toString() {
            return name + "  (" + format(ip) + "/" + prefix + ")";
        }
    }

    public static List<Card> cards() throws SocketException {
        List<Card> cards = new ArrayList<>();
        for (NetworkInterface nic : NetworkInterface.networkInterfaces().toList()) {
            if (!nic.isUp() || nic.isLoopback()) continue;
            for (InterfaceAddress address : nic.getInterfaceAddresses()) {
                if (address.getAddress() instanceof Inet4Address ip) {
                    cards.add(new Card(nic.getName(), parse(ip.getHostAddress()),
                            address.getNetworkPrefixLength()));
                }
            }
        }
        return cards;
    }

    public static int parse(String text) {
        String[] parts = text.split("\\.", -1);
        if (parts.length != 4) throw new IllegalArgumentException("Not an IPv4 address: " + text);
        int ip = 0;
        for (String part : parts) {
            if (!part.matches("\\d{1,3}") || Integer.parseInt(part) > 255) {
                throw new IllegalArgumentException("Not an IPv4 address: " + text);
            }
            ip = ip << 8 | Integer.parseInt(part);
        }
        return ip;
    }

    public static String format(int ip) {
        return (ip >>> 24) + "." + (ip >> 16 & 255) + "." + (ip >> 8 & 255) + "." + (ip & 255);
    }
}
