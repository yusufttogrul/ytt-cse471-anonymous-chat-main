package ytt.net;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.ArrayList;

/** The gateway IP address list: a text file with one address per line, '#' starts a comment. */
public final class GatewayList {
    private GatewayList() {}

    public static Set<Integer> parse(String text) {
        Set<Integer> addresses = new LinkedHashSet<>();
        for (String line : text.lines().toList()) {
            String address = line.replaceFirst("#.*", "").strip();
            if (!address.isEmpty()) addresses.add(Ipv4.parse(address));
        }
        return addresses;
    }

    public static Set<Integer> load(Path file) throws IOException {
        return Files.exists(file) ? parse(Files.readString(file)) : Set.of();
    }

    /** Which listed gateways are direct neighbours, and through which network card. */
    public static Map<Ipv4.Card, List<Integer>> neighbours(Set<Integer> gateways, List<Ipv4.Card> cards) {
        Map<Ipv4.Card, List<Integer>> result = new LinkedHashMap<>();
        for (int gateway : gateways) {
            if (cards.stream().anyMatch(card -> card.ip() == gateway)) continue;    // that is us
            cards.stream().filter(card -> card.reaches(gateway)).findFirst()
                    .ifPresent(card -> result.computeIfAbsent(card, c -> new ArrayList<>()).add(gateway));
        }
        return result;
    }
}
