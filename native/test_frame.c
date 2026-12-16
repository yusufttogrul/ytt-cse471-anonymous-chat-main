/* Checks frame.c without needing a network: gcc test_frame.c frame.c && ./a.out */
#include "frame.h"

#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(x) do { if (!(x)) { printf("FAIL line %d: %s\n", __LINE__, #x); failures++; } } while (0)

int main(void) {
    endpoint src = {{2, 1, 2, 3, 4, 5}, 0xc0a80001}, dst = {{255, 255, 255, 255, 255, 255}, 0xc0a800ff};
    uint8_t frame[MAX_FRAME], data[MAX_UDP_DATA];
    const uint8_t *out;
    uint32_t to;
    for (size_t i = 0; i < sizeof data; i++) data[i] = (uint8_t)(i * 7);

    for (size_t len = 0; len <= MAX_UDP_DATA; len++) {
        size_t n = build_udp(frame, &src, &dst, 47100, 1, data, len);
        CHECK(n == ETH_LEN + IP_LEN + UDP_LEN + len);
        CHECK(parse_udp(frame, n, 47100, &out, &to) == (int)len && to == dst.ip && !memcmp(out, data, len));
    }
    CHECK(build_udp(frame, &src, &dst, 47100, 1, data, MAX_UDP_DATA + 1) == 0);

    size_t n = build_udp(frame, &src, &dst, 47100, 1, data, 100);
    CHECK(!memcmp(frame + 6, src.mac, 6) && frame[26] == 0xc0 && frame[29] == 0x01);
    CHECK(parse_udp(frame, n, 47101, &out, &to) == -1);
    for (size_t i = 14; i < n; i++) {           /* every single-bit error must be caught */
        frame[i] ^= 1;
        CHECK(parse_udp(frame, n, 47100, &out, &to) == -1);
        frame[i] ^= 1;
    }
    for (size_t cut = 0; cut < n; cut++) CHECK(parse_udp(frame, cut, 47100, &out, &to) == -1);

    for (uint32_t r = 0; r < 100000; r++) {
        uint32_t ip = spoof_ip(0x0a470105, 0xffffff00, 0x0a470106, r * 2654435761u);
        CHECK((ip & 0xffffff00) == 0x0a470100 && ip != 0x0a470105 && ip != 0x0a470106);
        CHECK((ip & 0xff) != 0 && (ip & 0xff) != 0xff);
    }
    uint8_t mac[6], ones[6] = {255, 255, 255, 255, 255, 255};
    spoof_mac(mac, ones);
    CHECK((mac[0] & 3) == 2);

    n = build_arp_probe(frame, src.mac, 0x0a470c02);
    CHECK(n == 42 && !parse_arp_reply(frame, n, 0x0a470c02, mac));
    frame[21] = 2;                               /* make it a reply from the target */
    memcpy(frame + 28, "\x0a\x47\x0c\x02", 4);
    CHECK(parse_arp_reply(frame, n, 0x0a470c02, mac) && !memcmp(mac, src.mac, 6));
    CHECK(!parse_arp_reply(frame, n, 0x0a470c03, mac));

    puts(failures ? "native tests FAILED" : "native tests passed");
    return failures != 0;
}
