#include "frame.h"

#include <string.h>

static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put32(uint8_t *p, uint32_t v) { put16(p, v >> 16); put16(p + 2, v & 0xffff); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p) << 16 | get16(p + 2); }

/* RFC 1071: add 16-bit words, fold the carries, complement at the end. */
static uint32_t sum_words(const uint8_t *p, size_t len, uint32_t sum) {
    for (; len > 1; p += 2, len -= 2) sum += get16(p);
    if (len) sum += (uint32_t)p[0] << 8;
    return sum;
}

static uint16_t finish_sum(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

/* The UDP checksum also covers a pseudo header taken from the IP header. */
static uint16_t udp_checksum(const uint8_t *ip, const uint8_t *udp, size_t udp_len) {
    uint32_t sum = sum_words(ip + 12, 8, 0);
    sum += 17 + (uint32_t)udp_len;
    return finish_sum(sum_words(udp, udp_len, sum));
}

void spoof_mac(uint8_t mac[6], const uint8_t random[6]) {
    memcpy(mac, random, 6);
    mac[0] = (mac[0] & 0xfe) | 0x02;   /* bit0=0: unicast, bit1=1: locally administered */
}

uint32_t spoof_ip(uint32_t ip, uint32_t mask, uint32_t avoid, uint32_t random) {
    uint32_t hosts = ~mask;            /* host part of the broadcast address */
    if (hosts < 7) {                   /* subnet too small to hide in */
        ip = 0x0a000000; mask = 0xff000000; hosts = ~mask;
    }
    uint32_t host = 1 + random % (hosts - 1);
    for (;;) {
        uint32_t candidate = (ip & mask) | host;
        if (candidate != ip && candidate != avoid) return candidate;
        host = host % (hosts - 1) + 1;
    }
}

size_t build_udp(uint8_t out[MAX_FRAME], const endpoint *src, const endpoint *dst,
                 uint16_t port, uint16_t ip_id, const uint8_t *data, size_t len) {
    if (len > MAX_UDP_DATA) return 0;
    uint8_t *ip = out + ETH_LEN, *udp = ip + IP_LEN;
    size_t udp_len = UDP_LEN + len;

    memcpy(out, dst->mac, 6);
    memcpy(out + 6, src->mac, 6);
    put16(out + 12, 0x0800);

    memset(ip, 0, IP_LEN);
    ip[0] = 0x45;                      /* version 4, header of 5 words */
    put16(ip + 2, (uint16_t)(IP_LEN + udp_len));
    put16(ip + 4, ip_id);
    put16(ip + 6, 0x4000);             /* don't fragment */
    ip[8] = 64;
    ip[9] = 17;                        /* UDP */
    put32(ip + 12, src->ip);
    put32(ip + 16, dst->ip);
    put16(ip + 10, finish_sum(sum_words(ip, IP_LEN, 0)));

    put16(udp, port);
    put16(udp + 2, port);
    put16(udp + 4, (uint16_t)udp_len);
    put16(udp + 6, 0);
    memcpy(udp + UDP_LEN, data, len);
    uint16_t check = udp_checksum(ip, udp, udp_len);
    put16(udp + 6, check ? check : 0xffff);
    return ETH_LEN + IP_LEN + udp_len;
}

int parse_udp(const uint8_t *frame, size_t len, uint16_t port,
              const uint8_t **data, uint32_t *dst_ip) {
    if (len < ETH_LEN + IP_LEN + UDP_LEN || get16(frame + 12) != 0x0800) return -1;
    const uint8_t *ip = frame + ETH_LEN;
    size_t header = (size_t)(ip[0] & 0x0f) * 4, total = get16(ip + 2);
    if (ip[0] >> 4 != 4 || header < IP_LEN || ip[9] != 17) return -1;
    if (total < header + UDP_LEN || total > len - ETH_LEN) return -1;
    if (get16(ip + 6) & 0x3fff) return -1;              /* IP fragment */
    if (finish_sum(sum_words(ip, header, 0)) != 0) return -1;

    const uint8_t *udp = ip + header;
    size_t udp_len = get16(udp + 4);
    if (get16(udp + 2) != port || udp_len < UDP_LEN || udp_len > total - header) return -1;
    if (get16(udp + 6) != 0 && udp_checksum(ip, udp, udp_len) != 0) return -1;

    *data = udp + UDP_LEN;
    *dst_ip = get32(ip + 16);
    return (int)(udp_len - UDP_LEN);
}

size_t build_arp_probe(uint8_t out[MAX_FRAME], const uint8_t src_mac[6], uint32_t target) {
    uint8_t *arp = out + ETH_LEN;
    memset(out, 0xff, 6);
    memcpy(out + 6, src_mac, 6);
    put16(out + 12, 0x0806);
    memset(arp, 0, ARP_LEN);
    put16(arp, 1);                     /* hardware: Ethernet */
    put16(arp + 2, 0x0800);            /* protocol: IPv4 */
    arp[4] = 6;
    arp[5] = 4;
    put16(arp + 6, 1);                 /* request */
    memcpy(arp + 8, src_mac, 6);
    put32(arp + 24, target);
    return ETH_LEN + ARP_LEN;
}

int parse_arp_reply(const uint8_t *frame, size_t len, uint32_t target, uint8_t mac[6]) {
    if (len < ETH_LEN + ARP_LEN || get16(frame + 12) != 0x0806) return 0;
    const uint8_t *arp = frame + ETH_LEN;
    if (get16(arp + 6) != 2 || get32(arp + 14) != target) return 0;
    memcpy(mac, arp + 8, 6);
    return 1;
}
