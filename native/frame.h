/* Pure packet construction and parsing: no sockets, so it can be tested anywhere. */
#ifndef FRAME_H
#define FRAME_H

#include <stddef.h>
#include <stdint.h>

#define ETH_LEN 14
#define IP_LEN 20
#define UDP_LEN 8
#define ARP_LEN 28
#define MAX_FRAME 1514
#define MAX_UDP_DATA (MAX_FRAME - ETH_LEN - IP_LEN - UDP_LEN)

/* IPv4 addresses are host-order integers everywhere in this library. */
typedef struct {
    uint8_t mac[6];
    uint32_t ip;
} endpoint;

/* Turns random bytes into a unicast, locally administered MAC address. */
void spoof_mac(uint8_t mac[6], const uint8_t random[6]);

/* Picks a host address inside ip/mask that is neither `ip` nor `avoid`. */
uint32_t spoof_ip(uint32_t ip, uint32_t mask, uint32_t avoid, uint32_t random);

/* Writes Ethernet + IPv4 + UDP + data into out. Returns the frame length, or 0 if too big. */
size_t build_udp(uint8_t out[MAX_FRAME], const endpoint *src, const endpoint *dst,
                 uint16_t port, uint16_t ip_id, const uint8_t *data, size_t len);

/* Returns the UDP data length and points *data at it, or -1 if the frame is not a valid
 * UDP datagram for `port`. dst_ip receives the destination address. */
int parse_udp(const uint8_t *frame, size_t len, uint16_t port,
              const uint8_t **data, uint32_t *dst_ip);

/* ARP probe "who has target?" whose sender IP is 0.0.0.0, so it does not reveal us. */
size_t build_arp_probe(uint8_t out[MAX_FRAME], const uint8_t src_mac[6], uint32_t target);

/* Returns 1 and fills mac if the frame is an ARP reply sent by `target`. */
int parse_arp_reply(const uint8_t *frame, size_t len, uint32_t target, uint8_t mac[6]);

#endif
