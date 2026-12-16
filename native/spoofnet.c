/* JNI side of ytt.net.RawSocket: Linux AF_PACKET sockets that send frames with a
 * spoofed source MAC and source IP. Needs CAP_NET_RAW. */
#include "frame.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <jni.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netpacket/packet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806
/* A new fake identity per frame would fill the MAC tables of real switches,
 * so the same one is kept for a short interval. */
#define IDENTITY_MS 2000

typedef struct {
    int fd;
    int ifindex;
    uint16_t port;
    uint32_t ip, mask;
    endpoint fake;
    int64_t fake_since;
} raw_socket;

static jobject fail(JNIEnv *env, const char *message) {
    (*env)->ThrowNew(env, (*env)->FindClass(env, "java/io/IOException"), message);
    return NULL;
}

static int64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static uint32_t random32(void) {
    uint32_t value = 0;
    while (getrandom(&value, sizeof value, 0) != sizeof value) {}
    return value;
}

static void random_mac(uint8_t mac[6]) {
    uint8_t random[6];
    while (getrandom(random, sizeof random, 0) != sizeof random) {}
    spoof_mac(mac, random);
}

static int open_packet_socket(int ifindex, int ethertype, int timeout_ms) {
    int fd = socket(AF_PACKET, SOCK_RAW, htons(ethertype));
    if (fd < 0) return -1;
    struct sockaddr_ll address = {0};
    address.sll_family = AF_PACKET;
    address.sll_protocol = htons(ethertype);
    address.sll_ifindex = ifindex;
    struct timeval timeout = {timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    /* Promiscuous mode: replies to a fake MAC address must still reach us. */
    struct packet_mreq promiscuous = {0};
    promiscuous.mr_ifindex = ifindex;
    promiscuous.mr_type = PACKET_MR_PROMISC;
    int buffer = 4 * 1024 * 1024;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &buffer, sizeof buffer);
    setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &promiscuous, sizeof promiscuous);
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) < 0
        || bind(fd, (struct sockaddr *)&address, sizeof address) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Reads one frame that arrived from the wire. 0 = timeout or our own outgoing frame. */
static ssize_t read_frame(int fd, uint8_t *frame, size_t size) {
    struct sockaddr_ll from;
    socklen_t from_len = sizeof from;
    ssize_t n = recvfrom(fd, frame, size, 0, (struct sockaddr *)&from, &from_len);
    if (n < 0) return errno == EAGAIN || errno == EINTR ? 0 : -1;
    return from.sll_pkttype == PACKET_OUTGOING ? 0 : n;
}

static int find_ipv4(const char *name, uint32_t *ip, uint32_t *mask) {
    struct ifaddrs *list;
    int found = 0;
    if (getifaddrs(&list) < 0) return 0;
    for (struct ifaddrs *i = list; i && !found; i = i->ifa_next) {
        if (i->ifa_addr && i->ifa_netmask && i->ifa_addr->sa_family == AF_INET
            && strcmp(i->ifa_name, name) == 0) {
            *ip = ntohl(((struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr);
            *mask = ntohl(((struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr);
            found = 1;
        }
    }
    freeifaddrs(list);
    return found;
}

JNIEXPORT jlong JNICALL Java_ytt_net_RawSocket_open(JNIEnv *env, jclass c, jstring iface, jint port) {
    raw_socket *s = calloc(1, sizeof *s);
    if (!s) { fail(env, "out of memory"); return 0; }
    const char *name = (*env)->GetStringUTFChars(env, iface, NULL);
    s->ifindex = (int)if_nametoindex(name);
    int has_ip = find_ipv4(name, &s->ip, &s->mask);
    (*env)->ReleaseStringUTFChars(env, iface, name);
    s->port = (uint16_t)port;
    s->fake_since = -IDENTITY_MS;
    if (!s->ifindex || !has_ip) {
        free(s);
        fail(env, "interface has no IPv4 address");
        return 0;
    }
    s->fd = open_packet_socket(s->ifindex, ETHERTYPE_IPV4, 300);
    if (s->fd < 0) {
        const char *reason = strerror(errno);
        free(s);
        fail(env, reason);
        return 0;
    }
    return (jlong)(intptr_t)s;
}

JNIEXPORT void JNICALL Java_ytt_net_RawSocket_close(JNIEnv *env, jclass c, jlong handle) {
    raw_socket *s = (raw_socket *)(intptr_t)handle;
    close(s->fd);
    free(s);
}

/* dstMac == null means broadcast to the whole subnet. */
JNIEXPORT void JNICALL Java_ytt_net_RawSocket_send(JNIEnv *env, jclass c, jlong handle,
                                                    jbyteArray dstMac, jint dstIp, jbyteArray data) {
    raw_socket *s = (raw_socket *)(intptr_t)handle;
    uint8_t payload[MAX_UDP_DATA], frame[MAX_FRAME];
    endpoint dst;
    jsize len = (*env)->GetArrayLength(env, data);
    if (len > MAX_UDP_DATA) { fail(env, "packet larger than one Ethernet frame"); return; }
    (*env)->GetByteArrayRegion(env, data, 0, len, (jbyte *)payload);
    if (dstMac) {
        (*env)->GetByteArrayRegion(env, dstMac, 0, 6, (jbyte *)dst.mac);
        dst.ip = (uint32_t)dstIp;
    } else {
        memset(dst.mac, 0xff, 6);
        dst.ip = s->ip | ~s->mask;
    }
    if (now_ms() - s->fake_since >= IDENTITY_MS) {
        random_mac(s->fake.mac);
        s->fake.ip = spoof_ip(s->ip, s->mask, 0, random32());
        s->fake_since = now_ms();
    }
    endpoint src = s->fake;
    if (src.ip == dst.ip) src.ip = spoof_ip(s->ip, s->mask, dst.ip, random32());
    size_t size = build_udp(frame, &src, &dst, s->port, (uint16_t)random32(), payload, (size_t)len);
    if (send(s->fd, frame, size, 0) < 0) fail(env, strerror(errno));
}

/* Returns the UDP data of the next matching frame, or null if none arrived in time. */
JNIEXPORT jbyteArray JNICALL Java_ytt_net_RawSocket_receive(JNIEnv *env, jclass c, jlong handle) {
    raw_socket *s = (raw_socket *)(intptr_t)handle;
    uint8_t frame[65536];
    const uint8_t *data;
    uint32_t dst_ip;
    ssize_t n = read_frame(s->fd, frame, sizeof frame);
    if (n < 0) return fail(env, strerror(errno));
    int len = parse_udp(frame, (size_t)n, s->port, &data, &dst_ip);
    if (len < 0 || (dst_ip != s->ip && dst_ip != (s->ip | ~s->mask))) return NULL;
    jbyteArray result = (*env)->NewByteArray(env, len);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, len, (const jbyte *)data);
    return result;
}

/* Finds the MAC address of a neighbour with a spoofed ARP probe; null if nobody answers. */
JNIEXPORT jbyteArray JNICALL Java_ytt_net_RawSocket_resolve(JNIEnv *env, jclass c, jlong handle, jint ip) {
    raw_socket *s = (raw_socket *)(intptr_t)handle;
    uint8_t frame[65536], probe[MAX_FRAME], mac[6];
    int fd = open_packet_socket(s->ifindex, ETHERTYPE_ARP, 100);
    if (fd < 0) return fail(env, strerror(errno));
    random_mac(mac);
    size_t size = build_arp_probe(probe, mac, (uint32_t)ip);
    int found = 0;
    if (send(fd, probe, size, 0) == (ssize_t)size) {
        int64_t deadline = now_ms() + 500;
        while (!found && now_ms() < deadline) {
            ssize_t n = read_frame(fd, frame, sizeof frame);
            if (n < 0) break;
            found = parse_arp_reply(frame, (size_t)n, (uint32_t)ip, mac);
        }
    }
    close(fd);
    if (!found) return NULL;
    jbyteArray result = (*env)->NewByteArray(env, 6);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, 6, (const jbyte *)mac);
    return result;
}
