# Anonymous Encrypted Chat

CSE471 Term Project, Fall 2026. A peer-to-peer chat in which every packet is broadcast with a
spoofed MAC and IP source address, and gateway nodes connect the subnets.

Java (Swing) contains the user interface and the protocol. A small C library, called through
JNI, builds the Ethernet, IPv4, UDP and ARP frames and sends them with Linux raw sockets.

## Run

Docker Desktop is needed. In the project folder:

    docker build -t ytt-chat -f docker/Dockerfile .
    docker compose -f docker/compose.yml up -d

Every node has its own window in the browser, `http://localhost:PORT/vnc.html?autoconnect=1&resize=scale`:

| Subnet | Clients | Gateway |
|---|---|---|
| A | alice 6081, bob 6082 | gw-a 6083 |
| B | carol 6084 | gw-b 6085 |
| C | dave 6086 | gw-c 6087 |

In each window: **Menu > Generate Keys**, then **Menu > Connect to network**. Connect the three
gateways to join the subnets. Double-click a user for a private chat; *Send file* works there and
shows its progress. A number on a tab counts unread messages.
Files in `docker/shared` are visible to every node as `/shared`.

See the spoofed addresses (new ones every 2 seconds):

    docker compose -f docker/compose.yml exec bob tcpdump -i eth0 -e -n udp

Docker bridges send every broadcast back to its sender as well (hairpin mode). This is why
*duplicates dropped* also grows on a client: the filter removes the node's own packets.

After *Exit* a node's container stops; `up -d` starts it again. `down` removes everything.

## Test

The protocol tests use a simulated network and need only a JDK (17 or newer), in Git Bash or Linux:

    javac -encoding UTF-8 -d out $(find src test -name '*.java') && java -cp out ytt.Tests

`docker build` also runs `native/test_frame.c`, which checks the frame builder.

## How it works

**Packet.** `magic, version, kind, ttl, round, message id, part index, part count, length,
data`. There are two kinds: HELLO and SEALED. One part carries 1280 bytes, so a frame never exceeds the MTU.

**Joining.** HELLO contains the nickname, the public key and a signature. It is the only message
that is not encrypted: nobody can encrypt before knowing a key. It is repeated about every 10
seconds, which repairs a lost one. A user who is silent for 35 seconds is removed.

**Encryption.** Everything else (chat, private chat, file, quit) is SEALED: cut into 190-byte
blocks, each encrypted with the recipient's RSA-2048 key (OAEP). RSA encrypts for one key, so a
message to everyone is sent once per user. Type, sender and recipient are inside the encryption;
a node tries its private key on the first block to find out whether a message is for it. Messages
are signed, and a counter in them makes replays useless.

**Against cycles and storms.**
- A packet seen in the last 60 seconds (same id, part and round) is dropped.
- TTL: at most 16 gateways.
- At least 2 ms between two packets on a segment, whatever the load is.
- Random delays for HELLO, so nodes do not answer a newcomer at the same moment.

**Lost packets.** When a long message stops arriving for 1.5 seconds, the receiver asks its
sender for the missing parts (up to 300 per request, 5 requests without an answer). The request is SEALED like any
other message. The sender keeps long messages for 2 minutes and repeats the parts with a higher
*round* number; without it, the gateways would drop them as duplicates. The first part is always sent
twice, because only it tells the receiver that the message is theirs.

**Gateways.** A gateway passes every new packet from its subnet to the neighbouring gateways with
direct UDP, and packets from them to its subnet and its other neighbours. It cannot read them.
Neighbours come from `gateways.txt` (Menu > Gateway IP list); the addresses that lie in a network
of the gateway are used. Their MAC addresses are found with an ARP probe that is spoofed as well.

**Spoofing.** The source MAC and IP change every 2 seconds. Changing them for each packet would
fill the MAC table of a switch, which is an attack on the network itself.

## Limits

- A lost message of a single packet (short chat) is not noticed. Lost parts of long ones are repeated.
- Files up to 5 MB. Pure RSA is slow; a hybrid with AES would be faster, but the project asks for RSA.
- Keys are trusted on first sight. The four digits after a nickname come from the key's fingerprint.
- Gateways must share a network with their neighbours; there is no routing through other hosts.

## Files

| Folder | Content |
|---|---|
| `native/` | `frame.c` builds and checks frames, `spoofnet.c` raw sockets and JNI |
| `src/ytt/net/` | packets, multi-part messages, duplicate filter, pacing, relay |
| `src/ytt/crypto/` | keys, HELLO, encryption and signatures |
| `src/ytt/chat/` | session, online users |
| `src/ytt/ui/` | Swing window |
| `docker/` | image, three-subnet network, gateway list |
