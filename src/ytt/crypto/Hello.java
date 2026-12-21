package ytt.crypto;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;

/**
 * The announcement of a user: nickname and public key. It cannot be encrypted, because nobody
 * has a key to encrypt it with yet. The signature proves the sender owns the private key.
 */
public record Hello(String nickname, PublicKey key, long counter) {
    public static final int MAX_NICKNAME = 24;

    public static byte[] encode(Identity me, String nickname) throws GeneralSecurityException {
        byte[] name = nickname.getBytes(StandardCharsets.UTF_8);
        byte[] key = me.publicKey().getEncoded();
        byte[] body = ByteBuffer.allocate(8 + 1 + name.length + 2 + key.length)
                .putLong(me.nextCounter()).put((byte) name.length).put(name)
                .putShort((short) key.length).put(key).array();
        return ByteBuffer.allocate(body.length + Identity.BLOCK).put(body).put(me.sign(body)).array();
    }

    /** Returns null if the announcement is malformed or its signature is wrong. */
    public static Hello decode(byte[] message) {
        try {
            ByteBuffer in = ByteBuffer.wrap(message);
            byte[] body = new byte[message.length - Identity.BLOCK];
            byte[] signature = new byte[Identity.BLOCK];
            in.get(body).get(signature);
            in = ByteBuffer.wrap(body);
            long counter = in.getLong();
            byte[] name = new byte[in.get() & 0xff];
            in.get(name);
            byte[] encodedKey = new byte[in.getShort() & 0xffff];
            in.get(encodedKey);
            PublicKey key = Identity.decodeKey(encodedKey);
            String nickname = cleanNickname(new String(name, StandardCharsets.UTF_8));
            if (nickname.isEmpty() || !Identity.verify(key, signature, body)) return null;
            return new Hello(nickname, key, counter);
        } catch (GeneralSecurityException | BufferUnderflowException | NegativeArraySizeException e) {
            return null;
        }
    }

    public static String cleanNickname(String text) {
        String clean = text.replaceAll("[\\p{C}\\s]+", " ").strip();
        return clean.length() <= MAX_NICKNAME ? clean : clean.substring(0, MAX_NICKNAME).strip();
    }
}
