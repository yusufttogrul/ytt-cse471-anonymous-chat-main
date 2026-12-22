package ytt.crypto;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.PublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.stream.IntStream;
import javax.crypto.Cipher;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;

/**
 * A message encrypted with RSA for exactly one user. RSA handles only 190 bytes at a time with
 * a 2048-bit key and OAEP, so the content is cut into blocks and each block is encrypted.
 *
 * <pre>plain text: type(1) sender(8) counter(8) content signature(256)</pre>
 *
 * Neither sender nor recipient is written outside the encryption. A node finds out whether a
 * message is for it by trying to decrypt the first block.
 */
public record Envelope(Type type, String sender, long counter, byte[] content, byte[] body, byte[] signature) {
    public enum Type { CHAT, PRIVATE, FILE, QUIT, RESEND }

    /** What the first block of a message already tells. It is not verified yet. */
    public record Head(Type type, String sender) {}

    private static final int OAEP_OVERHEAD = 66;
    private static final int PLAIN_BLOCK = Identity.BLOCK - OAEP_OVERHEAD;
    private static final int HEADER = 1 + Identity.FINGERPRINT + 8;

    public static byte[] seal(Identity me, PublicKey recipient, Type type, byte[] content)
            throws GeneralSecurityException {
        byte[] body = ByteBuffer.allocate(HEADER + content.length)
                .put((byte) type.ordinal()).put(Identity.fingerprintBytes(me.publicKey()))
                .putLong(me.nextCounter()).put(content).array();
        // The recipient is signed too: otherwise they could pass our message on as if we had
        // written it to somebody else.
        byte[] signature = me.sign(Identity.fingerprintBytes(recipient), body);
        byte[] plain = ByteBuffer.allocate(body.length + signature.length).put(body).put(signature).array();
        return rsa(Cipher.ENCRYPT_MODE, recipient, plain, PLAIN_BLOCK);
    }

    /** Decrypts only the first block. Returns null if the message is not for us. */
    public static Head peek(Identity me, byte[] sealed) {
        if (sealed.length < Identity.BLOCK) return null;
        try {
            ByteBuffer in = ByteBuffer.wrap(
                    rsaBlock(Cipher.DECRYPT_MODE, me.privateKey(), sealed, 0, Identity.BLOCK));
            if (in.remaining() < HEADER) return null;
            int type = in.get();
            byte[] sender = new byte[Identity.FINGERPRINT];
            in.get(sender);
            if (type < 0 || type >= Type.values().length) return null;
            return new Head(Type.values()[type], HexFormat.of().formatHex(sender));
        } catch (GeneralSecurityException e) {
            return null;
        }
    }

    /** Returns null if the message is not for us or is damaged. The signature is not checked yet. */
    public static Envelope open(Identity me, byte[] sealed) {
        if (sealed.length == 0 || sealed.length % Identity.BLOCK != 0) return null;
        byte[] plain;
        try {
            plain = rsa(Cipher.DECRYPT_MODE, me.privateKey(), sealed, Identity.BLOCK);
        } catch (GeneralSecurityException e) {
            return null;
        }
        if (plain.length < HEADER + Identity.BLOCK) return null;
        byte[] body = Arrays.copyOf(plain, plain.length - Identity.BLOCK);
        byte[] signature = Arrays.copyOfRange(plain, body.length, plain.length);
        ByteBuffer in = ByteBuffer.wrap(body);
        int type = in.get();
        byte[] sender = new byte[Identity.FINGERPRINT];
        in.get(sender);
        long counter = in.getLong();
        if (type < 0 || type >= Type.values().length) return null;
        byte[] content = Arrays.copyOfRange(body, HEADER, body.length);
        return new Envelope(Type.values()[type], HexFormat.of().formatHex(sender), counter, content, body, signature);
    }

    /** Was this really written by the owner of {@code sender}, and for us? */
    public boolean signedBy(PublicKey senderKey, Identity me) {
        return Identity.verify(senderKey, signature, Identity.fingerprintBytes(me.publicKey()), body);
    }

    /** Blocks are independent, so all processor cores share the work. */
    private static byte[] rsa(int mode, Key key, byte[] input, int blockSize) throws GeneralSecurityException {
        int count = (input.length + blockSize - 1) / blockSize;
        byte[][] output = new byte[count][];
        IntStream.range(0, count).parallel().forEach(i -> {
            try {
                int from = i * blockSize;
                output[i] = rsaBlock(mode, key, input, from, Math.min(blockSize, input.length - from));
            } catch (GeneralSecurityException e) {
                output[i] = null;
            }
        });
        int total = 0;
        for (byte[] block : output) {
            if (block == null) throw new GeneralSecurityException("RSA block failed");
            total += block.length;
        }
        ByteBuffer joined = ByteBuffer.allocate(total);
        for (byte[] block : output) joined.put(block);
        return joined.array();
    }

    private static byte[] rsaBlock(int mode, Key key, byte[] input, int from, int length)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPPadding");
        cipher.init(mode, key, new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
        return cipher.doFinal(input, from, length);
    }
}
