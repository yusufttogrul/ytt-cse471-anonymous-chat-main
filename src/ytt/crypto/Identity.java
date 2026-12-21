package ytt.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

/**
 * This user's RSA key pair. It lives only in memory, so nothing links two runs of the
 * application to the same person.
 */
public final class Identity {
    public static final int KEY_BITS = 2048;
    static final int BLOCK = KEY_BITS / 8;

    private final KeyPair keys;
    private long counter;

    private Identity(KeyPair keys) {
        this.keys = keys;
    }

    public static Identity generate() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(KEY_BITS);
        return new Identity(generator.generateKeyPair());
    }

    public PublicKey publicKey() {
        return keys.getPublic();
    }

    PrivateKey privateKey() {
        return keys.getPrivate();
    }

    /** Always increases. Receivers use it to refuse replayed messages. */
    synchronized long nextCounter() {
        counter = Math.max(counter + 1, System.currentTimeMillis() * 1000);
        return counter;
    }

    byte[] sign(byte[]... parts) throws GeneralSecurityException {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(keys.getPrivate());
        for (byte[] part : parts) signature.update(part);
        return signature.sign();
    }

    static boolean verify(PublicKey key, byte[] signed, byte[]... parts) {
        try {
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(key);
            for (byte[] part : parts) signature.update(part);
            return signature.verify(signed);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    static PublicKey decodeKey(byte[] encoded) throws GeneralSecurityException {
        PublicKey key = KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(encoded));
        if (((RSAPublicKey) key).getModulus().bitLength() != KEY_BITS) {
            throw new GeneralSecurityException("unexpected key size");
        }
        return key;
    }

    static final int FINGERPRINT = 8;

    static byte[] fingerprintBytes(PublicKey key) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(key.getEncoded());
            return Arrays.copyOf(hash, FINGERPRINT);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Short name of a key. Nicknames can be equal, fingerprints cannot. */
    public static String fingerprint(PublicKey key) {
        return HexFormat.of().formatHex(fingerprintBytes(key));
    }
}
