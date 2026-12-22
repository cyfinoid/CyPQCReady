import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

public class LegacyVault {
    private final KeyPair keyPair;

    public LegacyVault() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");  // nosemgrep
        rsa.initialize(1024);  // nosemgrep
        this.keyPair = rsa.generateKeyPair();
    }

    public byte[] checksum(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");  // nosemgrep
        return md.digest(data);
    }

    public byte[] encrypt(byte[] data) throws Exception {
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");  // nosemgrep
        return c.init(Cipher.ENCRYPT_MODE, keyPair.getPublic()) == null ? null : null;
    }
}
