package com.jcraft.jsch;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;


import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for the {@code ssh-mldsa44-ed25519} key type: loading and writing keys, signing and
 * verifying through {@link KeyPair}, the OpenSSH certificate type, and host key verification in
 * {@link KeyExchange}.
 *
 * <p>
 * The vectors are the ones described in {@link SignatureMlDsa44Ed25519Test}.
 */
public class KeyPairMlDsa44Ed25519Test {
  private static final String ALGORITHM = "ssh-mldsa44-ed25519";
  private static final String PRIVATE_KEY_FILE = "mldsa44_ed25519/openssh_mldsa44_ed25519_1";
  private static final String PUBLIC_KEY_FILE = "mldsa44_ed25519/openssh_mldsa44_ed25519_1.pub";
  private static final String CERTIFICATE_FILE =
      "mldsa44_ed25519/openssh_mldsa44_ed25519_1-cert.pub";
  private static final int COMPOSITE_PUBLIC_KEY_BYTES = 1344;
  private static final int SIGNATURE_BYTES = 2484;

  private static JSch jsch;
  private static byte[] publicKeyBlob;
  private static byte[] vectorPublicKey;
  private static byte[] vectorPrivateKey;
  private static byte[] vectorMessage;

  @BeforeAll
  public static void loadVectors() throws Exception {
    jsch = new JSch();
    publicKeyBlob = publicKeyBlob(PUBLIC_KEY_FILE);
    String json =
        new String(read("mldsa44_ed25519/composite-vectors.json"), StandardCharsets.UTF_8);
    vectorPublicKey = jsonBase64(json, "pk");
    vectorPrivateKey = jsonBase64(json, "sk");
    vectorMessage = jsonBase64(json, "m");
  }

  private static void assertSignsAndVerifies(KeyPair keyPair, byte[] message) throws Exception {
    byte[] signature = keyPair.getSignature(message);
    assertNotNull(signature);
    assertEquals(4 + ALGORITHM.length() + 4 + SIGNATURE_BYTES, signature.length);
    Signature verifier = keyPair.getVerifier();
    verifier.update(message);
    assertTrue(verifier.verify(signature));
  }

  @Test
  public void testLoadOpenSshPrivateKeyFile() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    assertEquals(KeyPair.MLDSA44_ED25519, keyPair.getKeyType());
    assertEquals(new String(keyPair.getKeyTypeName(), StandardCharsets.UTF_8), ALGORITHM);
    assertArrayEquals(publicKeyBlob, keyPair.getPublicKeyBlob());
    assertTrue(keyPair.getFingerPrint().startsWith("SHA256:"));
    assertSignsAndVerifies(keyPair, vectorMessage);
  }

  @Test
  public void testPublicKeyOnlyCanVerify() throws Exception {
    KeyPair signer = KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    KeyPair verifier = new KeyPairMLDSA44Ed25519(jsch.instLogger,
        Arrays.copyOfRange(publicKeyBlob, 4 + ALGORITHM.length() + 4, publicKeyBlob.length), null);
    assertEquals(KeyPair.MLDSA44_ED25519, verifier.getKeyType());
    byte[] message = "exchange hash".getBytes(StandardCharsets.UTF_8);
    byte[] signature = signer.getSignature(message);
    Signature publicVerifiers = verifier.getVerifier();
    publicVerifiers.update(message);
    assertTrue(publicVerifiers.verify(signature));
  }

  @Test
  public void testWritePublicKey() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    keyPair.writePublicKey(out, "comment");
    String[] fields = out.toString(StandardCharsets.UTF_8.name()).trim().split("\\s+");
    assertEquals(ALGORITHM, fields[0]);
    assertArrayEquals(publicKeyBlob, Base64.getDecoder().decode(fields[1]));
    assertEquals("comment", fields[2]);
  }

  @Test
  public void testPrivateKeyBlobHasTheDocumentedLength() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    byte[] blob = keyPair.getOpenSSHv1PrivateKeyBlob();
    // key type name, public key (1344 bytes) and the two seeds (64 bytes), each with a length field
    assertEquals(12 + ALGORITHM.length() + 1344 + 64, blob.length);
    Buffer buf = new Buffer(blob);
    assertEquals(ALGORITHM, new String(buf.getString(), StandardCharsets.UTF_8));
    assertEquals(COMPOSITE_PUBLIC_KEY_BYTES, buf.getString().length);
    assertEquals(64, buf.getString().length);
    assertEquals(blob.length, buf.getOffSet());
  }

  @Test
  public void testGeneratedKeyPair() throws Exception {
    KeyPair keyPair = KeyPair.genKeyPair(jsch, KeyPair.MLDSA44_ED25519);
    assertEquals(KeyPair.MLDSA44_ED25519, keyPair.getKeyType());
    assertEquals(COMPOSITE_PUBLIC_KEY_BYTES,
        keyPair.getPublicKeyBlob().length - 4 - ALGORITHM.length() - 4);
    assertSignsAndVerifies(keyPair, "generated".getBytes(StandardCharsets.UTF_8));
  }

  @Test
  public void testOpenSshV1PrivateKeyRoundTrip() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    keyPair.writeOpenSSHv1PrivateKey(out, null);
    KeyPair reloaded = KeyPair.load(jsch, out.toByteArray(), null);
    assertEquals(KeyPair.MLDSA44_ED25519, reloaded.getKeyType());
    assertArrayEquals(publicKeyBlob, reloaded.getPublicKeyBlob());
    assertSignsAndVerifies(reloaded, vectorMessage);
  }

  @Test
  public void testEncryptedOpenSshV1PrivateKeyRoundTrip() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    keyPair.writeOpenSSHv1PrivateKey(out, "secret".getBytes(StandardCharsets.UTF_8));
    KeyPair reloaded = KeyPair.load(jsch, out.toByteArray(), null);
    assertTrue(reloaded.isEncrypted());
    assertTrue(reloaded.decrypt("secret".getBytes(StandardCharsets.UTF_8)));
    assertArrayEquals(publicKeyBlob, reloaded.getPublicKeyBlob());
    assertSignsAndVerifies(reloaded, vectorMessage);
  }

  @Test
  public void testAddingToAgentIsRejected() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    JSchException e = assertThrows(JSchException.class, keyPair::forSSHAgent);
    assertTrue(e.getMessage().contains("ssh-mldsa44-ed25519"));
  }

  @Test
  public void testLoadCertificate() throws Exception {
    String[] fields =
        new String(read(CERTIFICATE_FILE), StandardCharsets.UTF_8).trim().split("\\s+");
    OpenSshCertificate certificate =
        OpenSshCertificateParser.parse(jsch.instLogger, Base64.getDecoder().decode(fields[1]));
    assertTrue(certificate.isHostCertificate());
    assertArrayEquals(publicKeyBlob, certificate.getCertificatePublicKey());
    // The certificate is signed by an Ed25519 key of the OpenSSH test data.
    Buffer signingKey = new Buffer(certificate.getSignatureKey());
    assertEquals("ssh-ed25519", new String(signingKey.getString(), StandardCharsets.UTF_8));
  }

  @Test
  public void testHostKeyVerification() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    byte[] sigOfH = keyPair.getSignature(vectorMessage);
    KeyExchange kex = newHostKeyExchange("ssh-mldsa44-ed25519");
    assertTrue(kex.verify(ALGORITHM, publicKeyBlob, 4 + ALGORITHM.length(), sigOfH));
  }

  @Test
  public void testHostKeyVerificationRejectsOtherNegotiatedType() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    byte[] sigOfH = keyPair.getSignature(vectorMessage);
    KeyExchange kex = newHostKeyExchange("ssh-ed25519");
    assertThrows(JSchException.class,
        () -> kex.verify(ALGORITHM, publicKeyBlob, 4 + ALGORITHM.length(), sigOfH));
  }

  @Test
  public void testHostKeyVerificationRejectsTamperedHash() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    byte[] sigOfH = keyPair.getSignature(vectorMessage);
    KeyExchange kex = newHostKeyExchange("ssh-mldsa44-ed25519");
    kex.H = "a different exchange hash".getBytes(StandardCharsets.UTF_8);
    assertFalse(kex.verify(ALGORITHM, publicKeyBlob, 4 + ALGORITHM.length(), sigOfH));
  }

  @Test
  public void testHostKeyCertificateVerification() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    byte[] sigOfH = keyPair.getSignature(vectorMessage);
    byte[] certificate = Base64.getDecoder()
        .decode(new String(read(CERTIFICATE_FILE), StandardCharsets.UTF_8).trim().split("\\s+")[1]);
    KeyExchange kex = newHostKeyExchange("ssh-mldsa44-ed25519-cert");
    assertTrue(kex.verify("ssh-mldsa44-ed25519-cert", certificate, 0, sigOfH));
  }

  @Test
  public void testPlainKeyIsRejectedWhenCertificateWasNegotiated() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    byte[] sigOfH = keyPair.getSignature(vectorMessage);
    KeyExchange kex = newHostKeyExchange("ssh-mldsa44-ed25519-cert");
    assertThrows(JSchException.class,
        () -> kex.verify("ssh-mldsa44-ed25519", publicKeyBlob, 4 + ALGORITHM.length(), sigOfH));
  }

  @Test
  public void testCertificateIsRejectedWhenPlainKeyWasNegotiated() throws Exception {
    KeyPair keyPair =
        KeyPair.load(jsch, ResourceUtil.getResourceFile(getClass(), PRIVATE_KEY_FILE));
    byte[] sigOfH = keyPair.getSignature(vectorMessage);
    byte[] certificate = Base64.getDecoder()
        .decode(new String(read(CERTIFICATE_FILE), StandardCharsets.UTF_8).trim().split("\\s+")[1]);
    KeyExchange kex = newHostKeyExchange("ssh-mldsa44-ed25519");
    assertThrows(JSchException.class,
        () -> kex.verify("ssh-mldsa44-ed25519-cert", certificate, 0, sigOfH));
  }

  @Test
  public void testPublicKeyWithWrongLengthInKeyFileIsRejected() throws Exception {
    // An OpenSSH v1 container whose embedded public key claims a wrong length.
    ByteArrayOutputStream bogus = new ByteArrayOutputStream();
    byte[] bogusKey = publicKeyBlob.clone();
    bogusKey[4 + ALGORITHM.length()] = 0;
    bogusKey[4 + ALGORITHM.length() + 1] = 0;
    bogusKey[4 + ALGORITHM.length() + 2] = 0x7f; // length 0x7fffffff
    bogusKey[4 + ALGORITHM.length() + 3] = (byte) 0xff;
    bogus.write("openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII));
    putString(bogus, "none".getBytes(StandardCharsets.UTF_8));
    putString(bogus, "none".getBytes(StandardCharsets.UTF_8));
    putString(bogus, new byte[0]);
    bogus.write(0);
    bogus.write(0);
    bogus.write(0);
    bogus.write(1);
    putString(bogus, bogusKey);
    putString(bogus, new byte[16]);
    assertThrows(JSchException.class, () -> KeyPair.load(jsch, bogus.toByteArray(), null));
  }

  private static void putString(ByteArrayOutputStream out, byte[] value) {
    out.write((value.length >>> 24) & 0xff);
    out.write((value.length >>> 16) & 0xff);
    out.write((value.length >>> 8) & 0xff);
    out.write(value.length & 0xff);
    out.write(value, 0, value.length);
  }

  private KeyExchange newHostKeyExchange(String negotiated) throws Exception {
    Session session = jsch.getSession("user", "host");
    session.guess = new String[KeyExchange.PROPOSAL_MAX];
    session.guess[KeyExchange.PROPOSAL_SERVER_HOST_KEY_ALGS] = negotiated;
    TestKex kex = new TestKex();
    kex.session = session;
    kex.K_S = publicKeyBlob;
    kex.H = vectorMessage;
    return kex;
  }

  static class TestKex extends KeyExchange {
    @Override
    public void init(Session session, byte[] V_S, byte[] V_C, byte[] I_S, byte[] I_C)
        throws Exception {
      throw new UnsupportedOperationException();
    }

    @Override
    public boolean next(Buffer buf) throws Exception {
      throw new UnsupportedOperationException();
    }

    @Override
    public int getState() {
      throw new UnsupportedOperationException();
    }
  }

  private static byte[] publicKeyBlob(String resource) throws Exception {
    return Base64.getDecoder()
        .decode(new String(read(resource), StandardCharsets.UTF_8).split("\\s")[1]);
  }

  private static byte[] jsonBase64(String json, String key) {
    int keyIndex = json.indexOf("\"" + key + "\"");
    int colon = json.indexOf(':', keyIndex);
    int start = json.indexOf('"', colon) + 1;
    int end = json.indexOf('"', start);
    return Base64.getDecoder().decode(json.substring(start, end));
  }

  private static byte[] read(String resource) throws Exception {
    try (InputStream in =
        KeyPairMlDsa44Ed25519Test.class.getClassLoader().getResourceAsStream(resource)) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buf = new byte[8192];
      int n;
      while ((n = in.read(buf)) > 0) {
        out.write(buf, 0, n);
      }
      return out.toByteArray();
    }
  }
}
