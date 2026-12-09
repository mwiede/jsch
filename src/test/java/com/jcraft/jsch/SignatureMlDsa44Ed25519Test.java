package com.jcraft.jsch;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;


import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Unit tests for {@code com.jcraft.jsch.bc.SignatureMlDsa44Ed25519}.
 *
 * <p>
 * The signature and key values in {@code mldsa44_ed25519/composite-vectors.json} are the
 * MLDSA44-Ed25519-SHA512 test vector of draft-ietf-lamps-pq-composite-sigs. The OpenSSH key files
 * in the same directory come from the openssh-portable repository (regress/unittests/sshkey/
 * testdata).
 */
public class SignatureMlDsa44Ed25519Test {
  private static final String ALGORITHM = "ssh-mldsa44-ed25519";
  private static final int COMPOSITE_PUBLIC_KEY_BYTES = 1344;
  private static final int MLDSA44_SIGNATURE_BYTES = 2420;
  private static final int SIGNATURE_BYTES = 2484;

  private static byte[] vectorMessage;
  private static byte[] vectorPublicKey;
  private static byte[] vectorPrivateKey;
  private static byte[] vectorSignature;
  private static byte[] opensshPublicKeyBlob;

  @BeforeAll
  public static void loadVectors() throws Exception {
    String json =
        new String(read("mldsa44_ed25519/composite-vectors.json"), StandardCharsets.UTF_8);
    vectorMessage = jsonBase64(json, "m");
    vectorPublicKey = jsonBase64(json, "pk");
    vectorPrivateKey = jsonBase64(json, "sk");
    vectorSignature = jsonBase64(json, "s");
    assertEquals(COMPOSITE_PUBLIC_KEY_BYTES, vectorPublicKey.length);
    assertEquals(64, vectorPrivateKey.length);
    assertEquals(SIGNATURE_BYTES, vectorSignature.length);

    String pubLine =
        new String(read("mldsa44_ed25519/openssh_mldsa44_ed25519_1.pub"), StandardCharsets.UTF_8)
            .split("\\s")[1];
    opensshPublicKeyBlob = Base64.getDecoder().decode(pubLine);
    assertEquals(4 + ALGORITHM.length() + 4 + COMPOSITE_PUBLIC_KEY_BYTES,
        opensshPublicKeyBlob.length);
  }

  private static SignatureEdDSA signature() throws Exception {
    return Class.forName("com.jcraft.jsch.bc.SignatureMlDsa44Ed25519")
        .asSubclass(SignatureEdDSA.class).getDeclaredConstructor().newInstance();
  }

  /** Wraps a raw composite signature the way SSH carries it: type name, then the signature. */
  private static byte[] framed(byte[] rawSignature) throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(0);
    out.write(0);
    out.write(0);
    out.write(ALGORITHM.length());
    out.write(ALGORITHM.getBytes(StandardCharsets.US_ASCII));
    out.write((rawSignature.length >>> 24) & 0xff);
    out.write((rawSignature.length >>> 16) & 0xff);
    out.write((rawSignature.length >>> 8) & 0xff);
    out.write(rawSignature.length & 0xff);
    out.write(rawSignature);
    return out.toByteArray();
  }

  @Test
  public void testVerifyLampsVector() throws Exception {
    SignatureEdDSA sig = signature();
    sig.init();
    sig.setPubKey(vectorPublicKey);
    sig.update(vectorMessage);
    assertTrue(sig.verify(framed(vectorSignature)));
  }

  @Test
  public void testSignWithVectorPrivateKeyAndVerify() throws Exception {
    SignatureEdDSA signer = signature();
    signer.init();
    signer.setPrvKey(vectorPrivateKey);
    signer.update(vectorMessage);
    byte[] raw = signer.sign();
    assertEquals(SIGNATURE_BYTES, raw.length);

    SignatureEdDSA verifier = signature();
    verifier.init();
    verifier.setPubKey(vectorPublicKey);
    verifier.update(vectorMessage);
    assertTrue(verifier.verify(framed(raw)));
  }

  @Test
  public void testTamperedMlDsaPartFails() throws Exception {
    byte[] bad = vectorSignature.clone();
    bad[0] ^= 1;
    SignatureEdDSA sig = signature();
    sig.init();
    sig.setPubKey(vectorPublicKey);
    sig.update(vectorMessage);
    assertFalse(sig.verify(framed(bad)));
  }

  @Test
  public void testTamperedEd25519PartFails() throws Exception {
    byte[] bad = vectorSignature.clone();
    bad[MLDSA44_SIGNATURE_BYTES + 5] ^= (byte) 0x80;
    SignatureEdDSA sig = signature();
    sig.init();
    sig.setPubKey(vectorPublicKey);
    sig.update(vectorMessage);
    assertFalse(sig.verify(framed(bad)));
  }

  @Test
  public void testWrongMessageFails() throws Exception {
    SignatureEdDSA sig = signature();
    sig.init();
    sig.setPubKey(vectorPublicKey);
    sig.update("other message".getBytes(StandardCharsets.UTF_8));
    assertFalse(sig.verify(framed(vectorSignature)));
  }

  @Test
  public void testInvalidPublicKeyLengthIsRejected() throws Exception {
    SignatureEdDSA sig = signature();
    sig.init();
    assertThrows(JSchException.class, () -> sig.setPubKey(new byte[1312]));
    assertThrows(JSchException.class, () -> sig.setPubKey(null));
  }

  @Test
  public void testInvalidPrivateKeyLengthIsRejected() throws Exception {
    SignatureEdDSA sig = signature();
    sig.init();
    assertThrows(JSchException.class, () -> sig.setPrvKey(new byte[32]));
  }

  @Test
  public void testWrongAlgorithmNameInSignatureIsRejected() throws Exception {
    byte[] framed = framed(vectorSignature);
    framed[8] = 'X';
    SignatureEdDSA sig = signature();
    sig.init();
    sig.setPubKey(vectorPublicKey);
    sig.update(vectorMessage);
    assertThrows(JSchException.class, () -> sig.verify(framed));
  }

  @Test
  public void testTrailingBytesAfterSignatureAreRejected() throws Exception {
    byte[] framed = framed(vectorSignature);
    byte[] longer = Arrays.copyOf(framed, framed.length + 3);
    SignatureEdDSA sig = signature();
    sig.init();
    sig.setPubKey(vectorPublicKey);
    sig.update(vectorMessage);
    assertThrows(JSchException.class, () -> sig.verify(longer));
  }

  @Test
  public void testSeedsOfLampsVectorExpandToItsPublicKey() throws Exception {
    byte[] mldsaSeed = Arrays.copyOfRange(vectorPrivateKey, 0, 32);
    byte[] edSeed = Arrays.copyOfRange(vectorPrivateKey, 32, 64);
    byte[] expanded = new byte[COMPOSITE_PUBLIC_KEY_BYTES];
    System.arraycopy(new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, mldsaSeed)
        .getPublicKeyParameters().getEncoded(), 0, expanded, 0, 1312);
    System.arraycopy(new Ed25519PrivateKeyParameters(edSeed, 0).generatePublicKey().getEncoded(), 0,
        expanded, 1312, 32);
    assertArrayEquals(vectorPublicKey, expanded);
  }

  /**
   * Reads the unencrypted OpenSSH private key file of test key #1 as OpenSSH writes it: after the
   * two checkints and the key type come the public key and the private key. The public key must
   * equal the one in the matching .pub file, and the private key must sign with it.
   */
  @Test
  public void testOpenSshPrivateKeyFileMatchesPublicKeyFile() throws Exception {
    StringBuilder body = new StringBuilder();
    for (String line : new String(read("mldsa44_ed25519/openssh_mldsa44_ed25519_1"),
        StandardCharsets.UTF_8).split("\n")) {
      if (!line.startsWith("-----")) {
        body.append(line.trim());
      }
    }
    Cursor keys = new Cursor(Base64.getDecoder().decode(body.toString()));
    assertArrayEquals("openssh-key-v1\0".getBytes(StandardCharsets.US_ASCII), keys.bytes(15));
    assertEquals("none", keys.string());
    assertEquals("none", keys.string());
    keys.blob(); // kdf options
    assertEquals(1, keys.uint32());
    byte[] publicKeyBlob = keys.blob();
    byte[] privateKeyBlob = keys.blob();

    Cursor priv = new Cursor(privateKeyBlob);
    assertEquals(priv.uint32(), priv.uint32());
    assertEquals(ALGORITHM, priv.string());
    byte[] publicKey = priv.blob();
    byte[] privateKey = priv.blob();
    assertEquals(COMPOSITE_PUBLIC_KEY_BYTES, publicKey.length);
    assertEquals(64, privateKey.length);
    assertArrayEquals(opensshPublicKeyBlob, publicKeyBlob);
    assertArrayEquals(Arrays.copyOfRange(opensshPublicKeyBlob, 4 + ALGORITHM.length() + 4,
        opensshPublicKeyBlob.length), publicKey);

    byte[] message = "exchange hash".getBytes(StandardCharsets.UTF_8);
    SignatureEdDSA signer = signature();
    signer.init();
    signer.setPrvKey(privateKey);
    signer.update(message);
    byte[] raw = signer.sign();
    SignatureEdDSA verifier = signature();
    verifier.init();
    verifier.setPubKey(publicKey);
    verifier.update(message);
    assertTrue(verifier.verify(framed(raw)));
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
        SignatureMlDsa44Ed25519Test.class.getClassLoader().getResourceAsStream(resource)) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buf = new byte[8192];
      int n;
      while ((n = in.read(buf)) > 0) {
        out.write(buf, 0, n);
      }
      return out.toByteArray();
    }
  }

  /** Big-endian SSH wire reader for the test vectors. */
  private static final class Cursor {
    private final byte[] bytes;
    private int offset;

    Cursor(byte[] bytes) {
      this.bytes = bytes;
    }

    byte[] bytes(int length) {
      byte[] out = Arrays.copyOfRange(bytes, offset, offset + length);
      offset += length;
      return out;
    }

    int uint32() {
      return ((bytes[offset++] & 0xff) << 24) | ((bytes[offset++] & 0xff) << 16)
          | ((bytes[offset++] & 0xff) << 8) | (bytes[offset++] & 0xff);
    }

    String string() {
      return new String(blob(), StandardCharsets.UTF_8);
    }

    byte[] blob() {
      return bytes(uint32());
    }
  }
}
