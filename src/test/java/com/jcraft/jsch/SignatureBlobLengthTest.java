package com.jcraft.jsch;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.ByteBuffer;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** The signature length inside a signature blob must not exceed the blob. */
class SignatureBlobLengthTest {

  private static final byte[] DATA = Util.str2byte("data");

  @ParameterizedTest
  @CsvSource({"ssh-rsa,2,2048", "ssh-dss,1,1024", "ssh-ed25519,5,0"})
  void signatureLengthIsValidated(String alg, int type, int size) throws Exception {
    KeyPair kpair = KeyPair.genKeyPair(new JSch(), type, size);
    byte[] blob = kpair.getSignature(DATA, alg);
    int offset = 4 + alg.length();
    int length = ByteBuffer.wrap(blob).getInt(offset);
    assertEquals(blob.length - offset - 4, length);

    assertTrue(verify(kpair, blob, offset, length));
    assertFalse(verify(kpair, blob, offset, length + 1));
    assertFalse(verify(kpair, blob, offset, Integer.MAX_VALUE));
    assertFalse(verify(kpair, blob, offset, -1));
  }

  private static boolean verify(KeyPair kpair, byte[] blob, int offset, int length)
      throws Exception {
    byte[] sig = blob.clone();
    ByteBuffer.wrap(sig).putInt(offset, length);
    Signature verifier = kpair.getVerifier();
    verifier.update(DATA);
    return verifier.verify(sig);
  }
}
