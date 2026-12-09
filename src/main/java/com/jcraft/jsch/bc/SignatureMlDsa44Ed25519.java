/*
 * Copyright (c) 2012-2018 ymnk, JCraft,Inc. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification, are permitted
 * provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list of conditions
 * and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this list of
 * conditions and the following disclaimer in the documentation and/or other materials provided with
 * the distribution.
 *
 * 3. The names of the authors may not be used to endorse or promote products derived from this
 * software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESSED OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL JCRAFT, INC. OR ANY CONTRIBUTORS TO THIS SOFTWARE BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
 * BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

package com.jcraft.jsch.bc;

import com.jcraft.jsch.Buffer;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.SignatureEdDSA;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * The {@code ssh-mldsa44-ed25519} composite signature: one ML-DSA-44 signature and one Ed25519
 * signature over the same message representative. Both must verify.
 *
 * <p>
 * This follows OpenSSH's {@code ssh-mldsa44-ed25519}, which applies the
 * {@code id-MLDSA44-Ed25519-SHA512} composite scheme of draft-ietf-lamps-pq-composite-sigs:
 *
 * <pre>
 * M' = "CompositeAlgorithmSignatures2025" || "COMPSIG-MLDSA44-Ed25519-SHA512"
 *      || octet(len(ctx)) || ctx || SHA-512(message)
 * </pre>
 *
 * ML-DSA-44 signs M' with the label as its context; Ed25519 signs M' directly. SSH always uses an
 * empty context.
 *
 * <p>
 * Wire formats:
 *
 * <ul>
 * <li>public key: ML-DSA-44 public key (1312 bytes) || Ed25519 public key (32 bytes)
 * <li>private key: ML-DSA-44 seed (32 bytes) || Ed25519 seed (32 bytes)
 * <li>signature blob: string "ssh-mldsa44-ed25519" || string(sig_ML-DSA-44 || sig_Ed25519)
 * </ul>
 */
public class SignatureMlDsa44Ed25519 implements SignatureEdDSA {
  /** SSH algorithm name. */
  public static final String NAME = "ssh-mldsa44-ed25519";

  /** Length of the ML-DSA-44 public key in bytes (FIPS 204). */
  public static final int MLDSA44_PUBLIC_KEY_BYTES = 1312;

  /** Length of the ML-DSA-44 signature in bytes (FIPS 204). */
  public static final int MLDSA44_SIGNATURE_BYTES = 2420;

  /** Length of the ML-DSA-44 seed in bytes (FIPS 204). */
  public static final int MLDSA44_SEED_BYTES = 32;

  /** Length of the Ed25519 key or seed in bytes (RFC 8032). */
  public static final int ED25519_KEY_BYTES = 32;

  /** Length of the Ed25519 signature in bytes (RFC 8032). */
  public static final int ED25519_SIGNATURE_BYTES = 64;

  /** Length of the composite public key in bytes. */
  public static final int PUBLIC_KEY_BYTES = MLDSA44_PUBLIC_KEY_BYTES + ED25519_KEY_BYTES;

  /** Length of the composite private key in bytes. */
  public static final int PRIVATE_KEY_BYTES = MLDSA44_SEED_BYTES + ED25519_KEY_BYTES;

  /** Length of the composite signature in bytes, without the SSH framing. */
  public static final int SIGNATURE_BYTES = MLDSA44_SIGNATURE_BYTES + ED25519_SIGNATURE_BYTES;

  private static final byte[] COMPOSITE_PREFIX =
      "CompositeAlgorithmSignatures2025".getBytes(StandardCharsets.UTF_8);
  private static final byte[] COMPOSITE_LABEL =
      "COMPSIG-MLDSA44-Ed25519-SHA512".getBytes(StandardCharsets.UTF_8);

  private final ByteArrayOutputStream message = new ByteArrayOutputStream();
  private MLDSASigner mldsa;
  private Ed25519Signer ed25519;


  @Override
  public void init() throws Exception {
    // The signers are created by setPubKey() or setPrvKey().
  }

  @Override
  public void setPubKey(byte[] key) throws Exception {
    if (key == null || key.length != PUBLIC_KEY_BYTES) {
      throw new JSchException(NAME + ": public key must be " + PUBLIC_KEY_BYTES + " bytes");
    }
    mldsa = new MLDSASigner();
    mldsa.init(false, withContext(new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_44,
        copy(key, 0, MLDSA44_PUBLIC_KEY_BYTES))));
    ed25519 = new Ed25519Signer();
    ed25519.init(false,
        new Ed25519PublicKeyParameters(copy(key, MLDSA44_PUBLIC_KEY_BYTES, ED25519_KEY_BYTES), 0));
    message.reset();
  }

  @Override
  public void setPrvKey(byte[] key) throws Exception {
    if (key == null || key.length != PRIVATE_KEY_BYTES) {
      throw new JSchException(NAME + ": private key must be " + PRIVATE_KEY_BYTES + " bytes");
    }
    byte[] mldsaSeed = copy(key, 0, MLDSA44_SEED_BYTES);
    byte[] ed25519Seed = copy(key, MLDSA44_SEED_BYTES, ED25519_KEY_BYTES);
    try {
      mldsa = new MLDSASigner();
      mldsa.init(true,
          withContext(new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_44, mldsaSeed)));
      ed25519 = new Ed25519Signer();
      ed25519.init(true, new Ed25519PrivateKeyParameters(ed25519Seed, 0));
    } finally {
      Arrays.fill(mldsaSeed, (byte) 0);
      Arrays.fill(ed25519Seed, (byte) 0);
    }
    message.reset();
  }

  @Override
  public void update(byte[] message) throws Exception {
    if (mldsa == null) {
      throw new JSchException(NAME + ": no key has been set");
    }
    this.message.write(message, 0, message.length);
  }

  @Override
  public byte[] sign() throws Exception {
    if (mldsa == null || ed25519 == null) {
      throw new JSchException(NAME + ": no private key has been set");
    }
    byte[] representative = representative(sha512(message.toByteArray()));
    mldsa.update(representative, 0, representative.length);
    ed25519.update(representative, 0, representative.length);
    byte[] mldsaSignature = mldsa.generateSignature();
    byte[] ed25519Signature = ed25519.generateSignature();
    byte[] signature = new byte[SIGNATURE_BYTES];
    System.arraycopy(mldsaSignature, 0, signature, 0, MLDSA44_SIGNATURE_BYTES);
    System.arraycopy(ed25519Signature, 0, signature, MLDSA44_SIGNATURE_BYTES,
        ED25519_SIGNATURE_BYTES);
    return signature;
  }

  @Override
  public boolean verify(byte[] sig) throws Exception {
    if (mldsa == null || ed25519 == null) {
      throw new JSchException(NAME + ": no public key has been set");
    }
    Buffer buf = new Buffer(sig);
    String name = new String(buf.getString(), StandardCharsets.UTF_8);
    if (!name.equals(NAME)) {
      throw new JSchException(NAME + ": signature algorithm is " + name);
    }
    byte[] signature = buf.getString();
    if (signature.length != SIGNATURE_BYTES) {
      throw new JSchException(
          NAME + ": signature must be " + SIGNATURE_BYTES + " bytes, got " + signature.length);
    }
    if (buf.getOffSet() != sig.length) {
      throw new JSchException(NAME + ": trailing bytes after the signature");
    }

    byte[] representative = representative(sha512(message.toByteArray()));
    mldsa.update(representative, 0, representative.length);
    boolean mldsaValid = mldsa.verifySignature(copy(signature, 0, MLDSA44_SIGNATURE_BYTES));
    ed25519.update(representative, 0, representative.length);
    boolean ed25519Valid =
        ed25519.verifySignature(copy(signature, MLDSA44_SIGNATURE_BYTES, ED25519_SIGNATURE_BYTES));
    return mldsaValid && ed25519Valid;
  }

  private static byte[] sha512(byte[] data) throws NoSuchAlgorithmException {
    return MessageDigest.getInstance("SHA-512").digest(data);
  }

  private static ParametersWithContext withContext(org.bouncycastle.crypto.CipherParameters key) {
    return new ParametersWithContext(key, COMPOSITE_LABEL);
  }

  private static byte[] representative(byte[] hash) {
    byte[] representative =
        new byte[COMPOSITE_PREFIX.length + COMPOSITE_LABEL.length + 1 + hash.length];
    int offset = 0;
    System.arraycopy(COMPOSITE_PREFIX, 0, representative, offset, COMPOSITE_PREFIX.length);
    offset += COMPOSITE_PREFIX.length;
    System.arraycopy(COMPOSITE_LABEL, 0, representative, offset, COMPOSITE_LABEL.length);
    offset += COMPOSITE_LABEL.length;
    representative[offset++] = 0; // empty context
    System.arraycopy(hash, 0, representative, offset, hash.length);
    return representative;
  }

  private static byte[] copy(byte[] bytes, int offset, int length) {
    byte[] copy = new byte[length];
    System.arraycopy(bytes, offset, copy, 0, length);
    return copy;
  }
}
