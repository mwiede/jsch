/*
 * Copyright (c) 2012-2018 ymnk, JCraft,Inc. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 * list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 *
 * 3. The names of the authors may not be used to endorse or promote products
 * derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESSED OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND
 * FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
 * JCRAFT, INC. OR ANY CONTRIBUTORS TO THIS SOFTWARE BE LIABLE FOR ANY DIRECT,
 * INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY
 * OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

package com.jcraft.jsch;

import java.util.Arrays;

/**
 * An ML-DSA-44 + Ed25519 composite key pair ({@code ssh-mldsa44-ed25519}).
 *
 * <p>
 * The public key is the ML-DSA-44 public key followed by the Ed25519 public key (1344 bytes).
 * The private key is the ML-DSA-44 seed followed by the Ed25519 seed (64 bytes). The signature
 * scheme is described in {@code com.jcraft.jsch.bc.SignatureMlDsa44Ed25519} and needs Bouncy
 * Castle at runtime.
 */
class KeyPairMLDSA44Ed25519 extends KeyPair {
  private static final String NAME = "ssh-mldsa44-ed25519";
  private static final int PUBLIC_KEY_BYTES = 1344;
  private static final int PRIVATE_KEY_BYTES = 64;

  private byte[] pub_array;
  private byte[] prv_array;

  KeyPairMLDSA44Ed25519(JSch.InstanceLogger instLogger) {
    this(instLogger, null, null);
  }

  KeyPairMLDSA44Ed25519(JSch.InstanceLogger instLogger, byte[] pub_array, byte[] prv_array) {
    super(instLogger);
    this.pub_array = pub_array;
    this.prv_array = prv_array;
  }

  @Override
  public int getKeyType() {
    return MLDSA44_ED25519;
  }

  @Override
  public int getKeySize() {
    return PRIVATE_KEY_BYTES;
  }

  @Override
  public void generate(int key_size) throws JSchException {
    try {
      Class<?> c = Class.forName(JSch.getConfig("keypairgen.mldsa44_ed25519"));
      Object keypairgen = c.getDeclaredConstructor().newInstance();
      keypairgen.getClass().getMethod("init").invoke(keypairgen);
      pub_array = (byte[]) keypairgen.getClass().getMethod("getPub").invoke(keypairgen);
      prv_array = (byte[]) keypairgen.getClass().getMethod("getPrv").invoke(keypairgen);
    } catch (Exception | LinkageError e) {
      throw new JSchException(e.toString(), e);
    }
  }

  // Writing the PEM style formats is not supported.
  @Override
  byte[] getBegin() {
    throw new UnsupportedOperationException();
  }

  @Override
  byte[] getEnd() {
    throw new UnsupportedOperationException();
  }

  @Override
  byte[] getPrivateKey() {
    throw new UnsupportedOperationException();
  }

  @Override
  byte[] getOpenSSHv1PrivateKeyBlob() {
    byte[] keyTypeName = getKeyTypeName();
    if (keyTypeName == null || pub_array == null || prv_array == null) {
      return null;
    }
    Buffer buf = new Buffer();
    buf.putString(keyTypeName);
    buf.putString(pub_array);
    buf.putString(prv_array);
    return buf.buffer;
  }

  @Override
  public byte[] forSSHAgent() throws JSchException {
    if (isEncrypted()) {
      throw new JSchException("key is encrypted.");
    }
    // The agent format carries the public key twice: once on its own and once before the seeds.
    byte[] privateKeyPart = new byte[pub_array.length + prv_array.length];
    System.arraycopy(pub_array, 0, privateKeyPart, 0, pub_array.length);
    System.arraycopy(prv_array, 0, privateKeyPart, pub_array.length, prv_array.length);
    Buffer buf = new Buffer();
    buf.putString(getKeyTypeName());
    buf.putString(pub_array);
    buf.putString(privateKeyPart);
    buf.putString(Util.str2byte(publicKeyComment));
    byte[] result = new byte[buf.getLength()];
    buf.getByte(result, 0, result.length);
    return result;
  }

  static KeyPair fromSSHAgent(JSch.InstanceLogger instLogger, Buffer buf) throws JSchException {
    byte[][] tmp = buf.getBytes(4, "invalid key format");
    if (tmp[1].length != PUBLIC_KEY_BYTES
        || tmp[2].length != PUBLIC_KEY_BYTES + PRIVATE_KEY_BYTES) {
      throw new JSchException("invalid key format");
    }
    KeyPairMLDSA44Ed25519 kpair = new KeyPairMLDSA44Ed25519(instLogger, tmp[1],
        Arrays.copyOfRange(tmp[2], PUBLIC_KEY_BYTES, tmp[2].length));
    kpair.publicKeyComment = Util.byte2str(tmp[3]);
    kpair.vendor = VENDOR_OPENSSH;
    return kpair;
  }

  @Override
  boolean parse(byte[] plain) {
    if (vendor != VENDOR_OPENSSH_V1) {
      if (instLogger.getLogger().isEnabled(Logger.ERROR)) {
        instLogger.getLogger().log(Logger.ERROR, "failed to parse key");
      }
      return false;
    }
    try {
      Buffer prvKeyBuffer = new Buffer(plain);
      int checkInt1 = prvKeyBuffer.getInt(); // uint32 checkint1
      int checkInt2 = prvKeyBuffer.getInt(); // uint32 checkint2
      if (checkInt1 != checkInt2) {
        throw new JSchException("check failed");
      }
      if (!NAME.equals(Util.byte2str(prvKeyBuffer.getString()))) {
        throw new JSchException("invalid key type");
      }
      pub_array = prvKeyBuffer.getString(); // string public key
      prv_array = prvKeyBuffer.getString(); // string private key (the two seeds)
      publicKeyComment = Util.byte2str(prvKeyBuffer.getString());
      return pub_array.length == PUBLIC_KEY_BYTES && prv_array.length == PRIVATE_KEY_BYTES;
    } catch (Exception e) {
      if (instLogger.getLogger().isEnabled(Logger.ERROR)) {
        instLogger.getLogger().log(Logger.ERROR, "failed to parse key", e);
      }
      return false;
    }
  }

  @Override
  public byte[] getPublicKeyBlob() {
    byte[] foo = super.getPublicKeyBlob();
    if (foo != null) {
      return foo;
    }
    if (pub_array == null) {
      return null;
    }
    byte[][] tmp = new byte[2][];
    tmp[0] = getKeyTypeName();
    tmp[1] = pub_array;
    return Buffer.fromBytes(tmp).buffer;
  }

  @Override
  byte[] getKeyTypeName() {
    return Util.str2byte(NAME);
  }

  @Override
  public byte[] getSignature(byte[] data) {
    return getSignature(data, NAME);
  }

  @Override
  public byte[] getSignature(byte[] data, String alg) {
    try {
      if (!NAME.equals(alg)) {
        throw new JSchException(NAME + ": cannot sign as " + alg);
      }
      Class<? extends SignatureEdDSA> c =
          Class.forName(JSch.getConfig(alg)).asSubclass(SignatureEdDSA.class);
      SignatureEdDSA signature = c.getDeclaredConstructor().newInstance();
      signature.init();
      signature.setPrvKey(prv_array);
      signature.update(data);
      byte[] sig = signature.sign();
      byte[][] tmp = new byte[2][];
      tmp[0] = Util.str2byte(alg);
      tmp[1] = sig;
      return Buffer.fromBytes(tmp).buffer;
    } catch (Exception | LinkageError e) {
      if (instLogger.getLogger().isEnabled(Logger.ERROR)) {
        instLogger.getLogger().log(Logger.ERROR, "failed to generate signature", e);
      }
    }
    return null;
  }

  @Override
  public Signature getVerifier() {
    return getVerifier(NAME);
  }

  @Override
  public Signature getVerifier(String alg) {
    try {
      if (!NAME.equals(alg)) {
        throw new JSchException(NAME + ": cannot verify as " + alg);
      }
      Class<? extends SignatureEdDSA> c =
          Class.forName(JSch.getConfig(alg)).asSubclass(SignatureEdDSA.class);
      SignatureEdDSA signature = c.getDeclaredConstructor().newInstance();
      signature.init();
      if (pub_array == null && getPublicKeyBlob() != null) {
        Buffer buf = new Buffer(getPublicKeyBlob());
        buf.getString();
        pub_array = buf.getString();
      }
      signature.setPubKey(pub_array);
      return signature;
    } catch (Exception | LinkageError e) {
      if (instLogger.getLogger().isEnabled(Logger.ERROR)) {
        instLogger.getLogger().log(Logger.ERROR, "failed to create verifier", e);
      }
    }
    return null;
  }

  @Override
  public void dispose() {
    super.dispose();
    Util.bzero(prv_array);
  }
}
