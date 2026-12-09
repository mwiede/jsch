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

package com.jcraft.jsch;

/**
 * An ML-DSA-44 + Ed25519 composite key pair ({@code ssh-mldsa44-ed25519}).
 *
 * <p>
 * The public key is the ML-DSA-44 public key followed by the Ed25519 public key (1344 bytes). The
 * private key is the ML-DSA-44 seed followed by the Ed25519 seed (64 bytes). The signature scheme
 * is described in {@code com.jcraft.jsch.bc.SignatureMlDsa44Ed25519} and needs Bouncy Castle at
 * runtime.
 */
class KeyPairMLDSA44Ed25519 extends KeyPair {
  private static final String NAME = "ssh-mldsa44-ed25519";
  private static final int PUBLIC_KEY_BYTES = 1344;
  private static final int PRIVATE_KEY_BYTES = 64;

  private byte[] pubArray;
  private byte[] prvArray;

  KeyPairMLDSA44Ed25519(JSch.InstanceLogger instLogger) {
    this(instLogger, null, null);
  }

  KeyPairMLDSA44Ed25519(JSch.InstanceLogger instLogger, byte[] pubArray, byte[] prvArray) {
    super(instLogger);
    this.pubArray = pubArray;
    this.prvArray = prvArray;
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
      Class<? extends KeyPairGenMlDsa44Ed25519> c =
          Class.forName(JSch.getConfig("keypairgen.mldsa44_ed25519"))
              .asSubclass(KeyPairGenMlDsa44Ed25519.class);
      KeyPairGenMlDsa44Ed25519 keypairgen = c.getDeclaredConstructor().newInstance();
      keypairgen.init();
      pubArray = keypairgen.getPub();
      prvArray = keypairgen.getPrv();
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
    if (keyTypeName == null || pubArray == null || prvArray == null) {
      return null;
    }
    // Exactly the bytes written: the writer appends checkints and padding to this blob.
    int length = 12 + keyTypeName.length + PUBLIC_KEY_BYTES + PRIVATE_KEY_BYTES;
    Buffer buf = new Buffer(length);
    buf.putString(keyTypeName);
    buf.putString(pubArray);
    buf.putString(prvArray);
    return buf.buffer;
  }

  @Override
  public byte[] forSSHAgent() throws JSchException {
    // Adding this key type to an agent has not been exercised against an agent implementation.
    throw new JSchException(NAME + ": adding this key type to an agent is not supported");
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
      pubArray = prvKeyBuffer.getString(); // string public key
      prvArray = prvKeyBuffer.getString(); // string private key (the two seeds)
      publicKeyComment = Util.byte2str(prvKeyBuffer.getString());
      if (pubArray.length == PUBLIC_KEY_BYTES && prvArray.length == PRIVATE_KEY_BYTES) {
        return true;
      }
      Util.bzero(prvArray);
      prvArray = null;
      throw new JSchException("invalid key lengths");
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
    if (pubArray == null) {
      return null;
    }
    byte[][] tmp = new byte[2][];
    tmp[0] = getKeyTypeName();
    tmp[1] = pubArray;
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
      signature.setPrvKey(prvArray);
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
      if (pubArray == null && getPublicKeyBlob() != null) {
        Buffer buf = new Buffer(getPublicKeyBlob());
        buf.getString();
        pubArray = buf.getString();
      }
      signature.setPubKey(pubArray);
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
    Util.bzero(prvArray);
  }
}
