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

import com.jcraft.jsch.KeyPairGenMlDsa44Ed25519;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.MLDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;

/** Generates an {@code ssh-mldsa44-ed25519} key pair for {@code KeyPairMLDSA44Ed25519}. */
public class BouncyCastleKeyPairGenMlDsa44Ed25519 implements KeyPairGenMlDsa44Ed25519 {
  private byte[] pub;
  private byte[] prv;

  @Override
  public void init() {
    MLDSAKeyPairGenerator generator = new MLDSAKeyPairGenerator();
    generator.init(new MLDSAKeyGenerationParameters(new SecureRandom(), MLDSAParameters.ml_dsa_44));
    AsymmetricCipherKeyPair mldsa = generator.generateKeyPair();
    Ed25519PrivateKeyParameters ed25519 = new Ed25519PrivateKeyParameters(new SecureRandom());

    byte[] mldsaSeed = ((MLDSAPrivateKeyParameters) mldsa.getPrivate()).getSeed();
    byte[] ed25519Seed = ed25519.getEncoded();

    pub = new byte[SignatureMlDsa44Ed25519.PUBLIC_KEY_BYTES];
    System.arraycopy(((MLDSAPublicKeyParameters) mldsa.getPublic()).getEncoded(), 0, pub, 0,
        SignatureMlDsa44Ed25519.MLDSA44_PUBLIC_KEY_BYTES);
    System.arraycopy(ed25519.generatePublicKey().getEncoded(), 0, pub,
        SignatureMlDsa44Ed25519.MLDSA44_PUBLIC_KEY_BYTES,
        SignatureMlDsa44Ed25519.ED25519_KEY_BYTES);

    prv = new byte[SignatureMlDsa44Ed25519.PRIVATE_KEY_BYTES];
    System.arraycopy(mldsaSeed, 0, prv, 0, SignatureMlDsa44Ed25519.MLDSA44_SEED_BYTES);
    System.arraycopy(ed25519Seed, 0, prv, SignatureMlDsa44Ed25519.MLDSA44_SEED_BYTES,
        SignatureMlDsa44Ed25519.ED25519_KEY_BYTES);
    Arrays.fill(mldsaSeed, (byte) 0);
    Arrays.fill(ed25519Seed, (byte) 0);
  }

  @Override
  public byte[] getPub() {
    return pub;
  }

  @Override
  public byte[] getPrv() {
    return prv;
  }
}
