package com.jcraft.jsch;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import com.jcraft.jsch.annotations.SuppressForbiddenApi;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/** Regression tests for malformed server KEX packets that must surface as JSchException. */
class MalformedKexPacketTest {

  private static Session newSession() throws Exception {
    return new Session(new JSch(), null, null, 0);
  }

  private static byte[] buildKexInit(String... proposals) {
    Buffer buf = new Buffer();
    buf.putByte((byte) 20); // SSH_MSG_KEXINIT
    buf.putByte(new byte[16]); // cookie
    for (String proposal : proposals) {
      buf.putString(Util.str2byte(proposal));
    }
    buf.putByte((byte) 0); // first_kex_packet_follows
    buf.putInt(0); // reserved
    byte[] payload = new byte[buf.getLength()];
    buf.getByte(payload);
    return payload;
  }

  private static byte[] buildClientKexInit() {
    return buildKexInit("curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr",
        "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "");
  }

  /** A server KEXINIT whose first name-list claims 10 bytes but carries only 2. */
  private static byte[] buildMalformedServerKexInit() {
    byte[] is = new byte[17 + 4 + 2];
    is[0] = 20; // SSH_MSG_KEXINIT
    is[17] = 0;
    is[18] = 0;
    is[19] = 0;
    is[20] = 10; // declared length of the first name-list
    is[21] = 's';
    is[22] = 's';
    return is;
  }

  @Test
  @DisplayName("KeyExchange.guess rejects a truncated server name-list with JSchException")
  void guessRejectsTruncatedServerNameList() throws Exception {
    Session s = newSession();
    byte[] iC = buildClientKexInit();
    byte[] iS = buildMalformedServerKexInit();
    assertThrows(JSchException.class, () -> KeyExchange.guess(s, iS, iC));
  }

  @Test
  @DisplayName("checkServerStrictKex rejects a truncated server name-list with JSchException")
  void strictKexRejectsTruncatedServerNameList() throws Exception {
    Session s = newSession();
    s.I_S = buildMalformedServerKexInit();
    assertThrows(JSchException.class, s::checkServerStrictKex);
  }

  @Test
  @DisplayName("checkServerExtInfo rejects a truncated server name-list with JSchException")
  void extInfoRejectsTruncatedServerNameList() throws Exception {
    Session s = newSession();
    s.I_S = buildMalformedServerKexInit();
    assertThrows(JSchException.class, s::checkServerExtInfo);
  }

  @Test
  @DisplayName("receive_kexinit rejects invalid padding before allocating I_S")
  @SuppressForbiddenApi("jdk-reflection")
  void receiveKexinitRejectsInvalidPadding() throws Exception {
    Session s = newSession();
    byte[] packet = new byte[4 + 8];
    packet[0] = 0;
    packet[1] = 0;
    packet[2] = 0;
    packet[3] = 8; // packet_length equals the full remaining packet
    packet[4] = 99; // padding_length far larger than the packet
    Buffer buf = new Buffer(packet);
    buf.index = packet.length;
    Method m = Session.class.getDeclaredMethod("receive_kexinit", Buffer.class);
    m.setAccessible(true);
    InvocationTargetException ex =
        assertThrows(InvocationTargetException.class, () -> m.invoke(s, buf));
    assertTrue(ex.getCause() instanceof JSchException,
        "expected JSchException but got " + ex.getCause());
  }
}
