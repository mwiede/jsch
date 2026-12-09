package com.jcraft.jsch;

import static com.jcraft.jsch.ResourceUtil.getResourceFile;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.ImageFromDockerfile;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

/**
 * Integration tests for {@code ssh-mldsa44-ed25519} against an OpenSSH server that has this key
 * type only.
 *
 * <p>
 * The server image is Alpine edge, the first release line that ships an OpenSSH with the key type
 * (10.6). It offers no other host key and accepts no other public key type, so the connection only
 * works when the client can verify the host key signature and sign the user authentication request
 * with the composite scheme. The user key was generated with JSch.
 */
@Testcontainers
public class Mldsa44Ed25519IT {

  private static final int TIMEOUT = 5000;
  private static final String BASE = "docker/mldsa44";
  private static final String ALGORITHM = "ssh-mldsa44-ed25519";

  private static final GenericContainer<?> sshdContainer = new GenericContainer<>(
      new ImageFromDockerfile().withFileFromClasspath("Dockerfile", BASE + "/Dockerfile")
          .withFileFromClasspath("ssh_host_mldsa44_ed25519_key",
              BASE + "/ssh_host_mldsa44_ed25519_key")
          .withFileFromClasspath("ssh_host_mldsa44_ed25519_key.pub",
              BASE + "/ssh_host_mldsa44_ed25519_key.pub")
          .withFileFromClasspath("authorized_keys", BASE + "/authorized_keys"))
      .withExposedPorts(22).waitingFor(Wait.forListeningPort());

  @Container
  private static final GenericContainer<?> container = sshdContainer;

  /** The server's host key, registered under the address the test connects to. */
  private static HostKey hostKey() throws Exception {
    String[] fields =
        java.nio.file.Files
            .readAllLines(java.nio.file.Paths.get(getResourceFile(Mldsa44Ed25519IT.class,
                BASE + "/ssh_host_mldsa44_ed25519_key.pub")), StandardCharsets.UTF_8)
            .get(0).trim().split("\\s+");
    assertEquals("ssh-mldsa44-ed25519-cert".replace("-cert", ""), fields[0]);
    String hostname = String.format(java.util.Locale.ROOT, "[%s]:%d", sshdContainer.getHost(),
        sshdContainer.getFirstMappedPort());
    return new HostKey(hostname, Base64.getDecoder().decode(fields[1]));
  }

  private static JSch newJSch() throws Exception {
    JSch jsch = new JSch();
    jsch.addIdentity(getResourceFile(Mldsa44Ed25519IT.class, BASE + "/id_mldsa44_ed25519"));
    jsch.getHostKeyRepository().add(hostKey(), null);
    return jsch;
  }

  private static Session newSession(JSch jsch) throws Exception {
    Session session =
        jsch.getSession("root", sshdContainer.getHost(), sshdContainer.getFirstMappedPort());
    session.setConfig("StrictHostKeyChecking", "yes");
    session.setConfig("PreferredAuthentications", "publickey");
    session.setTimeout(TIMEOUT);
    return session;
  }

  @Test
  public void testHostKeyAndUserKeyWithDefaultProposals() throws Exception {
    JSch jsch = newJSch();
    Session session = newSession(jsch);
    session.connect(TIMEOUT);
    assertEquals(ALGORITHM, session.getHostKey().getType());
    assertTrue(session.getServerVersion().startsWith("SSH-2.0-OpenSSH_10."),
        session.getServerVersion());

    ChannelExec channel = (ChannelExec) session.openChannel("exec");
    channel.setCommand("echo mldsa-ok");
    channel.setInputStream(null);
    java.io.InputStream in = channel.getInputStream();
    channel.connect(TIMEOUT);
    byte[] buf = new byte[64];
    int n;
    StringBuilder out = new StringBuilder();
    while (!channel.isClosed() || in.available() > 0) {
      while ((n = in.read(buf)) > 0) {
        out.append(new String(buf, 0, n, StandardCharsets.UTF_8));
      }
      if (!channel.isClosed()) {
        Thread.sleep(20);
      }
    }
    assertEquals("mldsa-ok\n", out.toString().replace("\r", ""));
    assertEquals(0, channel.getExitStatus());
    channel.disconnect();
    session.disconnect();
  }
}
