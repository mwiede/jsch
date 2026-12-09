FROM alpine:edge
RUN apk add --no-cache openssh-server && \
    mkdir -p /run/sshd /root/.ssh /etc/ssh/sshd_config.d && \
    chmod 700 /root/.ssh
# The server has only the ML-DSA-44 + Ed25519 host key and offers only this type.
COPY ssh_host_mldsa44_ed25519_key /etc/ssh/
COPY ssh_host_mldsa44_ed25519_key.pub /etc/ssh/
COPY authorized_keys /root/.ssh/
RUN chmod 600 /etc/ssh/ssh_host_mldsa44_ed25519_key /root/.ssh/authorized_keys && \
    printf 'HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key\nHostKeyAlgorithms ssh-mldsa44-ed25519\nPermitRootLogin yes\nPasswordAuthentication no\nPubkeyAuthentication yes\nPubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n' > /etc/ssh/sshd_config.d/00-mldsa.conf
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
