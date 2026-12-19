# OpenSSH for the option tests: the stock image ships AllowTcpForwarding no. The image's init copies
# /etc/ssh/sshd_config to /config/sshd on first start, so the edits reach every container.
# PerSourcePenalties would lock the tests out after the deliberate wrong logins, and DEBUG1 makes
# sshd log keepalive requests and the negotiated compression.
FROM lscr.io/linuxserver/openssh-server:latest
RUN sed -i -e 's/^AllowTcpForwarding no/AllowTcpForwarding yes/' \
           -e 's/^#AllowAgentForwarding yes/AllowAgentForwarding yes/' /etc/ssh/sshd_config \
 && printf 'PerSourcePenalties no\nLogLevel DEBUG1\n' >> /etc/ssh/sshd_config \
 && grep -q '^AllowTcpForwarding yes' /etc/ssh/sshd_config \
 && grep -q '^AllowAgentForwarding yes' /etc/ssh/sshd_config
