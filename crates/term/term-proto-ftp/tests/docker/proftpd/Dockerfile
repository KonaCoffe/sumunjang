# ProFTPD answers MLSD with UNIX.mode facts, which vsftpd does not implement, and keeps setuid and
# setgid bits on SITE CHMOD, which vsftpd masks away. The passive range is set at start from $LO and
# $HI so tests can publish it 1:1.
FROM alpine:3.20
RUN apk add --no-cache proftpd \
 && adduser -D -s /bin/sh tester \
 && echo "tester:pw123" | chpasswd \
 && mkdir -p /run/proftpd \
 && printf '%s\n' \
      'ServerType standalone' 'DefaultServer on' 'Port 2121' 'User nobody' 'Group nogroup' \
      'UseIPv6 off' 'DefaultRoot ~' 'RequireValidShell off' 'Umask 022' 'AllowOverwrite on' \
      'PassivePorts 41030 41039' 'MasqueradeAddress 127.0.0.1' 'UseReverseDNS off' \
      '<Limit SITE_CHMOD>' 'AllowAll' '</Limit>' \
      > /etc/proftpd/proftpd.conf
EXPOSE 2121
CMD sed -i "s/^PassivePorts .*/PassivePorts $LO $HI/" /etc/proftpd/proftpd.conf \
 && exec proftpd --nodaemon -c /etc/proftpd/proftpd.conf
