# vsftpd allows SITE CHMOD for local users, which the file browser's permission editing needs.
# Passive ports are published 1:1 by the tests and advertised as 127.0.0.1.
# vsftpd refuses to chroot anonymous users into a writable root, so anonymous writes go to /pub.
FROM alpine:3.20
RUN apk add --no-cache vsftpd \
 && (id ftp >/dev/null 2>&1 || adduser -D -h /var/ftp -s /sbin/nologin ftp) \
 && mkdir -p /var/ftp/pub /var/empty \
 && chown root:root /var/ftp && chmod 755 /var/ftp \
 && chown ftp:ftp /var/ftp/pub \
 && adduser -D -s /bin/sh tester \
 && echo "tester:pw123" | chpasswd
COPY vsftpd.conf /etc/vsftpd/vsftpd.conf
# CRLF checkouts would otherwise leave a \r on every value.
RUN sed -i 's/\r$//' /etc/vsftpd/vsftpd.conf
EXPOSE 2121 30000-30009
CMD ["vsftpd", "/etc/vsftpd/vsftpd.conf"]
