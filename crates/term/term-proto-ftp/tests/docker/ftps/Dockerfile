# The tests/docker/ftp vsftpd plus a self-signed certificate. Explicit FTPS (AUTH TLS) by default;
# run with -oimplicit_ssl=YES for implicit TLS.
# require_ssl_reuse stays at vsftpd's default (YES): data connections must resume the control
# connection's TLS session, which is what real vsftpd servers demand and clients often get wrong.
FROM sumunjang-rs-ftp-vsftpd
RUN apk add --no-cache openssl \
 && openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=127.0.0.1" \
      -keyout /etc/vsftpd/key.pem -out /etc/vsftpd/cert.pem \
 && printf '%s\n' ssl_enable=YES allow_anon_ssl=YES force_local_logins_ssl=YES force_local_data_ssl=YES \
      ssl_tlsv1=NO ssl_sslv2=NO ssl_sslv3=NO rsa_cert_file=/etc/vsftpd/cert.pem rsa_private_key_file=/etc/vsftpd/key.pem \
      >> /etc/vsftpd/vsftpd.conf
