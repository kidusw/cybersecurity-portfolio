"""Writes banner fixtures for netrecon/internal/service tests. Run once; the
outputs are committed. From netrecon/: python testdata/gen_banners.py testdata/banners"""
import os, struct, sys

out = sys.argv[1]
os.makedirs(out, exist_ok=True)

def w(name, data):
    if isinstance(data, str):
        data = data.encode()
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)

def mysql_packet(payload, seq=0):
    return struct.pack("<I", len(payload))[:3] + bytes([seq]) + payload

def handshake(version):
    p = b"\x0a" + version.encode() + b"\x00"
    p += struct.pack("<I", 42)            # thread id
    p += b"Abc@1;x{"                      # auth data part 1 (8 bytes)
    p += b"\x00"                          # filler
    p += struct.pack("<H", 0xffff)        # capability flags (lower)
    p += b"\xff"                          # charset
    p += struct.pack("<H", 0x0002)        # status
    p += struct.pack("<H", 0xdfff)        # capability flags (upper)
    p += b"\x15"                          # auth data length
    p += b"\x00" * 10                     # reserved
    p += b"Q7#k9.ZpL2m!\x00"              # auth data part 2 (13 bytes)
    p += b"caching_sha2_password\x00"
    return mysql_packet(p)

w("ssh_openssh.txt", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n")
w("ssh_dropbear.txt", "SSH-2.0-dropbear_2022.83\r\n")
w("ssh_escape.txt", b"SSH-2.0-Evil\x1b]0;pwned\x07_1.0\r\n")
w("ftp_vsftpd.txt", "220 (vsFTPd 3.0.5)\r\n")
w("ftp_proftpd.txt", "220 ProFTPD 1.3.8 Server (Debian) [::ffff:172.28.0.13]\r\n")
w("ftp_filezilla.txt", "220-FileZilla Server 1.8.2\r\n220 Please visit https://filezilla-project.org/\r\n")
w("ftp_bare.txt", "220 Service ready for new user.\r\n")
w("smtp_postfix.txt", "220 mail.lab.test ESMTP Postfix (Debian/GNU)\r\n")
w("smtp_exim.txt", "220 mx.lab.test ESMTP Exim 4.97 Mon, 07 Dec 2026 10:00:00 +0000\r\n")
w("smtp_unknown.txt", "220 relay.lab.test ESMTP ready\r\n")
w("http_nginx.txt",
  "HTTP/1.1 200 OK\r\nServer: nginx/1.27.3\r\nDate: Mon, 07 Dec 2026 10:00:00 GMT\r\n"
  "Content-Type: text/html\r\nContent-Length: 615\r\nConnection: close\r\n\r\n")
w("http_apache.txt",
  "HTTP/1.1 200 OK\r\nDate: Mon, 07 Dec 2026 10:00:00 GMT\r\nServer: Apache/2.4.62 (Debian)\r\n"
  "Content-Type: text/html; charset=UTF-8\r\nConnection: close\r\n\r\n")
w("http_noserver.txt", "HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n")
w("redis_pong.txt", "+PONG\r\n")
w("redis_noauth.txt", "-NOAUTH Authentication required.\r\n")
w("redis_denied.txt", "-DENIED Redis is running in protected mode because protected mode is enabled and no password is set for the default user.\r\n")
w("mysql_8.bin", handshake("8.4.3"))
w("mariadb_10.bin", handshake("5.5.5-10.11.6-MariaDB-0+deb12u1"))
w("mysql_host_blocked.bin",
  mysql_packet(b"\xff" + struct.pack("<H", 1130) + b"Host '172.28.0.1' is not allowed to connect to this MySQL server"))
w("unknown_escape.bin", b"\x1b[31mhello\x07 world\x00\xff\r\n")
w("tls_alert.bin", bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]))  # protocol_version alert
