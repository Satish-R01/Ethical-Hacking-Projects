"""Builds samples/: three fake extracted firmware trees (plain text files only, no binaries, no real keys)."""
import hashlib
import os
import shutil


def h(pw):
    return "$lab$" + hashlib.sha256(pw.encode()).hexdigest()


def w(root, rel, text):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(text.lstrip("\n"))


shutil.rmtree("samples", ignore_errors=True)

# 1) cheap router: everything wrong
R = "samples/lab-router-fw-1.0"
w(R, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000::/home/admin:/bin/sh\n")
w(R, "etc/shadow", "root:%s:19000:0:99999:7:::\nadmin:%s:19000:0:99999:7:::\nsupport::19000:0:99999:7:::\n" % (h("root"), h("admin")))
w(R, "etc/inittab", "::sysinit:/etc/init.d/rcS\nttyS0::respawn:/bin/sh\n")
w(R, "etc/init.d/rcS", "#!/bin/sh\n/usr/sbin/telnetd -l /bin/login &\n/usr/sbin/upnpd &\nlighttpd -f /etc/lighttpd.conf\n")
w(R, "etc/versions.txt", "busybox 1.24.1\nopenssl 1.0.2k\ndnsmasq 2.78\nlighttpd 1.4.45\nlinux 3.10.14\n")
w(R, "etc/lighttpd.conf", "server.port = 80\nssl.protocols = SSLv3 TLSv1.0\n")
w(R, "etc/wifi.conf", "ssid=LabRouter\nwpa_passphrase=lab-demo-psk-001\n")
w(R, "etc/cloud.conf", "api_key=LABFAKEKEY1234567890abcd\n")
w(R, "etc/ssl/server.pem", "-----BEGIN RSA PRIVATE KEY-----\nLAB-FAKE-NOT-A-REAL-KEY\n-----END RSA PRIVATE KEY-----\n")
w(R, "www/cgi-bin/ping.sh", '#!/bin/sh\nIP=$(echo "$QUERY_STRING" | sed "s/ip=//")\nping -c 1 $IP\n')
w(R, "usr/sbin/update.sh", "#!/bin/sh\nwget --no-check-certificate http://updates.lab.example/fw.bin -O /tmp/fw.bin\nflash /tmp/fw.bin\n")
w(R, "perms.txt", "-rwxr-xr-x 1 root root /bin/busybox\n-rwsr-xr-x 1 root root /usr/bin/passwd\n-rwsr-xr-x 1 root root /usr/sbin/debugtool\n-rw-rw-rw- 1 root root /etc/passwd\n-rwxrwxrwx 1 root root /usr/sbin/update.sh\n")

# 2) IP camera: medium problems
C = "samples/lab-camera-fw-2.3"
w(C, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\nviewer:x:1001:1001::/home/viewer:/bin/sh\n")
w(C, "etc/shadow", "root:%s:19000:0:99999:7:::\nviewer:%s:19000:0:99999:7:::\n" % (h("N0t-A-Weak-One-9x"), h("camera")))
w(C, "etc/inittab", "::sysinit:/etc/init.d/rcS\nttyS0::askfirst:/bin/login\n")
w(C, "etc/init.d/rcS", "#!/bin/sh\n# telnetd disabled in this build\nftpd -w /srv &\n/usr/sbin/rtspd &\n")
w(C, "etc/versions.txt", "busybox 1.31.1\nopenssl 1.1.1k\nlinux 4.14.2\n")
w(C, "etc/stream.cfg", "ssl_protocols = TLSv1.2 TLSv1.3\nport=554\n")
w(C, "usr/sbin/update.sh", "#!/bin/sh\ncurl -s https://updates.lab.example/cam.bin -o /tmp/cam.bin\nsha256sum -c /tmp/cam.sha256 && flash /tmp/cam.bin\n")
w(C, "perms.txt", "-rwxr-xr-x 1 root root /bin/busybox\n-rwxr-xr-x 1 root root /usr/sbin/update.sh\n")

# 3) hardened control
H = "samples/lab-hardened-fw-4.0"
w(H, "etc/passwd", "root:x:0:0:root:/root:/bin/sh\n")
w(H, "etc/shadow", "root:%s:19000:0:99999:7:::\n" % h("Zq!82-unique-per-device"))
w(H, "etc/inittab", "::sysinit:/etc/init.d/rcS\nttyS0::askfirst:/bin/login\n")
w(H, "etc/init.d/rcS", "#!/bin/sh\n/usr/sbin/dropbear -s -w &\nlighttpd -f /etc/lighttpd.conf\n")
w(H, "etc/versions.txt", "busybox 1.36.1\nopenssl 3.0.13\ndnsmasq 2.90\nlighttpd 1.4.71\nlinux 5.15.148\n")
w(H, "etc/lighttpd.conf", "server.port = 443\nssl.protocols = TLSv1.2 TLSv1.3\n")
w(H, "usr/sbin/update.sh", "#!/bin/sh\ncurl -fsS https://updates.lab.example/fw.bin -o /tmp/fw.bin\nopenssl dgst -sha256 -verify /etc/vendor.pub -signature /tmp/fw.sig /tmp/fw.bin && flash /tmp/fw.bin\n")
w(H, "perms.txt", "-rwxr-xr-x 1 root root /bin/busybox\n-rwsr-xr-x 1 root root /usr/bin/passwd\n")
print("samples built")
