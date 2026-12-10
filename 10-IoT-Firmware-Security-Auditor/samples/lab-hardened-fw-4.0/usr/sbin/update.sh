#!/bin/sh
curl -fsS https://updates.lab.example/fw.bin -o /tmp/fw.bin
openssl dgst -sha256 -verify /etc/vendor.pub -signature /tmp/fw.sig /tmp/fw.bin && flash /tmp/fw.bin
