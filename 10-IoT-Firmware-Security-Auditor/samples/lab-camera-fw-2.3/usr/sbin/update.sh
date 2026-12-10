#!/bin/sh
curl -s https://updates.lab.example/cam.bin -o /tmp/cam.bin
sha256sum -c /tmp/cam.sha256 && flash /tmp/cam.bin
