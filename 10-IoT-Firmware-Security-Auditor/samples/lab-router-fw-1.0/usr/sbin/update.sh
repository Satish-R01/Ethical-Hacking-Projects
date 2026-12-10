#!/bin/sh
wget --no-check-certificate http://updates.lab.example/fw.bin -O /tmp/fw.bin
flash /tmp/fw.bin
