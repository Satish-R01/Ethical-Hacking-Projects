#!/bin/sh
IP=$(echo "$QUERY_STRING" | sed "s/ip=//")
ping -c 1 $IP
