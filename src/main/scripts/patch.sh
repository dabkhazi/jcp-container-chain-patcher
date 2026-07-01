#!/bin/bash
if [ -z "$1" ]; then
    echo "Использование: ./patch.sh <alias> <password> <user_cert> <ca_cert1> [ca_cert2...]"
    exit 1
fi
java -cp "lib/*" io.github.dabkhazi.jcp.ContainerChainPatcher "$@"