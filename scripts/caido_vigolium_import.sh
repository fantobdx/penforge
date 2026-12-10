#!/bin/sh
# Importe l'historique Caido d'un domaine dans caido-vigolium/<domaine>.sqlite,
# lu ensuite par le step vigolium_caido du conteneur pentest.
# Le bridge du plugin caido-vigolium n'accepte que la loopback : ce script tourne sur l'hôte.
# Usage : scripts/caido_vigolium_import.sh <domaine>
set -eu

if [ $# -ne 1 ]; then
    echo "usage: $0 <domaine>" >&2
    exit 2
fi
domain=$1
dir=$(dirname "$0")/../caido-vigolium
mkdir -p "$dir"

for pattern in "$domain" "*.$domain"; do
    vigolium import --burp-bridge-url http://127.0.0.1:9009 \
        --host "$pattern" --db "$dir/$domain.sqlite" --yes
done
