# syntax=docker/dockerfile:1

# ============================================================================
# Image worker (archlinux) : paru/AUR, uv et clones git dans un seul stage.
# Une seule image, sans copie de rootfs entre stages.
# ============================================================================
FROM archlinux:latest

LABEL maintainer=Fantomas

COPY --from=ghcr.io/astral-sh/uv:0.13.10 /uv /uvx /usr/local/bin/

# lxml 5.x et pycurl ne compilent pas sur Python 3.14 + GCC 14 sans ce flag
ENV CFLAGS="-Wno-incompatible-pointer-types"
ENV UV_LINK_MODE=copy
ENV VIRTUAL_ENV=/venv
ENV PATH="/venv/bin:$PATH"
ENV PYTHONUNBUFFERED=1
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/playwright
# Metasploit (paquet AUR ~2 Go) : 0 pour une image sans Metasploit
ARG WITH_METASPLOIT=1
ARG PENTEST_UID=1000
ARG PENTEST_GID=1000
ARG HTTPX_VERSION=1.12.0
ARG VIGOLIUM_VERSION=0.5.8

# Outillage découpé en plusieurs RUN par étape : chaque couche est mise en cache, donc un échec
# réseau ne refait que l'étape en cours.
# Bootstrap : paru-bin (makepkg interdit en root → user aurbuild permanent)
# P1 : tous les packages via paru (dépôts officiels + AUR en un seul appel)
# netexec-git (AUR, source, pas de paquet -bin) : compile Rust + Python, build plus long que les
# autres paquets AUR ci-dessous (déjà en -bin). crackmapexec (prédécesseur) n'est plus maintenu,
# netexec (binaire `nxc`) est son successeur officiel.
# -git plutôt que le paquet stable "netexec" : la release 1.5.1 (et son PKGBUILD AUR) déclare sa
# dépendance certipy-ad comme un lien git vers son propre fork Pennyw0rth/Certipy, qui s'est depuis
# renommé certipy-nxc dans ses propres métadonnées — pip rejette alors l'installation (nom
# incohérent). Corrigé en amont sur la branche main de NetExec (commit 0602ef4, 14/10/2026 :
# migration vers certipy-nxc publié sur PyPI), mais pas encore dans une release taguée au moment
# de cet ajout : -git suit main et récupère donc le correctif. Contrepartie : moins reproductible
# qu'un tag figé, à repasser sur "netexec" (stable) dès qu'une release taguée inclut ce correctif.
# WhatWeb + gems + nikto + joomscan (opérations root → chemins fixes, non packagés)
# httpx et vigolium : binaires officiels des releases (pas de compilation Go)
# Environnement Python virtuel, pycurl, dépendances stables
# theHarvester (requirements/base.txt supprimé → package flit installable)
# metagoofil (script direct, pas de package installable)
# a2sv (clone + patch Python 2→3), XSSZypheron (commit fixé), CeWL (gems)
# Packages principaux, nuclei-templates, puis le binaire Go httpx écrase le script Python
# httpx présent dans /venv/bin
#RUN --mount=type=cache,target=/var/cache/pacman/pkg,sharing=locked \
 #   --mount=type=cache,target=/root/.cache/uv \
    #grep -q 'DisableSandbox' /etc/pacman.conf || sed -i '/^\[options\]/a DisableSandbox' /etc/pacman.conf && \
RUN grep -qE '^#?ParallelDownloads' /etc/pacman.conf \
    && sed -i -E 's/^#?ParallelDownloads.*/ParallelDownloads = 10/' /etc/pacman.conf \
    || sed -i '/^\[options\]/a ParallelDownloads = 10' /etc/pacman.conf && \
    echo "OPTIONS=(!debug !strip)" >> /etc/makepkg.conf && \
    pacman -Syu --noconfirm --needed base-devel git curl && \
    useradd -r -m aurbuild && \
    echo 'aurbuild ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers && \
    su - aurbuild -c 'git clone https://aur.archlinux.org/paru-bin.git ~/paru-bin && cd ~/paru-bin && makepkg -si --noconfirm' && \
    rm -rf /home/aurbuild/paru-bin

# Clé PGP de python-dsinternals (dépendance de netexec-git) : absente des serveurs de clés,
# publiée par l'auteur sur GitHub. Import dans le trousseau d'aurbuild avec contrôle d'empreinte.
RUN su - aurbuild -c 'curl -fsSL https://github.com/p0dalirius.gpg | gpg --batch --import && gpg --with-colons --list-keys | grep -q "^fpr:::::::::1E9ED6000B97C180E3054AAA486041AD6E31728F:"'

# Clonage séquentiel des 42 dépôts AUR (dépendances transitives incluses) dans le cache de paru.
# aur-fetch (utilisé par paru) ouvre jusqu'à 20 connexions simultanées et annule tout le lot au
# premier échec TLS : c'est ce qui faisait échouer le build. Un dépôt pré-cloné a un .SRCINFO à
# jour, paru ne le re-télécharge donc pas. maigret est fourni par PyPI (extra worker), pas par AUR.
# Liste à recalculer si une dépendance AUR change.
RUN su - aurbuild -c 'mkdir -p ~/.cache/paru/clone && cd ~/.cache/paru/clone && \
    for p in ffuf nuclei-bin katana-bin trufflehog-bin phoneinfoga-bin subfinder-bin wafw00f whatweb joomscan \
      sherlock-git holehe-git netexec-git python-torrequest python-aardwolf python-asyauth python-asysocks \
      python-bloodhound-ce-git python-certihound python-certipy-nxc python-dploot python-dsinternals \
      python-libnmap python-lsassy python-masky python-minikerberos python-msldap python-neo4j python-pylnk3 \
      python-pynfsclient-pennyw0rth-git python-pypsrp python-pypykatz python-terminaltables3 python-unicrypto \
      python-asn1tools python-arc4 python-winacl python-ldap3-ad-auth python-questionary python-aiowinreg \
      python-aiosmb python-aesedb python-bitstruct; do git clone --no-progress -- https://aur.archlinux.org/$p.git $p || exit 1; done' && \
    su - aurbuild -c 'paru -S --noconfirm --skipreview --noprovides --needed --mflags "--nocheck" \
      python curl openssl ca-certificates traceroute whois unzip \
      postgresql-libs libssh libpcap libxslt \
      python-lxml python-legacy-cgi python-defusedxml \
      perl-libwww perl-lwp-protocol-https perl-json perl-xml-writer \
      ruby ruby-bundler \
      tor proxychains-ng \
      gitleaks nmap hydra sqlmap exploitdb python-netaddr python-psycopg2 \
      perl-image-exiftool \
      nss nspr alsa-lib at-spi2-core libxcomposite libxdamage \
      libxfixes libxrandr libdrm mesa pango cairo libxkbcommon \
      ffuf sslscan nuclei-bin katana-bin trufflehog-bin phoneinfoga-bin subfinder-bin \
      wafw00f whatweb wpscan joomscan sherlock-git holehe-git \
      nodejs npm \
      netexec-git trivy' && \
    rm -rf /var/cache/pacman/pkg/* /home/aurbuild/.cache/paru

RUN npm install -g @anthropic-ai/claude-code && \
    node "$(npm root -g)/@anthropic-ai/claude-code/install.cjs"

RUN if [ "$WITH_METASPLOIT" = "1" ]; then \
      su - aurbuild -c 'paru -S --noconfirm --skipreview --noprovides --needed --mflags "--nocheck" metasploit'; \
    fi && \
    rm -rf /home/aurbuild/.cache/paru && \
    rm -rf /var/cache/pacman/pkg/* /var/lib/pacman/sync/*

RUN git clone --depth 1 https://github.com/sullo/nikto /opt/nikto && \
    rm -rf /opt/nikto/.git && \
    chmod +x /opt/nikto/program/nikto.pl && \
    ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto && \
    curl -fsSL -o /tmp/httpx.zip "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_amd64.zip" && \
    unzip -q /tmp/httpx.zip httpx -d /usr/local/bin && \
    chmod +x /usr/local/bin/httpx && \
    rm /tmp/httpx.zip && \
    curl -sL "https://github.com/sundowndev/phoneinfoga/releases/download/v2.11.0/phoneinfoga_Linux_x86_64.tar.gz" \
      | tar -xz -C /usr/local/bin phoneinfoga && \
    chmod +x /usr/local/bin/phoneinfoga && \
    curl -fsSL "https://github.com/vigolium/vigolium/releases/download/v${VIGOLIUM_VERSION}/vigolium_${VIGOLIUM_VERSION}_linux_amd64.tar.gz" \
      | tar -xz -C /usr/local/bin vigolium && \
    chmod +x /usr/local/bin/vigolium

RUN uv venv /venv && \
    uv pip install -p /venv pycurl && \
    uv pip install -p /venv \
      mechanize psycopg2-binary "celery[redis]==5.7.0" pysaucenao \
      dirsearch

RUN git clone --depth 1 https://github.com/laramies/theHarvester.git /src/theHarvester && \
    uv pip install -p /venv /src/theHarvester && \
    rm -rf /src/theHarvester && \
    git clone --depth 1 https://github.com/opsdisk/metagoofil.git /src/metagoofil && \
    { [ -f /src/metagoofil/requirements.txt ] && uv pip install -p /venv -r /src/metagoofil/requirements.txt || true; } && \
    chmod +x /src/metagoofil/metagoofil.py && \
    ln -sf /src/metagoofil/metagoofil.py /usr/local/bin/metagoofil && \
    rm -rf /src/metagoofil/.git && \
    git clone --depth 1 https://github.com/hahwul/a2sv.git /src/a2sv && \
    find /src/a2sv -name '*.py' -exec sh -c 'for f; do expand -t 8 "$f" > "$f.tmp" && mv "$f.tmp" "$f"; done' sh {} + && \
    find /src/a2sv -name '*.py' -exec sed -i 's/^\( *\)print \(.*\)$/\1print(\2)/;s/iteritems()/items()/g;s/urllib2/urllib.request/g;s/from urlparse import/from urllib.parse import/;s/^import Queue$/import queue as Queue/;s/xrange(/range(/g;s/\.encode(.hex.)/.hex()/g;s/ord(recv\[0\])/recv[0]/g;s/ord(strLastMessage\[-7\])/strLastMessage[-7]/g;s/\.communicate()\[0\]/.communicate()[0].decode(errors="replace")/g' {} + && \
    rm -rf /src/a2sv/.git && \
    git clone --filter=blob:none https://github.com/CyberPrince-hub/XSSZypheron.git /src/XSSZypheron && \
    git -C /src/XSSZypheron checkout ba4fec89cf9aa133eccb0bf08f0c241e23eb9e5a && \
    uv pip install -p /venv -r /src/XSSZypheron/requirements.txt && \
    rm -rf /src/XSSZypheron/.git

RUN git clone --depth 1 https://github.com/digininja/CeWL.git /src/CeWL && \
    cd /src/CeWL && bundle install && \
    chmod +x /src/CeWL/cewl.rb && \
    ln -sf /src/CeWL/cewl.rb /usr/local/bin/cewl && \
    rm -rf /src/CeWL/.git

RUN uv pip install -p /venv \
      "setuptools==84.2.1" droopescan "cement<3" wapiti3 defusedxml defusedcsv requests requests-ntlm requests-toolbelt \
      "sslyze>=6" "cryptography" "zombie-imp" stamina git-dumper PicImageSearch pillow aiohttp \
      "playwright==1.65.2" playwright-stealth ddddocr chardet legacy-cgi "mcp<2"

RUN nuclei -update-templates -update-template-dir /opt/nuclei-templates && \
    chmod -R a+rX /opt/nuclei-templates && \
    cp /usr/local/bin/httpx /venv/bin/httpx

# Dépendances penforge avant le code source
# → tout changement dans src/ n'invalide pas le layer uv pip install
COPY --chown=${PENTEST_UID}:${PENTEST_GID} pyproject.toml /src/penforge/
RUN mkdir -p /src/penforge/src/penforge && \
    touch /src/penforge/src/penforge/__init__.py && \
    uv pip install --no-cache -p /venv -e "/src/penforge[worker]" && \
    rm -rf /var/cache/pacman/pkg/*
COPY --chown=${PENTEST_UID}:${PENTEST_GID} src/ /src/penforge/src/

# playwright chromium : pré-téléchargé hors build (uv run --with playwright python -m playwright install chromium,
# PLAYWRIGHT_BROWSERS_PATH=./playwright-browsers), pour éviter le téléchargement à chaque build
COPY --chown=${PENTEST_UID}:${PENTEST_GID} playwright-browsers/ /opt/playwright/

# aurbuild (utilisé par paru) n'a plus besoin de sudo sans mot de passe
RUN sed -i '/aurbuild ALL=(ALL) NOPASSWD: ALL/d' /etc/sudoers && \
    userdel -r aurbuild

RUN { \
      printf 'round_robin\nchain_len = 1\ntcp_read_time_out 15000\ntcp_connect_time_out 8000\n[ProxyList]\n'; \
      for port in 9050 9051 9052; do echo "socks5 127.0.0.1 $port"; done; \
    } > /etc/proxychains.conf

RUN groupadd -g ${PENTEST_GID} pentest && \
    useradd -u ${PENTEST_UID} -g ${PENTEST_GID} -M -s /usr/sbin/nologin pentest && \
    mkdir -p /reports /osint && \
    chown pentest:pentest /reports /osint

COPY --chown=pentest:pentest a2sv-overrides/ /src/a2sv/module/

COPY --chown=pentest:pentest scripts/ioc_extract.py scripts/scanvulns.py scripts/check_tools.py /src/

COPY scripts/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

CMD ["/entrypoint.sh"]
