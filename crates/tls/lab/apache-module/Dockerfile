# lab only: Apache + the observer module prototype + a datagram receiver
FROM apa-u24-event
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends apache2-dev gcc libc6-dev python3 >/dev/null && rm -rf /var/lib/apt/lists/*
COPY mod_tyrosec_observe.c recv.py /src/
RUN cd /src && apxs -c mod_tyrosec_observe.c 2>&1 | tail -3 && cp .libs/mod_tyrosec_observe.so /usr/lib/apache2/modules/ && \
    echo 'LoadModule tyrosec_observe_module /usr/lib/apache2/modules/mod_tyrosec_observe.so' > /etc/apache2/mods-available/tyrosec_observe.load
CMD ["sh","-c","mkdir -p /run/tyrosec /var/run/apache2 /var/lock/apache2 /var/log/apache2 && (python3 /src/recv.py &) && sleep 1 && [ -n \"$OBS\" ] && a2enmod tyrosec_observe >/dev/null; . /etc/apache2/envvars && exec apache2 -D FOREGROUND"]
