# A "machine" for the scaling end-to-end test: the deploy test's Debian box
# with Caddy from Debian's own packages, and Python for the load. There's
# no systemd in here: systemctl is a stand-in that runs Caddy the way its
# unit does, so the daemon's own reloads (`caddy reload`) are the real ones.
FROM debian:bookworm
RUN apt-get update -q \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      ca-certificates curl git socat jq procps iproute2 iptables kmod caddy python3 iputils-ping \
 && rm -rf /var/lib/apt/lists/*
COPY systemctl /usr/local/bin/systemctl
COPY load.py /usr/local/bin/load.py
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
