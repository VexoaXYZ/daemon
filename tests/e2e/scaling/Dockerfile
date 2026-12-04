FROM docker:28.5.2-cli AS docker_cli
FROM ubuntu:24.04
RUN apt-get update -q \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends \
      ca-certificates nginx curl git iproute2 jq procps python3 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=docker_cli /usr/local/bin/docker /usr/local/bin/docker
COPY --from=docker_cli /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins
COPY systemctl /opt/scaling-bin/systemctl
ENV PATH="/opt/scaling-bin:${PATH}"
