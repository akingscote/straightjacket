FROM ubuntu:24.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       bash ca-certificates curl wget netcat-openbsd dnsutils iproute2 openssl \
    && apt-get clean \
    && useradd --uid 10000 --create-home --shell /bin/bash tester
USER 10000:10000
WORKDIR /tmp
CMD ["sleep", "infinity"]
