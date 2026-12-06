FROM ubuntu:24.04
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
       python3 bash ca-certificates curl wget netcat-openbsd \
    && apt-get clean \
    && useradd --uid 10000 --create-home --shell /bin/bash tester
COPY traffic.py /opt/milestone/traffic.py
USER 10000:10000
WORKDIR /tmp
ENTRYPOINT ["python3", "-u", "/opt/milestone/traffic.py"]
