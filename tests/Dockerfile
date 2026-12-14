# Suricata 8.0.8, pinned by the digest of the multi-arch manifest list (tag 8.0.8).
# Override to compare engines: docker build --build-arg SURICATA_IMAGE=jasonish/suricata:7.0 .
ARG SURICATA_IMAGE=jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3
FROM ${SURICATA_IMAGE}

USER root

RUN dnf install -y python3 python3-pip python3-pyyaml && \
    dnf clean all && \
    pip3 install scapy==2.8.0

WORKDIR /validator

COPY craft_pcap.py eve.py suricata_config.py validate.py benign_check.py ./

ENTRYPOINT ["python3", "validate.py"]
