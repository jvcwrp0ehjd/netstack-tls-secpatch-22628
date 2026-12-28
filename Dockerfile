FROM golang:1.23-bookworm

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-pip git ca-certificates \
 && pip3 install --break-system-packages pytest==8.3.4 ruff==0.8.4 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY . /workspace

ENV GOFLAGS=-mod=mod \
    GOPROXY=off \
    CGO_ENABLED=1

RUN cd environment && go vet ./... \
 && cd ../tests && go vet ./...

CMD ["bash", "audit/verify_all.sh"]
