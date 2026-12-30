FROM golang:1.23.12-bookworm

WORKDIR /workspace

ENV GOFLAGS=-mod=mod \
    GOPROXY=off \
    CGO_ENABLED=0

COPY go.mod ./
COPY environment ./environment

RUN go build ./environment/... \
 && go vet ./environment/...

CMD ["go", "vet", "./environment/..."]
