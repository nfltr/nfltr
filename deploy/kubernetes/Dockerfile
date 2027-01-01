# ghcr.io/nfltr/nfltr: the released nfltr binary and nothing else of ours.
# The base holds no shell and no package manager. nfltr needs one file of it:
# /etc/ssl/certs/ca-certificates.crt, to check nfltr.xyz's certificate.
# Build context: a directory with the release's nfltr-linux-amd64 and
# nfltr-linux-arm64.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
ARG TARGETARCH
COPY --chmod=0755 nfltr-linux-${TARGETARCH} /usr/local/bin/nfltr
# nfltr's directory is $HOME/.config/nfltr: mount a volume at /data.
ENV HOME=/data
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/nfltr"]
