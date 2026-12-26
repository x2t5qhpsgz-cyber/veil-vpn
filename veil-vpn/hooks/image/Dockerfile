FROM alpine:3.23.8@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2

RUN apk add --no-cache \
    conntrack-tools \
    curl \
    iproute2 \
    libqrencode-tools \
    lyrebird \
    nftables \
    python3 \
    tor \
    wireguard-go \
    wireguard-tools-wg \
 && command -v lyrebird tor nft qrencode conntrack wg wireguard-go >/dev/null

COPY app /app
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "/app/server.py"]
