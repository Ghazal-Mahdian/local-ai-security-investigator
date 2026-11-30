FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl nmap hydra tcpdump openssh-client dnsutils ca-certificates \
 && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
