FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY bootstrap-root.sh /usr/local/bin/bootstrap-root.sh
RUN chmod +x /usr/local/bin/bootstrap-root.sh

ENTRYPOINT ["/usr/local/bin/bootstrap-root.sh"]
