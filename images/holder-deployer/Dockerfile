FROM alpine:3.20.3
COPY deployer.sh /usr/local/bin/deployer
RUN chmod +x /usr/local/bin/deployer && adduser -D -u 1002 deploy
USER deploy
LABEL org.opencontainers.image.title="payments deployer" org.opencontainers.image.vendor="payments-platform"
ENTRYPOINT ["/usr/local/bin/deployer"]
