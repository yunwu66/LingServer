FROM ubuntu:26.04
LABEL org.opencontainers.image.source="https://github.com/yunwu66/LingServer"
LABEL org.opencontainers.image.description="LingServer v3 isolated compatibility probe"
RUN apt-get update && apt-get install -y --no-install-recommends python3 tini xvfb xauth openbox dbus-x11 x11-utils && rm -rf /var/lib/apt/lists/* && groupadd -g 10001 ling && useradd -m -u 10001 -g ling ling && mkdir -p /data /app && chown ling:ling /data /app
COPY probe.py /app/probe.py
USER ling
ENV PORT=8765
EXPOSE 8765
ENTRYPOINT ["/usr/bin/tini","--"]
CMD ["python3","/app/probe.py"]
