FROM ubuntu:26.04
LABEL org.opencontainers.image.source="https://github.com/yunwu66/LingServer"
LABEL org.opencontainers.image.description="LingServer v3 Ubuntu 26.04 Xfce desktop foundation"
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-venv procps tini xvfb xauth x11-utils xdotool dbus-x11 xfce4 xfce4-goodies xfce4-terminal thunar mousepad fonts-dejavu fonts-noto-cjk ca-certificates curl git && rm -rf /var/lib/apt/lists/* && groupadd -g 10001 ling && useradd -m -u 10001 -g ling ling && mkdir -p /data /app && chown ling:ling /data /app
RUN install -d -o root -g root -m 1777 /tmp/.X11-unix
COPY desktop.py /app/desktop.py
USER ling
ENV PORT=8765 DISPLAY=:10 HOME=/home/ling
EXPOSE 8765
ENTRYPOINT ["/usr/bin/tini","-s","-g","--"]
CMD ["python3","/app/desktop.py"]
