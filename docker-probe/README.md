# LingServer v3 platform probe

This is NOT the production service or a migration image. It tests the Altare Docker App's TCP/HTTPS ingress, writable /data, unprivileged Linux process and Xvfb. It includes no production source, credentials, OAuth state or user data. The HTTP endpoint exposes only boolean checks and architecture. No remote shell or desktop is exposed.

Build context: docker-probe. Intended registry tag: ghcr.io/yunwu66/lingserver:v3-probe (linux/amd64). Port 8765; data folder /data; leave start command blank; automatic updates off. Confirm registry visibility is private and use a read-only packages credential if required. Do not replace ai1 with this probe.
