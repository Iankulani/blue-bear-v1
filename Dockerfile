# ============================================
# BLUE-BEAR-V1 - Alpine Docker Image
# ============================================
FROM alpine:3.19

LABEL maintainer="Security Operations Team" \
      org.opencontainers.image.title="Blue-Bear-V1" \
      org.opencontainers.image.description="Cyber Security Threat Detection & Response Platform" \
      org.opencontainers.image.version="1.0.0"

# ---- System packages ----
# python3, build tools for scapy/paramiko, networking tools,
# libpcap for packet capture, bash for scripts
RUN apk add --no-cache \
        python3 \
        py3-pip \
        python3-dev \
        gcc \
        g++ \
        musl-dev \
        libffi-dev \
        openssl-dev \
        libpcap-dev \
        linux-headers \
        curl \
        wget \
        nmap \
        nmap-scripts \
        netcat-openbsd \
        traceroute \
        whois \
        bind-tools \
        tcpdump \
        iproute2 \
        iputils \
        bash \
        ca-certificates \
        tzdata \
    && update-ca-certificates

# ---- Virtualenv (Alpine's pip is externally-managed) ----
ENV VIRTUAL_ENV=/opt/venv
RUN python3 -m venv $VIRTUAL_ENV
ENV PATH="$VIRTUAL_ENV/bin:$PATH"

# ---- Upgrade pip & install deps ----
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --upgrade pip setuptools wheel \
    && pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

# ---- App ----
WORKDIR /app
COPY blue_bear_v1.py requirements-check.py /app/
COPY install.sh /app/install.sh

# ---- Runtime dirs ----
RUN mkdir -p /app/.blue_bear_v1 /app/blue_bear_reports \
    && chmod +x /app/blue_bear_v1.py /app/install.sh

# ---- Non-root user (packet ops still need NET_RAW at runtime) ----
RUN addgroup -S bluebear && adduser -S bluebear -G bluebear \
    && chown -R bluebear:bluebear /app

# Note: to sniff packets the container still needs --cap-add=NET_RAW NET_ADMIN,
# and it's often simplest to run as root in a lab. We default to non-root,
# but the docker-compose file overrides to root for packet capture.
USER bluebear

# ---- Expose web dashboard ----
EXPOSE 5000

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    BLUE_BEAR_WEB_PORT=5000

# ---- Healthcheck ----
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:5000/ || exit 1

# ---- Entry ----
ENTRYPOINT ["python3", "blue_bear_v1.py"]
CMD ["--web", "--port", "5000"]
