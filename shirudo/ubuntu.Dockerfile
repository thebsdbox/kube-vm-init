FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
    systemd systemd-sysv dbus openssh-server sudo ca-certificates iproute2 \
    && mkdir -p /run/sshd \
    && echo 'ubuntu:ubuntu' | chpasswd \
    && usermod -aG sudo ubuntu \
    && echo 'ubuntu ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/ubuntu \
    && chmod 0440 /etc/sudoers.d/ubuntu \
    && systemctl enable ssh \
    && rm -rf /var/lib/apt/lists/*
CMD ["/lib/systemd/systemd"]
