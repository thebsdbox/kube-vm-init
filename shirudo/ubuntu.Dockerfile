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
    && mkdir -p /etc/systemd/system/console-getty.service.d \
    && printf '[Service]\nTTYPath=/dev/hvc0\nExecStart=\nExecStart=-/sbin/agetty -o "-p -- \\\\u" --noclear --keep-baud hvc0 115200,38400,9600 $TERM\n' \
        > /etc/systemd/system/console-getty.service.d/hvc0.conf \
    && rm -rf /var/lib/apt/lists/*
# systemd takes its container path here (/.dockerenv from the image export), so
# console-getty runs the login and there is no udev to create dev-hvc0.device
# for serial-getty@hvc0. Point console-getty at hvc0 so the login shell has the
# real console as its tty and sudo can tie its pty to it. Keep /.dockerenv.
CMD ["/lib/systemd/systemd"]
