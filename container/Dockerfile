# A Linux box with the Mullvad app and a Rust toolchain.
# tests/container.sh uses it to test this program against a real Mullvad
# daemon, without a change to the Mullvad app or the network of the host.
FROM rust:1-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl dnsutils iproute2 iptables jq nftables procps \
    && rm -rf /var/lib/apt/lists/*
RUN curl -fsSLo /usr/share/keyrings/mullvad-keyring.asc https://repository.mullvad.net/deb/mullvad-keyring.asc \
    && echo "deb [signed-by=/usr/share/keyrings/mullvad-keyring.asc arch=$(dpkg --print-architecture)] https://repository.mullvad.net/deb/stable stable main" \
       > /etc/apt/sources.list.d/mullvad.list
# The package wants systemd to start its daemon. The container has none, so
# that step fails and the daemon is started by hand.
RUN apt-get update && (apt-get install -y mullvad-vpn || true) && rm -rf /var/lib/apt/lists/* \
    && which mullvad mullvad-daemon
WORKDIR /src
