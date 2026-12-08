# The runner image of `cargo xtask act`: what the workflows expect of a Linux runner
# (ubuntu-latest, ubuntu-24.04-arm), and no more. Ubuntu 24.04 for glibc 2.39 (the prebuilt
# tools taiki-e/install-action fetches need it), Node 24 for the JavaScript actions, Python
# 3.12 (Ubuntu's), and rustup with its proxies also on the default PATH; the toolchain itself
# comes from rust-toolchain.toml.
FROM ubuntu:24.04
ARG TARGETARCH
RUN apt-get update \
 && apt-get install -y --no-install-recommends sudo git ca-certificates curl build-essential xz-utils zstd \
      python3 python3-venv pipx \
 && rm -rf /var/lib/apt/lists/*
# Node's own build, so act/manylinux.Dockerfile can copy its `node`; checked against
# nodejs.org's SHASUMS256.txt.
RUN case "$TARGETARCH" in \
      arm64) arch=arm64 sum=6b0863fb9f627bf4a6c5948dce1de4398174a2e05dbe717503d828e211ca01f0 ;; \
      *) arch=x64 sum=60e3b0a8500819514aca603487c254298cd776de0698d3cd08f11dba5b8289a8 ;; \
    esac \
 && curl -sSfL -o /tmp/node.tar.xz "https://nodejs.org/dist/v24.11.1/node-v24.11.1-linux-$arch.tar.xz" \
 && echo "$sum  /tmp/node.tar.xz" | sha256sum -c - \
 && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
 && rm /tmp/node.tar.xz
ENV RUSTUP_HOME=/root/.rustup CARGO_HOME=/root/.cargo PATH=/root/.cargo/bin:/root/.local/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
RUN curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain none \
 && ln -sf /root/.cargo/bin/* /usr/local/bin/
ENV CARGO_TERM_COLOR=always
