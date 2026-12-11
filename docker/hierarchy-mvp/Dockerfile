# Copyright 2026 Defense Unicorns, Inc.
# SPDX-License-Identifier: Apache-2.0

ARG ASTER_HIERARCHY_BASE_IMAGE=rust@sha256:82150a52ec202c1b14d7817e14516c392bb7f5cfebd88f1ed531cb37ebd39922

FROM ${ASTER_HIERARCHY_BASE_IMAGE} AS build
ENV PATH="/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
WORKDIR /work
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY tools/stable-rust-version.sh ./tools/
COPY crates ./crates
COPY proto ./proto
RUN rustup run "$(sh tools/stable-rust-version.sh)" cargo build --locked --release \
    -p aster-node \
    --bin aster-hierarchy-demo-node \
    --features aster-node/nearby-discovery

FROM ${ASTER_HIERARCHY_BASE_IMAGE} AS runtime
ENV PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" \
    HOME=/tmp
COPY --from=build /work/target/release/aster-hierarchy-demo-node \
    /usr/local/bin/aster-hierarchy-demo-node
COPY docker/hierarchy-mvp/demo-node-entrypoint.sh \
    /usr/local/libexec/aster/hierarchy-demo-node-entrypoint.sh
COPY LICENSE /usr/share/licenses/aster/LICENSE
COPY THIRD_PARTY_NOTICES.md /usr/share/licenses/aster/THIRD_PARTY_NOTICES.md
RUN install -d -o 10001 -g 10001 -m 0755 \
        /provision \
    && install -d -o 10001 -g 10001 -m 0700 \
        /state \
        /provision/publisher \
        /provision/bridge-alpha \
        /provision/bridge-bravo \
        /provision/consumer \
        /provision/outsider \
    && chmod 0755 \
        /usr/local/bin/aster-hierarchy-demo-node \
        /usr/local/libexec/aster/hierarchy-demo-node-entrypoint.sh
WORKDIR /opt/aster
USER 10001:10001
ENTRYPOINT ["/usr/local/libexec/aster/hierarchy-demo-node-entrypoint.sh"]
