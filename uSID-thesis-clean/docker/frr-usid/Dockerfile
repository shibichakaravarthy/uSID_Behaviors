# frr-usid:10.6.0  —  Alpine 3.22, ISIS SRv6 auto-install suppressed
#
# Build context: repo root  (uSID_Behaviors/)
#   docker build \
#     -f uSID-thesis-clean/docker/frr-usid/Dockerfile \
#     -t frr-usid:10.6.0 \
#     /path/to/uSID_Behaviors
#
# Or just:  bash uSID-thesis-clean/docker/frr-usid/build.sh

# ============================================================================
# STAGE 1 — Build libyang 2.1.128
# ============================================================================
FROM alpine:3.22 AS libyang-builder

RUN apk add --no-cache \
        build-base \
        cmake \
        git \
        pcre2-dev

RUN git clone --depth 1 --branch v2.1.128 \
        https://github.com/CESNET/libyang.git /src/libyang && \
    cmake -S /src/libyang -B /src/libyang/build \
          -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_INSTALL_PREFIX=/usr && \
    cmake --build /src/libyang/build -j$(nproc) && \
    cmake --install /src/libyang/build && \
    rm -rf /src/libyang

# ============================================================================
# STAGE 2 — Build FRR (clones frr-10.6.0, applies thesis patch in-build)
# ============================================================================
FROM alpine:3.22 AS frr-builder

# Match FRR's Alpine APKBUILD makedepends (trimmed to what ./configure needs)
RUN apk add --no-cache \
        autoconf \
        automake \
        bison \
        build-base \
        c-ares-dev \
        cmake \
        elfutils-dev \
        flex \
        git \
        json-c-dev \
        libcap-dev \
        libtool \
        linux-headers \
        pcre2-dev \
        protobuf-c-dev \
        py3-pip \
        python3-dev \
        readline-dev \
        rtrlib-dev \
        sqlite-dev \
        texinfo

# Pull libyang from stage 1
COPY --from=libyang-builder /usr/lib/libyang*.so*   /usr/lib/
COPY --from=libyang-builder /usr/include/libyang/   /usr/include/libyang/
COPY --from=libyang-builder /usr/lib/pkgconfig/     /usr/lib/pkgconfig/

# frr user/groups — must match runtime stage
RUN addgroup -g 92 -S frr && \
    addgroup -g 85 -S frrvty && \
    adduser  -u 92 -S -D -H -G frr frr && \
    adduser  frr frrvty

# Clone FRR 10.6.0 and apply the thesis patch in-build (self-contained:
# a fresh `git clone` of this repo + build.sh reproduces the image, no
# external source tree required). The patch suppresses IS-IS automatic
# SRv6 SID kernel installation — the uSID controller owns the data plane.
COPY uSID-thesis-clean/docker/frr-usid/patches/ /patches/
RUN git clone --depth 1 --branch frr-10.6.0 \
        https://github.com/FRRouting/frr.git /src/frr && \
    cd /src/frr && \
    git apply --verbose /patches/0001-isisd-no-srv6-sid-kernel-install.patch && \
    chown -R frr:frr /src/frr

USER frr
RUN cd /src/frr && libtoolize --force --copy && ./bootstrap.sh

# Configure flags match Alpine APKBUILD, extra-version confirms patch
RUN cd /src/frr && \
    ./configure \
        --prefix=/usr \
        --sysconfdir=/etc \
        --localstatedir=/var \
        --sbindir=/usr/lib/frr \
        --libdir=/usr/lib \
        --enable-vtysh \
        --enable-multipath=256 \
        --enable-vty-group=frrvty \
        --enable-user=frr \
        --enable-group=frr \
        --enable-pcre2posix \
        --with-pkg-extra-version=-usid && \
    make -j$(nproc)

USER root
RUN cd /src/frr && make install

# Collect runtime libraries (libfrr*, libyang*, etc.)
RUN mkdir -p /tmp/runtime-libs && \
    for pat in 'libfrr*.so*' 'libmlag*.so*' 'libmgmt*.so*' 'libyang*.so*' 'librtrlib*.so*'; do \
        find /usr/lib -maxdepth 1 -name "$pat" \
            -exec cp -P {} /tmp/runtime-libs/ \; 2>/dev/null || true; \
    done

# Smoke-test: version string must contain "-usid"
RUN /usr/lib/frr/isisd --version | grep -q "usid" && \
    echo "PASS: isisd version $(  /usr/lib/frr/isisd --version | head -1)"

# ============================================================================
# STAGE 3 — Minimal Alpine runtime image
# ============================================================================
FROM alpine:3.22

LABEL maintainer="uSID Thesis"
LABEL description="FRR 10.6.0-usid — IS-IS locator advertisement, controller-owned SID plane"
LABEL version="10.6.0-usid"

RUN apk add --no-cache \
        bash \
        c-ares \
        elfutils \
        iproute2 \
        json-c \
        libcap \
        pcre2 \
        protobuf-c \
        python3 \
        readline \
        rtrlib \
        sqlite-libs \
        tini

RUN addgroup -g 92 -S frr && \
    addgroup -g 85 -S frrvty && \
    adduser  -u 92 -S -D -H -G frr frr && \
    adduser  frr frrvty && \
    mkdir -p /etc/frr /var/run/frr /var/log/frr /var/lib/frr

COPY --from=frr-builder /usr/lib/frr/           /usr/lib/frr/
COPY --from=frr-builder /usr/bin/vtysh           /usr/bin/vtysh
COPY --from=frr-builder /tmp/runtime-libs/       /usr/lib/
COPY --from=frr-builder /usr/share/yang/         /usr/share/yang/
# docker-start from thesis repo (context = repo root)
COPY uSID-thesis-clean/docker/frr-usid/docker-start /usr/lib/frr/docker-start

RUN chmod 0755 /usr/lib/frr/docker-start && \
    chown -R frr:frr /etc/frr /var/run/frr /var/log/frr

# Final smoke-test
RUN /usr/lib/frr/isisd --version | grep -q "usid" && \
    /usr/lib/frr/zebra --version && \
    /usr/lib/frr/mgmtd --version && \
    echo "Image OK"

RUN touch /etc/frr/vtysh.conf && chown frr:frr /etc/frr/vtysh.conf

WORKDIR /etc/frr
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["/usr/lib/frr/docker-start"]
