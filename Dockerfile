# Self-contained environment for every codebase of the artifact.
#
#   docker build -t pq-evoting-sok .
#   docker run --rm -v "$PWD/results:/results" pq-evoting-sok              # all, 64 voters
#   docker run --rm -v "$PWD/results:/results" pq-evoting-sok ./run-all.sh 1000 abgs23-updated
#
# Everything, LaZer included, is compiled by run-all.sh inside the container,
# because the code is built with -march=native for the CPU it runs on. By
# default the compilers are capped at AVX2, as in the paper's measurements;
# pass -e AVX2_ONLY=0 to lift the cap.

# GCC 15.2, as in the paper's measurements: the official image (Debian trixie
# with GCC built into /usr/local).
FROM gcc:15.2

ARG FLINT_VERSION=3.2.2

RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake make m4 unzip patch python3 \
        libgmp-dev libmpfr-dev libmpc-dev libcpu-features-dev \
        ca-certificates wget xz-utils time util-linux \
    && rm -rf /var/lib/apt/lists/*

# FLINT >= 3.2 (blm25-evmlr needs 3.2; the others 3.1), from its release tarball.
RUN wget -q https://github.com/flintlib/flint/releases/download/v${FLINT_VERSION}/flint-${FLINT_VERSION}.tar.gz \
    && tar xf flint-${FLINT_VERSION}.tar.gz \
    && cd flint-${FLINT_VERSION} \
    && ./configure --prefix=/usr/local --disable-static \
    && make -j"$(nproc)" && make install \
    && cd .. && rm -rf flint-${FLINT_VERSION} flint-${FLINT_VERSION}.tar.gz \
    && ldconfig

# AVX2 ceiling: while AVX2_ONLY=1, these wrappers append -mno-avx512f (so that
# -march=native emits no AVX-512) and turn off BLAKE3's AVX-512 dispatch.
RUN mkdir -p /opt/avx2-bin && for c in gcc g++ cc c++; do \
        case $c in cc) t=gcc;; c++) t=g++;; *) t=$c;; esac; \
        printf '#!/bin/sh\nif [ "${AVX2_ONLY:-1}" = 1 ]; then exec /usr/local/bin/%s "$@" -mno-avx512f -DBLAKE3_NO_AVX512; fi\nexec /usr/local/bin/%s "$@"\n' "$t" "$t" > /opt/avx2-bin/$c; \
        chmod +x /opt/avx2-bin/$c; \
    done
ENV PATH=/opt/avx2-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    AVX2_ONLY=1

WORKDIR /artifact
COPY . /artifact
# A ZIP download of the repository drops file permissions; restore them.
RUN chmod +x run-all.sh abgs23-complete/scripts/bench-aex.sh lazer/tests/run-tests lazer/tests/sage-test.sh

CMD ["./run-all.sh", "64"]
