# From the repository's root, with its submodules checked out:
# docker build -t znet-traversal -f traversal-server/Dockerfile .
FROM debian:trixie-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates cmake g++ git libssl-dev ninja-build
COPY . /src
RUN cmake -S /src -B /build -G Ninja -DCMAKE_BUILD_TYPE=Release -DZNET_BUILD_EXTENSIONS=OFF \
    && cmake --build /build --target traversal-server

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /build/traversal-server/traversal-server /usr/local/bin/
ENTRYPOINT ["traversal-server"]
