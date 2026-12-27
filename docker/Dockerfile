FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless gcc libc6-dev
WORKDIR /build
COPY native native
COPY src src
RUN gcc -std=gnu11 -Wall -Wextra -Wno-unused-parameter -O2 -shared -fPIC \
        $(for d in /usr/lib/jvm/java-17-openjdk-*/include; do echo -I$d -I$d/linux; done) \
        native/frame.c native/spoofnet.c -o libspoofnet.so \
 && gcc -Wall -O1 native/test_frame.c native/frame.c -o test_frame && ./test_frame \
 && javac -encoding UTF-8 -d classes $(find src -name '*.java')

# The window runs on a small virtual screen (VNC) that is shown in the browser (noVNC).
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        openjdk-17-jre fonts-dejavu-core tigervnc-standalone-server xfonts-base openbox novnc websockify \
        iproute2 tcpdump && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /build/classes classes
COPY --from=build /build/libspoofnet.so lib/
COPY docker/start.sh /app/start.sh
RUN sed -i 's/\r$//' start.sh && chmod +x start.sh
ENTRYPOINT ["/app/start.sh"]
