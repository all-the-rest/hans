# Builds the static Landlock/seccomp helper. Build with: docker build -f sandbox/Dockerfile -t hans-sandbox-build sandbox
FROM alpine:3.20
RUN apk add --no-cache gcc musl-dev linux-headers
WORKDIR /src
COPY exec.c .
RUN gcc -O2 -static -Wall -Wextra -o /hans-sandbox exec.c
RUN /hans-sandbox --probe
