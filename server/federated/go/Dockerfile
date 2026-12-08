# SPDX-License-Identifier: GPL-3.0-only

FROM golang:1.22-alpine AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /mhgu-hub-go .

FROM scratch
COPY --from=build /mhgu-hub-go /mhgu-hub-go
USER 65534:65534
EXPOSE 39510/tcp 39510/udp 39511/tcp
ENTRYPOINT ["/mhgu-hub-go", "-addr", ":39510", "-web", ":39511"]
