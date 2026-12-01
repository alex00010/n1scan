# Image built by GoReleaser (dockers_v2) from the release binaries.
# distroless/static: CA certificates for TLS to the server, a nonroot user,
# no shell. To use `n1scan run` inside your own image, copy the binary:
#   COPY --from=ghcr.io/alex00010/n1scan:latest /n1scan /usr/local/bin/n1scan
FROM gcr.io/distroless/static-debian12:nonroot
ARG TARGETPLATFORM
COPY $TARGETPLATFORM/n1scan /n1scan
USER nonroot:nonroot
EXPOSE 5433
ENTRYPOINT ["/n1scan"]
