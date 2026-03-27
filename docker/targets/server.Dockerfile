FROM dhi.io/debian-base:trixie

ARG TARGETARCH

# Match dhi.io/temporalio-server user convention: temporal uid/gid 1000
COPY --chmod=644 <<PASSWD /etc/passwd
temporal:x:1000:1000:temporal:/etc/temporal:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/bin/sh
PASSWD
COPY --chmod=644 <<GROUP /etc/group
temporal:x:1000:temporal
nobody:x:65534:
GROUP

COPY --chmod=755 ./build/${TARGETARCH}/temporal-server /usr/local/bin/
COPY --chmod=755 ./scripts/sh/entrypoint.sh /etc/temporal/entrypoint.sh

WORKDIR /etc/temporal
USER temporal

CMD [ "/etc/temporal/entrypoint.sh" ]
