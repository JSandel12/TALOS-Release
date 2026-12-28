# talos-egress: the one process in the envelope that has a route out.
#
# Dual-homed on purpose: attached to the `--internal` session network (so sessions can reach it and nothing else
# can) and to a network with a gateway (so it, and only it, can leave). It is deliberately tiny — no shell, no
# package manager — because everything reachable from inside it is reachable from the chokepoint.
FROM alpine:3.20
COPY talos-egress /usr/local/bin/talos-egress
# Drop privileges: the proxy needs to accept connections, not to own anything.
USER 65534:65534
EXPOSE 8888
ENTRYPOINT ["/usr/local/bin/talos-egress"]
CMD ["--addr", "0.0.0.0:8888", "--grants", "/grants/grants.json"]
