---
description: "Talk to services that listen on a Unix domain socket, such as Docker."
---

# Unix domain sockets

Set `unixSocket` to dial a socket path instead of TCP, for services that listen on a socket file: the Docker daemon,
systemd-activated services or local sidecars.

```nim
var config = initNaviConfig()
config.unixSocket = "/var/run/docker.sock"
config.prefixUrl = "http://localhost"
let docker = newNavi(config)

echo docker.get("/v1.45/info").data
```

Only where the bytes go changes. The URL still gives the path and the host, which navi uses for the `Host` header and,
over https, to verify the certificate. It must therefore name a host: `https:///path` raises a `ValueError`.

- Every request of the client uses the socket. Create another client for other targets.
- Proxies are bypassed.
- It works on the native clients on POSIX systems. `navi/js` and Windows raise an error.
- A path that is longer than the system allows (107 bytes on Linux, 103 on macOS) raises a `ValueError`.
