# Docker socket trade-off

> _Not verified:_ the access below comes from the Docker engine API documentation. We did not show it in a running lab. We did not test the socket proxy option in the lab.

## What the lab does and why

Alloy, the log collector, reads the console output of Juice Shop (the `app` layer) through the Docker engine API.
For this, `compose.yaml` mounts the Docker socket into the Alloy container:

```yaml
- /var/run/docker.sock:/var/run/docker.sock:ro
```

## The access that the socket gives

> [!WARNING]
> The socket gives the full Docker engine API. The `:ro` flag only prevents a replacement of the socket *file*. It does **not** limit the API.

A process in the Alloy container can:

- list, examine, start, stop and delete **all containers** in Docker Desktop, not only the containers of the lab
- read the environment variables of all containers (these often contain passwords and tokens) and their logs
- run commands in all containers (`docker exec`)
- start a new privileged container that mounts the root file system of the Docker Desktop VM. This gives **root access to the Docker Desktop VM**, including the folders that the VM shares from your Mac.

## Why the lab accepts this risk

- Nobody can connect to Alloy from outside. It has no published port, and it is only on the `observability` network.
- Juice Shop, the vulnerable application, cannot connect to Alloy (different network). For this reason, an SSRF or RCE in Juice Shop cannot use the socket.
- The lab runs on a trainee laptop. Only `127.0.0.1` can connect to it.

## Option 1: a socket proxy (the app layer stays)

A socket proxy is between Alloy and the socket. It sends only the API requests that you allow. Alloy lists containers and networks, and reads container logs. Allow only those endpoints, read-only. A frequent choice is `tecnativa/docker-socket-proxy`. Use a fixed release tag, as for the other images.

1. Add this service to `compose.yaml`:

   ```yaml
     docker-proxy:
       image: tecnativa/docker-socket-proxy:<release-tag>
       environment:
         CONTAINERS: 1   # GET /containers/... (list, inspect, logs)
         NETWORKS: 1     # GET /networks: discovery.docker also lists networks
         POST: 0         # no start, stop, exec or create
       volumes:
         - /var/run/docker.sock:/var/run/docker.sock:ro
       networks:
         - observability
       restart: unless-stopped
   ```

2. Remove the socket mount from the `alloy` service.
3. In `config/alloy/config.alloy`, set `host = "tcp://docker-proxy:2375"` in `discovery.docker "app"` and in `loki.source.docker "app"`.
4. Run `docker compose up -d`.

Remaining risk: a process that can connect to the proxy can read the logs of all containers. The output of a container inspection contains its environment variables. This is much less than full control of the engine, but it is a risk.

## Option 2: remove the app layer

If your environment does not allow access to the socket, remove the `app` layer:

1. In `compose.yaml`, delete the `/var/run/docker.sock` line in `alloy.volumes`.
2. In `config/alloy/config.alloy`, delete the blocks `discovery.docker "app"`, `loki.source.docker "app"` and `loki.process "app"`.
3. Run `docker compose up -d alloy`.

Data that you lose: the messages of Juice Shop (start, errors, "Solved challenge" lines).
Data that you keep: the access log (`layer="access"`) continues to contain each request, with its status, size and duration, so detections on requests continue to work.
To see the output of Juice Shop manually, run `docker compose logs juice-shop`.

## Real-world equivalent

On Docker or Kubernetes hosts, production log collectors frequently read container logs from files on the node (`/var/log/containers`, `/var/lib/docker/containers`), not through the API. Or they use a socket proxy that allows only read-only endpoints (option 1 above).
A raw socket in a log collector is a frequent finding in container security reviews.
