# Docker policy proxy on a Cortex host outside the compose stack

Cortex starts every analyzer as a Docker container, so it needs a way to talk to the Docker daemon. A **socket proxy** (the
stack uses `tecnativa/docker-socket-proxy`) limits which Docker API calls pass, but it filters only by path and method: a
compromised Cortex can still ask it to create a privileged container or to mount the host's `/`. The **policy proxy**
(`deployment/docker/docker-policy-proxy/docker_policy_proxy.py`) sits in front of it, reads the body of container-create and
image-pull requests and refuses the dangerous ones: see [Docker socket and container hardening](deploy.md) for what it
checks and for the compose setup, where `make deploy` does all of this for you.

This page is for a Cortex that runs on **its own machine**, not in the compose stack of this repository.

```
Cortex  ──►  policy proxy (2375)  ──►  socket proxy  ──►  /var/run/docker.sock
              reads the request body     path and method
```

Cortex must reach only the policy proxy. Anything that can reach the socket proxy directly skips the policy.

## What you need

- Docker on the Cortex host, and a socket proxy already in use for Cortex.
- The `docker_policy_proxy.py` file from the release you run (nothing to build or pull: it is one standard-library file, run in
  the stock `python:3.12-slim` image; the compose stack pins it by digest).
- The three analyzer catalogs Cortex reads: your custom `analyzers.json`, `Cortex-Analyzers-Public/analyzers/analyzers.json`
  and `Cortex-Analyzers-Public/responders/responders.json`. Only images named in them (or in `DOCKER_POLICY_EXTRA_IMAGES`) may be created.
- The Cortex **jobs directory**, at the same absolute path as Cortex sees it. A bind mount is allowed only from a directory
  inside it.

## Steps

1. **Put the socket proxy on a private network** that only the policy proxy joins, and remove any published port of it:

   ```bash
   docker network create docker_upstream
   docker network connect docker_upstream <your-socket-proxy-container>   # alias it: --alias docker-proxy-upstream
   ```

2. **Run the policy proxy in `log` mode** (it forwards everything and logs what it would have refused). Replace the three paths:

   ```bash
   docker run -d --name docker_policy_cortex --restart unless-stopped \
     --network docker_upstream --user 65534:65534 --read-only --cap-drop ALL \
     --security-opt no-new-privileges:true --memory 128m \
     -p 127.0.0.1:2375:2375 \
     -e DOCKER_POLICY_MODE=log \
     -e DOCKER_POLICY_UPSTREAM=docker-proxy-upstream:2375 \
     -e DOCKER_POLICY_JOB_DIR=/opt/cortex/jobs \
     -e DOCKER_POLICY_CATALOGS=/catalogs/custom.json,/catalogs/public.json,/catalogs/responders.json \
     -v /opt/policy/docker_policy_proxy.py:/app/docker_policy_proxy.py:ro \
     -v /opt/analyzers/analyzers.json:/catalogs/custom.json:ro \
     -v /opt/cortex/Cortex-Analyzers-Public/analyzers/analyzers.json:/catalogs/public.json:ro \
     -v /opt/cortex/Cortex-Analyzers-Public/responders/responders.json:/catalogs/responders.json:ro \
     -v /opt/cortex/jobs:/opt/cortex/jobs:ro \
     python:3.12-slim python -u /app/docker_policy_proxy.py
   ```

   `-p 127.0.0.1:2375:2375` is for a Cortex that runs on the host itself; if Cortex runs in a container, put both on one Docker
   network instead and drop `-p`. The container exits at start if a catalog cannot be read or holds no image, rather than run
   with an empty allow-list. On an SELinux host label the jobs directory mounts of both Cortex and the policy proxy `:z`.

3. **Point Cortex at the policy proxy**, not at the socket proxy. Cortex reads `docker.host` from its configuration, not from
   `DOCKER_HOST` (the compose stack passes `-Ddocker.host=tcp://docker-proxy-cortex:2375` in `JAVA_OPTS`). Restart Cortex.

4. **Check the path**: `curl http://127.0.0.1:2375/_ping` answers `OK` (through the policy proxy and the socket proxy to the daemon).

5. **Run each analyzer you use at least once**, then read what it would have refused:

   ```bash
   docker logs docker_policy_cortex 2>&1 | python3 -c "import sys,json,collections; \
   c=collections.Counter(p for l in sys.stdin if l.startswith('{') for e in [json.loads(l)] \
   if e.get('verdict') in ('would_deny','deny') for p in e['problems']); [print(n,p) for p,n in c.most_common()]"
   ```

   Nothing printed means no request would have been refused. A line such as `image '...' is not in the analyzer catalogs`
   is an analyzer you need to add to a catalog or to `DOCKER_POLICY_EXTRA_IMAGES`; one about a `volumes` field or a bind
   outside the jobs directory is an analyzer that asks for more than the policy allows: decide before enforcing. Leave it in
   `log` mode for a few weeks of real use.

6. **Enforce**: recreate the container with `-e DOCKER_POLICY_MODE=enforce`. Recreating it drops its connections for a couple of
   seconds, so any analyzer job being started or collected at that moment fails with "Connection refused": switch while no
   analyzers run (jobs lost anyway are failed by the stale-job rescue, or can be redone from the case).

## Roll back

Point Cortex's `docker.host` back at the socket proxy and restart Cortex; remove the policy container.

## What was checked

On a throwaway pair of containers (socket proxy, then policy proxy in front of it): in `log` mode `/_ping` answers `OK`, and a
request to create a container from an image outside the catalogs, and one with `Privileged` set, are both forwarded and logged
as `would_deny` with those two reasons; in `enforce` mode the same requests are answered 403 and logged as `deny`. Not
checked: a Cortex running on its own host, and your analyzer set.

## Limits

The policy is not a sandbox. An allowed analyzer image still runs as root in its own container with outbound network
access on the default bridge. A symlink swapped between the check and the daemon's mount is not caught. The proxy
refuses what it cannot inspect, so a new analyzer may need a catalog entry.
