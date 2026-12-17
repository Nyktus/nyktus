# Reference installation with Docker Compose

This directory runs Nyktus on one host: PostgreSQL, the migrations, the server roles and an nginx that serves the console over HTTPS. The trigger and the DNS role can also run on a second host in a perimeter network, see [Edge in a perimeter network](#edge-in-a-perimeter-network). It is a starting point for an installation that holds real data, unlike `deploy/dev`, whose passwords are public. The [operations documentation](https://docs.nyktus.org) explains every setting.

| Service | Role |
|---|---|
| `db` | PostgreSQL 16. No published port. |
| `migrate` | Applies the migrations, then ends. Runs again with every `up`. |
| `console` | API and web console. Reached through `proxy` only. |
| `worker` | Incidents and alerts. A process of its own, so that none holds the database logins of two roles. |
| `trigger` | Answers the URLs of honeytokens. Published on `127.0.0.1:8081`. |
| `dns` | Name server for DNS honeytokens (profile `dns`). |
| `proxy` | nginx, HTTPS for the console. |
| `trigger-proxy` | nginx, HTTPS for the trigger (profile `trigger-proxy`). |

With edges, `collector.compose.yaml` adds `collector`, which fetches from them, and `collector-login`, which creates its database login and ends. `edge.compose.yaml` is the installation of the edge host.

The sensor does not belong here, it runs in the networks that Nyktus watches. See `sensor.compose.yaml`. If the trigger has a certificate of your own CA, put that CA as `ca.pem` into the directory `sensor` next to it and set `SSL_CERT_FILE: /etc/nyktus-sensor/ca.pem` in its `environment`, as the comment there shows: the sensor verifies the certificate of the trigger in every case, and without the CA none of its reports arrives.

Every Nyktus service runs as a user without root, with a read-only file system, without capabilities and with `no-new-privileges`. Each server role connects to the database with a login of its own.

## Start

1. Copy `.env.example` to `.env`, set the host names and addresses, and fill in the secrets. The file names a command for each. Keep `.env` readable by your administrator only. Compose reads the settings of every service, also those of a profile you do not use, so keep the example values of the DNS and `trigger-proxy` settings if you leave those profiles off.
2. Create the directories for the certificates and the ACME challenge:

   ```sh
   mkdir -p certs/console certs/trigger acme
   ```

3. Put the certificate chain and the key of each host name into `certs/<service>/fullchain.pem` and `privkey.pem`, see [Certificates](#certificates).
4. Start:

   ```sh
   docker compose up --detach
   ```

5. Open the setup URL that the console printed and create the first administrator. It carries its token in the fragment, so it appears in the logs of the container, never in a request:

   ```sh
   docker compose logs console | grep -o 'https://[^ ]*/setup#token=[^ ]*'
   ```

   Treat it like a password until you have used it.

## Certificates

The proxies read `certs/console/` and `certs/trigger/` read-only. `fullchain.pem` holds the certificate and the intermediates, `privkey.pem` the key. The user of the proxy has the ID 101: make the key readable for the group 101 and for no one else, for example `sudo chown root:101 privkey.pem && sudo chmod 0640 privkey.pem`.

There is no ACME client in this file, to keep the installation small. Use one of these:

- **Certbot on the host**, with the webroot method. Both proxies answer `/.well-known/acme-challenge/` on port 80 from `./acme`:

  ```sh
  certbot certonly --webroot --webroot-path "$PWD/acme" --domain nyktus.example.com
  ```

  Copy or link the files of `/etc/letsencrypt/live/<name>/` to `certs/console/`, and reload the proxy after each renewal with `docker compose exec proxy nginx -s reload`. The challenge needs the port 80 of the host name to reach the proxy, which the console does not allow from the internet. For an internal console, use the DNS method of your ACME client, or the certificate of your own authority.
- **A certificate of your own authority**, in the same two files.
- **For a test, a self-signed certificate:**

  ```sh
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 30 \
    -keyout certs/console/privkey.pem -out certs/console/fullchain.pem \
    -subj "/CN=nyktus.example.com" -addext "subjectAltName=DNS:nyktus.example.com"
  curl --cacert certs/console/fullchain.pem --resolve nyktus.example.com:443:127.0.0.1 https://nyktus.example.com/livez
  ```

TLS 1.2 and 1.3 only, with the ECDHE suites of the "intermediate" profile of the [Mozilla server-side TLS guidelines](https://wiki.mozilla.org/Security/Server_Side_TLS), HTTP/2, no session tickets. The proxy of the console, and only it, tells browsers to use HTTPS for a year (`Strict-Transport-Security` without `includeSubDomains` and `preload`: the first would bind every other host under the domain, the second is hard to undo).

## The console

`NYKTUS_CONSOLE_URL` must be exactly the address that users open in the browser. The console keeps your administrators out of the internet: set `NYKTUS_CONSOLE_BIND` to an internal address of the host.

The proxy limits the sign-in routes to 10 requests a minute per client address (burst 5), and everything else to 30 requests a second. It sets `X-Forwarded-For` to the address of the connection and removes the other forwarding headers that a client sent, so a client cannot choose its address in the audit log. If another load balancer sits in front, it must append its client to the header instead, and you must list it in `NYKTUS_TRUSTED_PROXIES` of `compose.yaml`. The console sets its security headers itself (content security policy and the rest), the proxy only adds HSTS. The access log holds the path of a request, never its query string.

## Sign-in and sessions

Without further settings, every account signs in with a password. To sign in through an OpenID Connect provider, remove the `#` in front of the settings of the section "Sign-in and sessions" in `.env` and fill them in: `NYKTUS_OIDC_ISSUER`, `NYKTUS_OIDC_CLIENT_ID`, a client secret and at least one of `NYKTUS_OIDC_ADMIN_GROUPS`, `NYKTUS_OIDC_USER_GROUPS` and `NYKTUS_OIDC_VIEWER_GROUPS`. `NYKTUS_OIDC_SCOPES` and `NYKTUS_OIDC_GROUPS_CLAIM` are optional. With the provider on, only administrators sign in with a password, unless `NYKTUS_LOCAL_LOGIN` says `all` or `off`. `NYKTUS_SESSION_IDLE_TIMEOUT` and `NYKTUS_SESSION_MAX_AGE` set how long a session may stay idle and how long it lasts at most.

`compose.yaml` hands these settings to the `console` and passes them empty when `.env` does not set them. The console reads an empty value like one that is not set, so an installation without them behaves as before. Check what arrives with `docker compose config`.

The client secret stands in `.env` like the database passwords: `NYKTUS_OIDC_CLIENT_SECRET`, and `docker inspect` shows it to anyone who may run it. `NYKTUS_OIDC_CLIENT_SECRET_FILE` is passed on as well, but it is a path inside the container, and this file mounts nothing there. Use it only together with a mount of your own for the `console` service, and set only one of the two.

When no administrator can sign in any more, run the commands of the server for this case in a container of the console, while the database runs:

```sh
docker compose run --rm --no-deps console admin reset-password ada@example.com
docker compose run --rm --no-deps console admin remove-totp ada@example.com
```

The first prints a password reset link for an active administrator who signs in with a password, the second removes the second factor and the recovery codes of that administrator. The documentation of the users describes both.

## The trigger

The trigger is the role that the internet reaches. Choose one:

- **A proxy of your own.** The trigger listens on `127.0.0.1:8081`.
- **`trigger-proxy`.** Add the profile (`COMPOSE_PROFILES=trigger-proxy` in `.env`), set `NYKTUS_TRIGGER_HOST` and `NYKTUS_TRIGGER_PROXY_BIND` to an address of the host that the proxy of the console does not use, and put the certificate of the trigger host into `certs/trigger/`.

This proxy must not give the trigger away. It logs nothing about requests, because the path of a request is the value of a honeytoken. Where it answers on its own, it answers as the trigger would: a trigger that does not respond leads to the redirect of `NYKTUS_TRIGGER_DEFAULT_REDIRECT` with an empty body, except for a `POST`, which receives `502` without a body, so that sensors and log shippers repeat it and nothing is lost while the trigger restarts; a `POST` that is too large to buffer is passed on; a malformed request gets the plain text of Go. What stays different: nginx adds `Server: nginx` and cannot be told not to without a module that stock nginx lacks, and the reason phrase of the status line of an HTTP/1.1 answer is that of nginx (`Moved Temporarily`).

### Rate limit

`trigger-proxy` passes on 30 requests a second per client address, with a burst of 60. A request beyond that never reaches the trigger and is answered as the trigger answers: a `POST` with the empty success of every `POST`, a path that ends with `.gif` with the image, any other request with the redirect of `NYKTUS_TRIGGER_DEFAULT_REDIRECT`. **Nothing of it is recorded, and neither side sees an error.** Everyone behind one address shares its limit: the honeypots of a sensor, which can report many sessions at once when an attacker connects again and again, the log shippers of a network, and an attacker who floods the trigger from the same network. **List the addresses from which your sensors and log shippers reach the trigger in `nginx/trigger-unlimited.conf`**, one `<address or network> 1;` per line, and reload the proxy after you have checked the file, because a mistake in it keeps nginx from starting:

```sh
docker compose exec trigger-proxy nginx -t && docker compose exec trigger-proxy nginx -s reload
```

The limit counts the address of the connection. Docker Desktop shows the gateway of the network for every connection from outside, so that all clients share one limit there; use Linux for an installation that holds real data. A proxy of your own needs a limit of its own, and the DNS role is not behind the proxy: it limits UDP queries itself.

## DNS honeytokens

Add the profile `dns` (`COMPOSE_PROFILES=dns`), set the zones, name servers and the answer address in `.env`, and delegate the zone to the host as the documentation describes. The role listens on port 8053 in the container, so it needs no capability, and Docker publishes port 53 for UDP and TCP. Do not put a resolver or a load balancer in front that changes the source address: the event records the address that sent the query.

## Edge in a perimeter network

The trigger and the DNS role can run on a host that has no access to the database and opens no connection inwards. This needs version 0.5.0 or later of the images. There they are an **edge**: they keep what they receive in memory and answer without knowing whether anything exists. The **collector** inside fetches it over HTTPS and records it.

```
internet ──443, 53──▶ edge host (edge.compose.yaml) ◀──8443, 8444── collector ──▶ PostgreSQL
                                                                    inside (compose.yaml + collector.compose.yaml)
```

Allow the collector to reach the fetch ports of the edge, and nothing from the edge host inwards. Docker publishes ports past the rules of `ufw`, so restrict the fetch ports in a firewall in front of the host, or on the host in the chain `DOCKER-USER`. A rule there sees a packet after Docker has redirected it to the container, where the fetch ports and the HTTPS of `trigger-proxy` are all port 8443. Match the port that the client asked for, with `conntrack`, and only in that direction, or the rule also drops the answers of the container:

```sh
sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8443 --ctdir ORIGINAL ! -s 192.0.2.10 -j DROP
sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8444 --ctdir ORIGINAL ! -s 192.0.2.10 -j DROP
```

Replace the address with that of the collector, and the ports if you changed `NYKTUS_EDGE_PORT` or `NYKTUS_EDGE_DNS_PORT`. Make the rules permanent as your distribution does for others. The experimental nftables backend of Docker has no `DOCKER-USER` chain, see its [documentation](https://docs.docker.com/engine/network/firewall-nftables/).

1. **Secret.** Inside, create the secret of the collector and its hash:

   ```sh
   docker compose run --rm --no-deps migrate edge-secret
   ```

2. **Certificate of the fetch API.** The edge needs a certificate for the name under which the collector reaches it, in `certs/edge/fullchain.pem` and `privkey.pem`. A self-signed one is enough, because the collector then trusts exactly this certificate:

   ```sh
   mkdir -p certs/edge
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 365 \
     -keyout certs/edge/privkey.pem -out certs/edge/fullchain.pem \
     -subj "/CN=edge.example.net" -addext "subjectAltName=DNS:edge.example.net"
   ```

   A new certificate takes effect with a restart of the edge. When it expires, the collector stops fetching.

3. **Edge host.** Copy `edge.compose.yaml`, `edge.env.example`, `nginx/` and `certs/edge/` to it, never the `.env` of the installation inside. The containers run as the user 65532, so give the key to it there, after the copy, which does not keep the owner:

   ```sh
   sudo chown root:65532 certs/edge/privkey.pem && sudo chmod 0640 certs/edge/privkey.pem
   ```

   Copy `edge.env.example` to `.env`, fill it in, put the certificate of the trigger host into `certs/trigger/` as under [Certificates](#certificates), create `acme/`, list the addresses of your sensors and log shippers in `nginx/trigger-unlimited.conf` (see [Rate limit](#rate-limit)), and start:

   ```sh
   docker compose up --detach
   ```

   The profile `trigger-proxy` starts the nginx, `dns` the DNS role.

4. **Inside.** If this installation ran the profiles `trigger-proxy` or `dns`, stop their services first, which Compose does not do for a profile that is removed:

   ```sh
   docker compose rm --stop --force trigger-proxy dns
   ```

   Put the certificate of the edge, not its key, into `certs/collector/ca.pem`; with several certificates, all of them. In `.env`, remove those two profiles, fill in the settings under "Edge in a perimeter network", set `NYKTUS_TRIGGER_URL` to the address of the edge and `NYKTUS_DNS_ZONES` to its zones, and run `docker compose up --detach`. The internal trigger stops. Point the DNS records of the trigger host and the delegation of the zones to the edge host.

With the profile `dns`, the DNS role is a second edge with a fetch port of its own: name both in `NYKTUS_COLLECTOR_EDGES`. Without it, name the trigger only.

What differs from the trigger inside:

- An edge knows no target of a honeytoken, so it redirects everyone to `NYKTUS_TRIGGER_DEFAULT_REDIRECT`.
- An entry waits for the collector for an hour at most, in memory only. What was not fetched is lost when the edge is killed; one that is stopped waits ten seconds for the collector.
- An edge cannot tell an invented value from a real one. A flood while the collector does not fetch can fill the buffer, which then drops new entries.
- Whoever holds the secret of the collector can empty the buffer. The collector logs `entries released by someone else`: create a new secret and check the firewall.
- Upgrade the collector before the edges.

The collector logs `pulling failed` while it cannot reach an edge, and the metric `nyktus_edges{status="stale"}` counts the edges without a fetch for five minutes. After you give up an edge, remove it from `NYKTUS_COLLECTOR_EDGES`, run `docker compose up --detach` and delete its place, or it stays stale:

```sh
docker compose exec db psql --username postgres --dbname nyktus --command "DELETE FROM edge_cursors WHERE edge = 'dns'"
```

## Alert channels

Alert channels refuse targets in internal networks. `NYKTUS_ALERTING_ALLOWED_NETWORKS` in `.env` lists the networks, in CIDR notation and separated by commas, that channels may reach, such as the network of a SOAR platform; loopback, link-local and metadata addresses stay refused. `compose.yaml` hands the list to the `console`, which checks the target when a channel is created, and to the `worker`, which delivers the alerts. A channel is refused when any address of its host lies in an internal network that the list does not name, and the refusal does not say which address: list the IPv4 and the IPv6 network for a host that has addresses of both, such as `host.docker.internal` on Docker Desktop.

A target with a certificate of your own CA needs that CA in the services as well, or the delivery fails at the certificate. Set `SSL_CERT_FILE` in `.env` to the path of the CA file **inside the container**, and mount the file there for the `console` and the `worker` yourself, as with the client secret file under [Sign-in and sessions](#sign-in-and-sessions) (a `volumes` entry such as `./ca.pem:/etc/nyktus/ca.pem:ro` in each of them). Both need it: the console checks the target when a channel is created, the worker delivers the alerts. Empty, the services use the system roots of the image.

### By mail

Add the `NYKTUS_SMTP_*` settings of the documentation to the `environment` of the `worker`.

## Upgrade

```sh
docker compose pull          # after changing NYKTUS_VERSION in .env
docker compose up --detach   # migrate runs first
```

Back up before an upgrade. Within a major version, every release upgrades the database of an earlier one: `migrate` applies the new migrations and leaves the others as they are. It stops with `applied migration has been modified` for a database of a version before 1.0.0, which has to be created anew, and for one that a build outside the releases has changed.

## Backup

The database holds everything, and `.env` holds the key that decrypts the stored secrets. Keep a copy of the key elsewhere.

```sh
docker compose exec -T db pg_dump --username postgres --format custom nyktus > nyktus-$(date +%F).dump
```

To restore into an empty installation, start only `db`, then `docker compose exec -T db pg_restore --username postgres --clean --if-exists --dbname nyktus < nyktus-<date>.dump`, and start the rest.

## Check the images

Releases are signed by the release workflow with its identity, without a key to manage (cosign, keyless):

<!-- x-release-please-start-version -->
```sh
cosign verify ghcr.io/nyktus/nyktus:0.5.0 \
  --certificate-identity-regexp '^https://github.com/Nyktus/nyktus/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The image of the sensor, `ghcr.io/nyktus/nyktus-sensor`, has the same version and the same signature identity: replace the name in the command above. Pin the digest that it prints in your copy of the compose file (`image: ghcr.io/nyktus/nyktus:0.5.0@sha256:…`); the sensor image is pinned the same way.
<!-- x-release-please-end -->

## Logs

The containers log to standard output and standard error as JSON, and Docker keeps five files of 10 MB each per container. The console prints the setup URL, which holds a token, until the first administrator exists; the logs of the container therefore need the care of a secret until then.

The `trigger` and the `dns` log one line at level `info` for every request. Where they stand on the internet, a flood fills the five files within minutes and pushes out what you want to read later. Set `NYKTUS_LOG_LEVEL=warn` in `.env` for them. `compose.yaml` hands that one setting to every service alike, so `warn` also silences the `info` lines of the console and the worker; to lower it only for the two, add `NYKTUS_LOG_LEVEL: warn` to the `environment` of `trigger` and `dns` in `compose.yaml` and leave `.env` alone.
