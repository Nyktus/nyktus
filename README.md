# Nyktus

The open cyber deception platform.

[Documentation](https://docs.nyktus.org) · [Quickstart](https://docs.nyktus.org/getting-started/quickstart) · [Releases](https://github.com/nyktus/nyktus/releases)

![The Nyktus console](docs/images/console.png)

## Welcome

Nyktus detects intruders, insider threats and data breaches with believable decoys: honeytokens and honeypots that you place across your infrastructure.

Log-based detection collects everything and searches for the needle afterwards. Deception works the other way round: you place decoys, honeytokens and honeypots, that have no legitimate use. Nobody connects to a decoy SSH server by accident, and nobody resolves a DNS name that only exists inside a backup archive. When a decoy fires, someone is where they should not be.

This makes Nyktus a good fit for teams without a security operations center, and a low-noise source for teams that already run a SIEM.

## Feature highlights

- **Deception catalog.** Guides with example files say what to create and where to place it for a story such as a stolen database backup. Every guide is mapped to MITRE ATT&CK techniques.
- **Honeytokens.** URLs, images, QR codes and DNS names that fire when they are requested or resolved.
- **Honeypots.** A lightweight sensor inside your network emulates services such as SSH, PostgreSQL, LDAP or an MCP server and reports every attacker session.
- **Scenarios.** Honeytokens and honeypots grouped into one coherent story.
- **Alerting and API.** Alerts by email, webhook, Slack and Microsoft Teams, and a REST API with an OpenAPI description.
- **Self-hosted.** Run Nyktus under your control on your own infrastructure.

## Getting started

You need Git, Make, OpenSSL and Docker Compose.

```sh
git clone https://github.com/nyktus/nyktus.git
cd nyktus
make dev-up
```

The command builds the images, starts Nyktus with PostgreSQL and prints the setup link of the first administrator. Open it in your browser and create the account. The console runs on http://localhost:8080.

This environment is for evaluation only.
For a production-ready installation, follow the [quickstart](https://docs.nyktus.org/getting-started/quickstart) with the released containers and the [deployment guide](https://docs.nyktus.org/operate/deploy).

## Documentation

The documentation at https://docs.nyktus.org covers the deception concepts, the deployment and operation of Nyktus, and the API reference.

## Stability

From 1.0.0 on, Nyktus follows semantic versioning. Within a major version, an upgrade to a later release keeps:

- **The API** under `/api/v1`: its operations and the members of requests and responses keep their meaning. A release may add operations, optional members of a request and members of a response. The member `field` of an error keeps its form; the text of `message` may change.
- **The configuration**: the environment variables and `sensor.yaml` keep their names and meaning. A new setting is optional.
- **The sensors**: a server accepts the reports of every sensor of its major version that is not newer than itself, so the sensors need not be updated with the server.
- **The database**: every release upgrades the database of an earlier one with the migrations it runs at startup.

The pages of the console, the log messages, the metrics and the deceptions of the catalog may change in any release.

## Design principles

- **Self-hosted and compact.** Your decoy inventory never leaves your infrastructure. There is no telemetry, no phone-home and no external resource loaded at runtime.
- **High precision signal.** A decoy has no legitimate use, so every alert deserves attention.
- **Fits your infrastructure.** Run Nyktus where it suits you: everything on one host, with the container images and the reference Docker Compose setup, or as single binaries for Linux. The server roles (console, worker, trigger, DNS and collector) run in one process or on separate hosts.
- **Secure by default.** Security is a property of the code, not a configuration option. See the [secure coding guidelines](docs/development/secure-coding.md).

## Contributing

Contributions are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md) first. CONTRIBUTING.md also describes how to build Nyktus from source and run the binaries yourself.

## Security

Please do not report vulnerabilities through public issues. See [SECURITY.md](SECURITY.md).

## License

Nyktus is licensed under the [GNU Affero General Public License v3.0 or later](LICENSE). The deception catalog in `catalog/` is licensed under CC BY-SA 4.0, with an additional permission that lets you use the example files that Nyktus serves for download without attribution. Third-party data that Nyktus ships, such as MITRE ATT&CK, is listed with its notices in [NOTICE](NOTICE).

MITRE and ATT&CK are trademarks of The MITRE Corporation. Nyktus is not affiliated with or endorsed by MITRE.
