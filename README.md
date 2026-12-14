# AMM-Pot

AMM-Pot is a local OT deception lab built from an isolated Conpot-derived PLC core and separate gateway, HMI, telemetry, AI, and Splunk services. See [UPSTREAM.md](UPSTREAM.md) for the vendored source and license details.

## Start the lab

The working machine has a private `.env` file with generated local credentials and a HEC token. It is ignored by Git. For another checkout, copy `.env.example` to `.env`, replace every placeholder with unique values, then build and start:

```sh
./work/bin/docker-compose up -d --build
./work/bin/docker-compose ps
AMM_DOCKER_COMPOSE="$PWD/work/bin/docker-compose" ./tests/verify_stack.sh
```

This workstation's `docker-compose` Snap shim cannot run under its current confinement, so the working standalone Compose executable is kept locally in the ignored `work/bin/` directory. On another machine, install Docker Compose and substitute `docker compose` (or set `AMM_DOCKER_COMPOSE` to its executable).

The controlled traffic generator runs once against the host's local exposed ports and restores the pump setpoints when it completes. It does not run automatically.

All AMM-Pot containers use Docker's default `no` restart policy. They start only when you run the command above; they will not launch automatically after a host reboot.

Open Splunk at `http://127.0.0.1:8000` using the local `SPLUNK_PASSWORD`. The dashboard is **AMM-Pot SOC** (`/en-US/app/amm_pot/ammpot_soc`). The HMI is at `http://127.0.0.1:8080`; PLC protocols are available on Modbus/TCP `502`, S7comm `102`, and decoy FTP `2121`. Splunk's REST API binds to `127.0.0.1:8089`. HEC `8088` and AI ingress `9200` remain inside the SOC network.

The edge binds to loopback by default. For an authorized test from another machine, set `AMM_EDGE_BIND` to the VM's reachable interface address and `EDGE_FTP_PUBLIC_IP` to the address that remote FTP clients can reach, then recreate the stack. The passive FTP ports `30000–30015` must be allowed along with `2121`.

## Network layout

| Network | Services | Purpose |
| --- | --- | --- |
| `amm-pot-exposed` | `amm-edge` | The only service with host-published honeypot ports. |
| `amm-pot-decoy` (`internal`) | `amm-pot-core`, `amm-hmi`, `amm-edge` | PLC simulation and HMI bridge. Core and HMI have no SOC or internet route. |
| `amm-pot-soc` | `amm-shipper`, `amm-ai`, `splunk` | Read-only log ingestion, classification, and operator search. |

`amm-shipper` tails the shared event volume mounted read-only and keeps its cursor and retry outbox in `amm-pot-shipper-state`. It correlates the edge's backend source port with Conpot events, then sends events to Splunk HEC and AMM-AI. The PLC process model mutates one shared Modbus/S7 memory image; HMI controls reach that same state through the private bridge on `9001`.

## Components

- `amm-edge/`: TCP and HTTP gateway, per-source rate/concurrency limits, passive FTP forwarding, first-payload samples, and source/session records.
- `amm-pot-core/`: vendored Conpot source, PBS-04 persona, dynamic pump/valve model, shared Modbus/S7 state, internal state bridge, and decoy FTP files.
- `amm-hmi/`: fake operator console, local decoy authentication, controls, and JSONL request audit events.
- `amm-shipper/`: read-only log tailer with persisted offsets, correlation, bounded retry queue, HEC delivery, and AI ingress.
- `amm-ai/`: synthetic-data training for a Random Forest and Isolation Forest, per-source feature windows, explainable scoring, and ICS technique tags.
- `splunk/`: `ammpot` index configuration and a prebuilt SOC dashboard.
- `tests/`: one-shot red-team interaction and end-to-end checks.

The models are trained on deterministic synthetic examples, not customer or field data. The held-out training metric is useful for catching a broken training pipeline; it is not evidence of detection performance on real intrusions. Thresholds and scores need validation against representative benign OT operations and authorized attack exercises before operational use. ATT&CK IDs are technique references, not proof of attribution.

## Stop and retain lab state

```sh
./work/bin/docker-compose stop
```

To remove the containers and networks while preserving logs and Splunk/shipper state:

```sh
./work/bin/docker-compose down
```

Do not use `docker-compose down -v` unless you intend to delete the named event, Splunk, and shipper-state volumes.


## Documentation

The complete product requirements, target architecture, component contracts, data model, and technical delivery plan are in the [AMM-Pot documentation suite](docs/00-README.md). It distinguishes implemented MVP behavior from planned platform capabilities.

The [AI Project Context and Handoff](output/pdf/00-AMM-Pot-AI-Project-Context.md) is a concise guide for reviewing or sharing the project with another AI. Investor Review Edition PDFs with architecture and product diagrams are in [`output/pdf/`](output/pdf/): [Solution Architecture](output/pdf/01-solution-architecture.pdf), [Software Architecture](output/pdf/02-software-architecture.pdf), [Data Architecture and Governance](output/pdf/03-database-specification.pdf), [Product Capabilities and Roadmap](output/pdf/04-feature-list-and-progress.pdf), and [Technical Overview](output/pdf/05-technical-specification.pdf).
