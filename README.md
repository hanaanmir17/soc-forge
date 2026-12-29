# SOC Forge

SOC Forge is a local-first defensive investigation workspace that turns mixed security events into a single incident timeline.

The goal is simple: raw logs are noisy. During an incident, an analyst needs to see **what happened first, what happened next, and which systems are connected**.

## Features

- Ingests JSON events from authentication, DNS, endpoint and application sources
- Normalizes different log formats into one event model
- Correlates related activity by user, host and IP address
- Scores incidents using transparent rules instead of a black-box number
- Exposes a tiny HTTP API using only Python's standard library
- Includes a standalone HTML/JavaScript dashboard
- Ships with sample events for testing

## Run

```bash
python soc_forge.py --events sample_events.json --serve
```

Then open `http://127.0.0.1:8080`.

To print the investigation directly in your terminal:

```bash
python soc_forge.py --events sample_events.json
```

## Test

```bash
python -m unittest discover -s tests
```

## Detection logic

SOC Forge currently raises the score for patterns such as repeated authentication failures followed by success, suspicious DNS labels, privileged actions and events affecting multiple hosts. The rules are intentionally readable so they can be audited and changed.

## Architecture

```mermaid
graph LR
  Logs --> Normalizer
  Normalizer --> Correlator
  Correlator --> Rules
  Rules --> API
  API --> Dashboard
```

## Scope

This project is for defensive monitoring, training and analysis of logs you are authorized to access. It does not perform exploitation or credential attacks.

## Author

Hanaan Mir — `hanaanmir17`
