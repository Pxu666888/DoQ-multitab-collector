# DoQ Multi-Tab Collector

Docker-based collector for authorized multi-tab DNS-over-QUIC traffic
measurement.

## Docker usage

Build the image:

```bash
docker compose build
```

Check the configuration without starting collection:

```bash
docker compose run --rm collector
```

For an authorized collection, update the files in `config/` and run:

```bash
DOQ_MULTITAB_ALLOW_LIVE=YES docker compose run --rm collector \
  python -m collector.collect \
  --config /workspace/config/collector.example.json --execute
```

Generated files are written to `captures/`. The default configuration does
not retain the temporary packet capture.

## Repository structure

```text
collector/
  collect.py           collection workflow
  parse_capture.py     packet-metadata export
config/
  collector.example.json
  targets.example.txt
Dockerfile
docker-compose.yml
```

## Responsible use

- Collect traffic only from systems and websites you own or are explicitly
  authorized to test.
- Follow applicable laws, institutional requirements, network policies, and
  website terms of service.
- Do not use the collector for surveillance, unauthorized identification, or
  interception of third-party traffic.
- Do not enable TLS key logging or publish raw captures, target lists, or other
  sensitive records.
- Review and securely remove collection artifacts after use.

The software is provided for legitimate research and testing. Users are
responsible for obtaining all required permissions before collection.
