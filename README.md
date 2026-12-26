# PO - IEC 61850 Platform

Test and diagnostic platform for IEC 61850 on a digital substation process bus. PO speaks **MMS** (reports, controls), **GOOSE** (publish, subscribe, trip delay measurement) and **Sampled Values** (generation, phasor view), behind one HTTP service with a web UI.

The protocol code is the [open61850](https://github.com/insatomcat/open61850) library: IEC 61850 in pure Python, standard library only, Apache 2.0 (an MMS client with reports, report control blocks and controls; an MMS server; GOOSE and Sampled Values codecs, publishers and stream supervision; SCL and COMTRADE readers; pcap files and a Linux capture for the process bus). It started in this repository and now lives in its own; PO takes the latest version from PyPI, with the minimum it needs in `requirements.txt`.

```bash
pip install -r requirements.txt
open61850-mms 192.0.2.10 domains      # the library's command line, handy against a live IED
```

## Applications

| Component | Role | Directory |
|-----------|------|-----------|
| **Unified service** | HTTP on one port (7050): web UI and every API below | `po_service.py`, `unified_ui.html` |
| **MMS** | Report subscriptions (blocks found on the IED or in its SCL file), VictoriaMetrics push, controls | [mms/](mms/README.md) |
| **GOOSE** | GOOSE publication (streams, state changes, retransmission) and reception | [goose/](goose/README.md) |
| **GOOSE Listener** | Trip delay measurement against the linked SV stream, problem detection, PCAP dumps | [goose_listener/](goose_listener/README.md) |
| **SV Generator** | SV streams (4800 samples/s) from a real-time sender, `open61850-sv` by default | [svgenerator/](svgenerator/README.md) |
| **SV Listener View** | SV reception and U/I phasor display | [svlistener_view/](svlistener_view/README.md) |
| **Stress** | `stress-ng` load on host cores over SSH, CPU topology | [stress/](stress/README.md) |

GOOSE and SV reception share one capture per interface (`processbus_capture.py`): its kernel filter lets SV frames through only while an SV consumer is active.

## Requirements

- **Python 3.10+**
- `pip install -r requirements.txt`: `open61850` with its real-time SV sender, FastAPI models for the SV Generator, Flask for the SV Listener View
- Everything that sends or captures frames (GOOSE, SV): **Linux**, root or `CAP_NET_RAW`
- A C compiler only for `rt_sender`, the former SV sender

## Quick start

```bash
python3 po_service.py --listen-port 7050
```

Then open **http://localhost:7050** (tabs MMS, GOOSE, SV, SV Listener, GOOSE Listener, Stress).

Options:

- `--listen-host`, `--listen-port`: where the service listens (default port 7050)
- `--victoriametrics-url http://victoriametrics:8428`: push MMS report values to VictoriaMetrics (Grafana)
- `--vm-batch-ms`: VictoriaMetrics batching interval
- `--log-level`: DEBUG, INFO (default), WARNING or ERROR; also `$PO_LOG_LEVEL`. Logs go to stdout (journalctl) and to the log panel of the MMS tab
- `--svview-interface eth1`: the process bus interface; enables the SV Listener and GOOSE Listener tabs (API **503** without it)

`po-service.service` is a systemd unit for the service; site settings (`SVVIEW_INTERFACE`, `PO_VICTORIAMETRICS_URL`) go in a drop-in (`systemctl edit po-service`).

### Network exposure

**The API has no authentication, and the service listens on every address by default** (`--listen-host 0.0.0.0`). Whoever reaches the port can operate equipment through the MMS commands, publish GOOSE and SV, and start commands on the nodes of the Stress tab. Keep it on a trusted network, or use `--listen-host 127.0.0.1` with an SSH tunnel or a reverse proxy that authenticates.

Requests that change something are refused (403) when a browser sends them for a page of another site. Behind a reverse proxy, forward `Host` or set `X-Forwarded-Host`, otherwise the web UI itself is taken for another site.

### Main endpoints

| Path | Description |
|------|-------------|
| `/` | Unified web UI |
| `/healthz` | Health check |
| `/api/mms/*` | MMS subscriptions, recent reports, SSE logs, commands |
| `/api/goose/*` | GOOSE streams |
| `/api/sv/*` | SV streams |
| `/api/svview/*` | SV Listener (with `--svview-interface`) |
| `/api/gooselistener/*` | GOOSE Listener: scan, analysis, events, problems (with `--svview-interface`) |
| `/api/stress/*` | Node stress test |

Errors are JSON, with the reason in `error` (`detail` under `/api/sv`).

## Repository layout

```
po/
├── po_service.py          # Unified HTTP service
├── unified_ui.html        # Web UI
├── processbus_capture.py  # Shared GOOSE/SV capture per interface
├── po_logging.py          # Logging setup of the services
├── http_json.py           # JSON over http.server, shared by the services
├── state_file.py          # Reading and writing of the JSON state files
├── iec_data.py            # JSON mapping of MMS values for the HTTP APIs
├── mms/                   # MMS subscription service, API, CLI
├── goose/                 # GOOSE service and goose61850 package
├── goose_listener/        # GOOSE trip delay measurement
├── svgenerator/           # SV generator and diagnostics
├── svlistener_view/       # SV phasor view
├── stress/                # Node stress test
├── requirements.txt       # What the unified service needs
├── tools/                 # pcap_mms.py (MMS PDUs of a capture)
└── tests/                 # pytest suite
```

Maintainer notes (architecture, what the IED captures taught, known weak points) are in [AGENTS.md](AGENTS.md).

## Tests

```bash
python3 -m pip install pytest httpx -r requirements.txt
python3 -m pytest
```

The suite needs no network access. The capture (root) and `rt_sender` (gcc) checks run on Linux only.

## License

Copyright 2026 Florent Carli

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) for the full text.
