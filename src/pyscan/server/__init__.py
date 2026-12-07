"""The console: one interface over everything pyscan does.

A small web application that runs in two modes from the same code:

- desktop: `pyscan desktop` starts the engine and this API on 127.0.0.1, on a
  random port, and opens a native window on it (pywebview: Edge WebView2 on
  Windows). Packaged with PyInstaller it is `pyscan.exe`.
- server: `pyscan server` serves the same console to browsers. It is the base
  the Enterprise central console grows from: the API is versioned
  (`/api/v1`), every request carries a principal, and every row is stamped
  with a site and a sensor, so sign-in, roles and many sensors fit later
  without changing its shape.

It is an adapter, like the CLI and the TUIs. The engine is the existing
application services (`ScanService`, `SweepService`, `MonitorService`) and
adapters (capture reading, live capture, the SIEM forwarder, the incident
report). Nothing here decides what is an alert or what a port is.

The modules:

- `config`: where data lives, which hosts and origins are allowed.
- `security`: the per-launch token, the Host and Origin checks.
- `store`: SQLite persistence with a versioned schema.
- `events`: live updates fanned out to WebSocket clients, bounded.
- `jobs`: long work on background threads, each one cancellable.
- `engine`: the use cases the console offers, built on the services.
- `api`: the HTTP and WebSocket routes.
- `runner` and `desktop`: serving it, and the native window.

FastAPI and uvicorn are optional (`pip install 'pyscan[server]'`, or
`pyscan[desktop]` with the window too); nothing outside this package imports it.
"""
