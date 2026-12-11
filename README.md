# IOC Enrichment Engine

A local browser application and Python CLI for classifying IP addresses, domains, URLs, and file hashes, with optional lookups through VirusTotal, AlienVault OTX, and AbuseIPDB. Review provider responses and export JSON or Markdown reports.

Requires Python 3.11+ and the packages in `requirements.txt`. Node.js and a local application account are not required. External providers may require accounts, API keys, and available request quotas.

## Run locally

Clone the source repository, or open your existing checkout:

```powershell
git clone https://github.com/ai8htsubs-8/Indicator-of-Compromise-enrichment-engine.git
cd Indicator-of-Compromise-enrichment-engine
```

On Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -X utf8 web_app.py
```

On macOS or Linux:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -X utf8 web_app.py
```

Open **http://localhost:8002**. The server listens on the local machine only. Keep the terminal running; stop it with `Ctrl+C`. To use another port, append `--port 8003`.

## Use the browser

1. Paste up to 25 unique indicators, one per line, choose **Load examples**, or import CSV/JSON. Browser CSV imports use one indicator per row, with an optional `indicator` or `ioc` header. JSON accepts an array of strings or an object with an `indicators` array. Imports must be smaller than 1 MB.
2. Select configured providers, then run the analysis. Without API keys, the app performs classification only and makes no provider requests. AbuseIPDB supports IP addresses only.
3. Expand results to review lookup status and raw provider responses. Download JSON or Markdown using the export buttons.

Reports do not provide an automatic safe/malicious verdict. Missing findings may mean no record, an unsupported indicator, or a failed request; an analyst must assess the provider evidence. Live API responses have not been verified as part of the local setup.

## Optional provider configuration

The app works without `config.toml`, or with empty provider keys. If the file does not exist, copy the example without replacing an existing configuration:

```powershell
if (-not (Test-Path config.toml)) { Copy-Item config.example.toml config.toml }
```

Edit `config.toml` locally and replace the `YOUR_*` placeholders with your provider keys. Keep unused keys empty. In the browser, choose **Refresh providers** to reread the file and enable configured providers. Keys remain on the local server and are never returned to the browser. Configured, selected providers receive the indicators they support.

The browser does not persist input drafts or report history. Successful live responses are cached in `.cache/`; the cache has no expiry, so remove that folder manually when you need fresh lookups. CLI reports are written to `out/` by default, while browser exports download to your browser's download location. Local configuration, `.env` credentials, `.cache/`, `out/`, `.venv/`, and `.local/` artifacts are ignored by Git.

## CLI and tests

Classify the included CSV without contacting providers, even when keys are configured:

```powershell
.\.venv\Scripts\python.exe -X utf8 ioc_engine.py --input examples/iocs.csv --offline --out-json out/enriched.json --out-md out/summary.md
```

For live enrichment, omit `--offline`. The CLI attempts configured providers by default; use a list such as `--providers virustotal,otx` to choose a subset and `--config path/to/config.toml` for another configuration file. Providers with missing or placeholder keys are skipped. `examples/iocs.json` is also available.

Run the tests, which mock external provider requests:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

On macOS/Linux, substitute `.venv/bin/python` for the Windows Python path in these commands.

## License and attribution

Licensed under the [MIT License](LICENSE). Based on the [original source repository](https://github.com/www-ai8ht-pro/ioc-enrichment-engine), with the original copyright notice retained: Copyright (c) 2025 P_V_U_Divakar.
