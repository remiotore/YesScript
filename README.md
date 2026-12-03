# YesScript

YesScript is a browser extension for inspecting website scripts. It scans
external JavaScript for heuristic indicators, presents matching code for analyst
review, and lets you control individual script URLs.

The findings are clues for investigation—not a malware verdict or a guarantee
that a script is safe. YesScript does not inspect inline scripts or execute
fetched source code.

## Screenshots

The screenshots show the popup with illustrative sample data; they are not
results from a real website scan.

### Script overview

![YesScript popup showing script policies, findings, and behavior signals](screenshots/overview.png)

### Expanded finding

![YesScript popup with an expanded finding and matched source lines](screenshots/finding-details.png)

## What it does

- When protection is enabled, blocks HTTP scripts and scans HTTPS scripts.
- Provides a global protection switch and a separate **Protection on this
  site** override in the popup. Site overrides apply to the selected hostname
  and its subdomains; **Use global setting** removes the override. A site can
  remain protected while global protection is off, or be excluded while it is
  on.
- Automatically allows HTTPS scripts with no matching heuristic findings.
- Keeps scripts blocked when a scan finds suspicious patterns, fails, or exceeds
  the configured scan limit. You can manually allow an exact script URL or revoke
  that decision later.
- Shows heuristic signals, explanations, matched lines, and nearby source code.
- Opens cached script source in a formatted review view with matched source
  tokens highlighted; raw source remains available. Formatting is display-only:
  fetched text, analysis, and fingerprints always use the original source.
- Computes a SHA-256 fingerprint for fetched source.
- Lets you change the maximum script scan size in the popup from 64 KiB to
  15360 KiB (15 MiB). Larger scripts are blocked without a scan; changing the
  limit rescans scripts observed on the current page.
- Offers four selectable analysis levels in the popup: **Low** checks direct
  execution sinks, **Medium** adds decoders and injection, **High** adds
  obfuscation, and **Paranoid** runs all categories including behavior checks.
  The selected level is visibly marked, saved automatically, and rescans
  observed scripts. Entropy alone is not enough to flag a script.
- Summarizes observed signal counts in a chart.
- Uses a dark popup appearance by default.
- Caches scan results by exact URL to avoid scanning the same URL again after a
  page reload. A changing response at the same URL may therefore differ from
  the cached source and result.

With global protection disabled, YesScript allows scripts without scanning
them except on sites explicitly enabled by their site override. Browser
restrictions, site policy, and other extensions may still block requests.

## Install in Firefox

1. Download or clone this repository.
2. Open `about:debugging#/runtime/this-firefox`.
3. Choose **Load Temporary Add-on…** and select the repository's root
   `manifest.json`. Extension code and assets are under `src/`.
4. Open a website, select the YesScript toolbar button, and enable protection
   to inspect its external scripts.

Firefox temporary add-ons are removed when the browser closes. For a permanent
installation, the extension must be signed and distributed through an
appropriate Firefox add-on channel.

## Install in Chrome

1. Download or clone this repository.
2. Open `chrome://extensions` and enable **Developer mode**.
3. Choose **Load unpacked** and select this repository folder, which contains
   the root `manifest.json`. Extension code and assets are under `src/`.
4. Open a website, select the YesScript toolbar button, and enable protection.

## Reviewing findings

Select a script row to expand its signal counts, SHA-256 fingerprint, and
matching source sections.
Select the script URL to open the full cached source. Use the previous/next
finding controls to navigate suspicious results. The **Allow** and **Revoke**
actions apply to the exact script URL, globally when global protection is
enabled and only to the current site when it is enabled by an override; reload
the page to retry requests after changing a decision.

Source fetching is capped at the configured per-script scan limit, does not
include cookies, and does not execute the fetched text. Cached source is bounded. The extension
requests access to all sites so its script policy can apply across websites.

## Development

The extension uses Manifest V3 and targets Firefox 128+ and Chrome 121+. Runtime
code, popup files, rules, and icons are organized under `src/`; the manifest
remains at the repository root as required by browser extension loaders.
Firefox uses the manifest's ordered background scripts; Chrome uses the service
worker entry point.

Run the automated checks with:

```sh
node tests/run.js
```

## License

YesScript is licensed under GPL-3.0-or-later. See [LICENSE](./LICENSE).
