# VeilTrace AI

**Privacy-Preserving Hybrid Cyber Investigator**

Uncover threats. Keep secrets.

[Open the hosted application](https://veiltrace-ai.web.app/) · **Demo video** (coming soon)

## Problem

Small organizations need to investigate suspicious activity with limited analyst time and computing resources. Security logs can contain account names, addresses, credentials, and other sensitive details. Sending raw logs to a hosted model creates privacy risks, while unreliable connectivity can interrupt investigations that depend on cloud services.

## Solution

VeilTrace AI parses and evaluates logs in a browser-local Python worker. It links deterministic findings to their evidence and prepares a minimized, validated snapshot for optional AI assistance. Investigators can review the exact request and independently approve each cloud-capable investigation.

## Innovation

- **Local-first cybersecurity analysis.** Pyodide runs the team's Python parsers, detection rules, and privacy engine in a Web Worker.
- **Inspectable, single-use consent.** The Privacy Firewall previews the exact outbound content without sending it. AI Investigator asks for fresh approval of the immutable request before dispatch.
- **Genuine hybrid inference.** Firebase AI Logic selects an on-device or cloud path according to the chosen mode and reports the actual inference source.
- **Deterministic offline resilience.** Prepared application assets support local detection, Essential Security, and report export when connectivity is unavailable.
- **Evidence-linked reports.** The application validates structured AI output and evidence references before rendering a report. Reports carry inference provenance and can be screened locally before export.

## Key features

| Section | Route | What it does |
| --- | --- | --- |
| Overview | `/` | Summarizes the active dataset, event counts, alert severity, and recent findings. It also shows offline preparation status. |
| Import Logs | `/import-logs` | Loads OpenSSH, Linux, or Apache logs and runs the local Python parser and detector. Includes the synthetic OpenSSH demo. |
| Incidents | `/incidents` | Filters findings and resolves their evidence references into a timeline. |
| AI Investigator | `/investigator` | Runs one of three investigation modes and displays the actual result source, model, duration, and fallback reason. |
| Privacy Firewall | `/privacy-firewall` | Compares original evidence with sanitized evidence, shows privacy statistics, and lets users review the exact potential outbound content locally. |
| Threat Intelligence | `/threat-intelligence` | Looks up a public CVE ID in NVD after separate approval and retains retrieved results for the session. |
| Reports | `/reports` | Displays session reports and prepares locally screened JSON, Markdown, and print previews. |

## Hybrid AI architecture

| Mode | Execution |
| --- | --- |
| **Private AI** | Firebase AI Logic `ONLY_ON_DEVICE`. A separate Firebase app instance isolates the local path from cloud authentication. The mode requires a compatible, ready on-device model and fails closed when it is unavailable. |
| **Cloud-assisted AI** | Firebase AI Logic `PREFER_ON_DEVICE`. After fresh consent, the SDK prefers a compatible on-device model and can use `gemini-3.5-flash-lite` in the cloud. The cloud call uses an on-demand limited-use App Check token. |
| **Essential Security** | The Python rule engine evaluates selected evidence locally. The result is labeled **Not AI-generated**. |

```mermaid
flowchart LR
  subgraph Browser["Local browser execution"]
    Import["Import logs"] --> Worker
    subgraph Worker["Pyodide Python Worker"]
      Parse["OpenSSH, Linux, Apache parsers"] --> Detect["Deterministic detection engine"]
      Detect --> Privacy["Privacy engine"]
    end
    Detect --> Essential["Essential Security"]
    Privacy --> Firewall["Privacy Firewall · local review"]
    Privacy --> Consent["AI Investigator · fresh exact consent"]
    Detect --> Private["Private AI · ONLY_ON_DEVICE"]
    Private --> Nano["Compatible on-device model"]
    Consent --> Hybrid["Firebase AI Logic SDK · PREFER_ON_DEVICE"]
    Hybrid --> Nano
    Nano --> Validate["Local report and evidence validation"]
    Essential --> Reports["Reports · screened JSON, Markdown, and print-to-PDF"]
    Validate --> Reports
  end
  Hybrid -->|"Cloud fallback with limited-use App Check"| Cloud["Gemini 3.5 Flash-Lite"]
  Cloud -->|"Structured JSON"| Validate
```

Private AI projects up to five evidence records into a compact prompt. It validates the summary, risk level, explanation, recommendation, and one to three distinct references to supplied evidence. Cancellation and the 120-second deadline discard late results. Reports distinguish deterministic Python incident facts and severity from AI-generated triage. Shareable exports use report-local evidence aliases.

## Privacy and security

- Raw logs and normalized investigation evidence are processed locally. The privacy engine detects supported sensitive patterns, pseudonymizes selected identifiers, and redacts recognized secrets before preparing a minimized payload.
- Python and JavaScript validate the outbound contract. The Investigator previews the exact prompt, model, and generation configuration. Only a fresh approval for that snapshot can authorize dispatch.
- Threat Intelligence displays the public CVE lookup separately and requires its own approval. The Investigator does not send evidence to NVD.
- Firebase AI Logic enforces App Check in production. Cloud authentication begins on the approved cloud path and uses limited-use tokens without automatic refresh.
- Investigation state stays in memory. The service worker caches versioned application and runtime assets. Private investigation data and exports are outside that cache. Export screening reduces disclosure risk and users review the exact output before sharing.

## Technology stack

Versions below match the project lockfile or the verified development environment.

| Layer | Technology |
| --- | --- |
| Application | React and React DOM 19.3.1, React Router 7.18.7 |
| Styling and visuals | Tailwind CSS 4.3.5, Recharts 3.11.1, Lucide React 1.80.0 |
| Build and tooling | Vite 8.3.8, ESLint 10.15.0, Node.js 24.22.3, npm 11.5.2 |
| Local analysis | Pyodide 314.0.8 with browser Python 3.14, standard-library Python detection and privacy modules |
| Hybrid AI and hosting | Firebase Web SDK 13.4.0, Firebase AI Logic package 3.1.0, App Check with reCAPTCHA Enterprise, Firebase Hosting |

## Installation

Use **Node.js 24.22.3** for the verified environment. Firebase AI Logic 3.1.0 requires **Node.js 24.12.0 or later**. Vite 8.3.8 requires Node `^20.19.0 || >=22.12.0`. The Firebase requirement sets the effective minimum for this checkout.

```sh
git clone https://github.com/nouhailamezzi/VeilTrace-AI.git
cd VeilTrace-AI
npm ci
npm run dev
```

For local cloud-assisted development, copy [`.env.example`](.env.example) to `.env.local` before starting Vite. Use your own Firebase project's web configuration and reCAPTCHA Enterprise site key. The build prepares the pinned Pyodide assets automatically. Use the placeholder values for local-only build verification.

1. Register a Firebase web app, set up Firebase AI Logic with the **Gemini Developer API**, and enable App Check for Firebase AI Logic.
2. Configure a score-based reCAPTCHA Enterprise key for the production domains and register it with the Firebase web app. Put the public web configuration and site key in the corresponding `VITE_` fields.
3. For local development, register an App Check debug token for your development app if needed. The Vite development build can use `VITE_APPCHECK_DEBUG_TOKEN` from the ignored `.env.local` file. Production builds use reCAPTCHA Enterprise and strip development-only helpers. Keep debug tokens, service-account credentials, and direct Gemini API keys out of the repository.

See [Firebase AI Logic setup](https://firebase.google.com/docs/ai-logic/get-started) and [Firebase AI Logic App Check setup](https://firebase.google.com/docs/ai-logic/app-check).

## Usage and demonstration

1. Open **Import Logs**, choose **Prepare engine** if prompted, then **Load synthetic demo**. The five fictional OpenSSH events run through the real parser and detector.
2. Open **Incidents** and select the medium-severity repeated failed-login finding. Inspect its five resolved evidence references.
3. Open **Privacy Firewall** to compare original and sanitized evidence, review privacy statistics, and inspect the exact potential request. **Confirm review** records a local review.
4. Open **AI Investigator**. Choose **Private AI** for compact on-device triage on a compatible PC, **Essential Security** for deterministic analysis, or **Cloud-assisted AI → Review sanitized cloud request**. Approve only after inspecting the new unchecked consent dialog and exact outbound content.
5. Use **Threat Intelligence** to review and separately approve an NVD request for a public CVE ID. Open **Reports**, choose **Prepare export preview**, and review the JSON, Markdown, or print preview before saving.
6. To prepare for offline use, open **Overview** while online and choose **Prepare offline assets**. Wait for offline readiness before disconnecting.

## Testing and evaluation

These commands are available in the repository. The native Python tests were verified with Python 3.13.12.

```sh
npm run lint
npm run build
python -B -m unittest discover -s tests
node --test tests/offline-cache.test.mjs
git diff --check
```

The browser verification used a separate Playwright harness outside the repository. It depends on local browser tooling and is not part of `npm ci`. The development-only JavaScript suites live alongside the application code. Verification runs block external traffic and use synthetic inputs or intercepted responses for cloud paths. The repository has no standalone `npm test` browser runner.

| Verified test run | Result |
| --- | --- |
| Controlled JavaScript browser regressions | 238 passed across 15 suites |
| Native Python security and privacy tests | 70 passed |
| Offline-cache tests | Eight passed |
| Production checks | Lint and build passed. All 10 offline manifest hashes matched. Browser checks covered offline preparation and repair, cold reload, synthetic detection, reports, and an intercepted NVD lookup. |

### On-device verification

Two genuine Chrome runs using the synthetic OpenSSH fixture returned validated compact triage in **18.441 seconds** and **22.742 seconds**. The Firebase SDK reported `on_device` for both runs. The exact local model identity and complete network activity remain unverified.

### Hosted Flash-Lite verification

One consented synthetic investigation completed in **4.617 seconds**. The genuine Python engine parsed **five events**, identified **one medium-severity incident**, and resolved **five local evidence references**. App Check and Gemini each returned **HTTP 200**. The returned model was `gemini-3.5-flash-lite`, the reported source was cloud inference, and all **eight required report sections** passed validation. JSON and Markdown exports matched their previews. Billing remained disabled. This is the observed duration of one run.

## Limitations

- Private AI requires compatible hardware, browser support, and a ready on-device model.
- Cloud inference requires connectivity and explicit approval. Service availability and response times can vary.
- Pattern-based privacy screening has limited coverage. Security findings and AI explanations require human interpretation.
- Threat Intelligence requires connectivity for a new lookup. Previously retrieved results can be used within the current session.
- Offline operation requires initial preparation of application and Python runtime assets.

## Team contributions

- **nouhailamezzi** developed the React frontend, Firebase Hybrid AI integration, and the browser-local investigation workflow.
- **manar_felloussi** (also credited as **felloussi__manar** in Git history) developed the data pipeline, deterministic Python detection, privacy engine, and frontend integration contracts.

## Documentation

- [Frontend integration and architecture](docs/FRONTEND_INTEGRATION.md) · [Cloud payload contract](docs/CLOUD_PAYLOAD_CONTRACT.md)
- [Data pipeline](docs/DATA_PIPELINE.md) · [Datasets and attribution](docs/DATASETS.md) · [Synthetic dataset](docs/SYNTHETIC_DATASET.md)
- [Detection engine](docs/DETECTION_ENGINE.md) · [Detection evaluation](docs/DETECTION_EVALUATION.md)
- [Privacy engine](docs/PRIVACY_ENGINE.md) · [Privacy dataset](docs/PRIVACY_DATASET.md) · [Privacy evaluation](docs/PRIVACY_EVALUATION.md)

## License and acknowledgments

The project is licensed under [Apache License 2.0](LICENSE). LogHub is separately attributed under the [dataset license](data/LICENSE) and [dataset documentation](docs/DATASETS.md). Thanks to the Firebase, Gemini, Pyodide, React, Vite, Tailwind CSS, Recharts, and Lucide projects.
