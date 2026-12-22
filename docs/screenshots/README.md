# Screenshots Directory

No fake or synthetic images are committed here. To populate the screenshots referenced in the root [README.md](../../README.md), start both servers locally and capture each screen from `http://localhost:3000`:

| Expected Filename | Page / Route | What to Capture |
| --- | --- | --- |
| `01-soc-command-center.png` | `/dashboard` | KPI cards, risk gauge, trend chart, and live event stream |
| `02-endpoint-monitoring.png` | `/dashboard` | Real Local Endpoint status card with per-collector health chips |
| `03-live-threat-detection.png` | `/alerts` or `/threats` | Active simulated or real detections with severity and source badges |
| `04-incident-correlation.png` | `/incidents` | Correlated incident list, attack graph, and correlation reason |
| `05-risk-analysis.png` | `/risk` | Reproducible 0–100 risk score, severity charts, and breakdown explanation |
| `06-ai-investigation.png` | `/investigation` | Investigation timeline, MITRE ATT&CK mapping, and AI verification notice |
| `07-cia-security-posture.png` | `/posture` | Confidentiality, Integrity, and Availability indicators and radar chart |
| `08-resolution-center.png` | `/resolution` | 7-stage response workflow, editable target fields, dry-run controls, and audit log |

**Privacy Tip:** Before publishing screenshots from `REAL ENDPOINT` mode, review and crop/blur your hostname, username, local IP addresses, or private file paths.
