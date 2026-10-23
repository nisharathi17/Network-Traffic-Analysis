# Network Traffic Analysis / IDS â€” Handoff

**Local path:** `D:\Projects\CN3\Network-Traffic-Analysis`
**Status:** in progress. The ML experiments run, but supervised generalization is poor. Do not claim production readiness.

## Project components reported so far

Files seen or referenced: `packet_parser.py`, `detector.py`, `ml_detector.py`, `report.py`, `main.py`, `evaluate.py`, `evaluate_supervised.py`, `evaluate_binary.py`, `evaluate_multiclass.py`, `test_detector.py`, `requirements.txt`, `guide.html`, `data/cic-ids2017/`, and possibly `output/`. Verify the current tree and diffs; this inventory may be stale.

Previously reported test result: `python -m pytest -v` passed 15 tests. Rerun before relying on that result.

### Rule-based detector
Previously reported thresholds:
- Port scan: 100 ports in 10 seconds.
- SYN flood: 300 SYN packets in 10 seconds.
- ICMP flood: 120 ICMP packets in 10 seconds.

Check current `detector.py` for UDP flood/severity changes before declaring them complete.

### Packet-window anomaly model
`ml_detector.py` uses Isolation Forest on 10-second windows and 8 features: packet rate, unique sources, unique destinations, unique destination ports, SYN ratio, ICMP ratio, UDP ratio, and destination-port entropy. It needs at least 5 normal windows; a prior sample-PCAP run had only 4 and skipped ML training. This is separate from the supervised CSV models.

### CIC-IDS2017 models
- `evaluate.py`: unsupervised Isolation Forest on flow CSV data; prior results were poor.
- `evaluate_supervised.py`: multiclass Random Forest.
- `evaluate_binary.py`: binary Random Forest (BENIGN vs any attack), random 80/20 row split for threshold selection, and diagnostics.
- `evaluate_multiclass.py`: multiclass Random Forest.

All supervised scripts use these 8 features: `Total Fwd Packets`, `Total Backward Packets`, `Flow Duration`, `Total Length of Fwd Packets`, `Fwd Packets/s`, `Bwd Packets/s`, `SYN Flag Count`, `Destination Port`. The first seven are log1p-transformed after clipping to nonnegative values. CSV columns are stripped; features are coerced to numeric.

## Results already observed

### Binary Random Forest
Reported threshold selected on random in-distribution validation: **0.7630**. Validation F1 was ~0.99, but that does not establish generalization across days.

On Friday test CSVs at threshold 0.763:
- PortScan: **0.71% detection** (1,127 / 158,930 attacks).
- DDoS: **0.19% detection** (246 / 128,027 attacks).

Friday threshold diagnostics (exploratory only; Friday has already been inspected and is no longer an untouched benchmark):
- PortScan: threshold 0.010 â†’ precision 0.794, recall 0.049, F1 0.093; threshold 0.763 â†’ precision 0.817, recall 0.007, F1 0.014.
- DDoS: threshold 0.010 â†’ precision 0.930, recall 0.935, F1 0.933; threshold 0.050 â†’ precision 0.978, recall 0.686, F1 0.807; threshold 0.763 â†’ precision 0.351, recall 0.002, F1 0.004.

Interpretation:
- Random row-level validation did not transfer to Friday.
- DDoS scores separated attack/benign rows better than PortScan, but tuning a threshold on Friday and reporting the same Friday metrics would be invalid.
- Destination Port was the highest reported feature importance (~0.288), then Bwd Packets/s (~0.218). Importance is not causality.
- Class imbalance makes accuracy misleading; report per-class precision/recall/F1 and confusion matrices.

### Multiclass Random Forest
Training Mondayâ€“Wednesday produced classes such as BENIGN, DOS GOLDENEYE, DOS HULK, DOS SLOWHTTPTEST, DOS SLOWLORIS, FTP-PATATOR, HEARTBLEED, SSH-PATATOR. Friday PortScan and DDoS labels were absent from training, so the model cannot predict those exact labels. Its 0% on those classes is not a fair comparison of multiclass vs binary models; it is an unseen-label problem.

### CIC-IDS2017 filenames seen
- `Monday-WorkingHours.pcap_ISCX.csv`
- `Tuesday-WorkingHours.pcap_ISCX.csv`
- `Wednesday-workingHours.pcap_ISCX.csv`
- `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`
- `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv` (dataset spelling: `Infilteration`)
- `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
- `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
- `Friday-WorkingHours-Morning.pcap_ISCX.csv`

Some Web Attack labels appeared with replacement characters (e.g. `WEB ATTACK ï¿½ BRUTE FORCE`). Verify and normalize labels consistently.

## Main problems / next work

1. Replace random row-only validation with a clearly documented day/session-separated split. Fit preprocessing on training only; choose thresholds on validation only; reserve an untouched test day/split for final reporting. Friday was already inspected during development, so use another untouched benchmark if possible.
2. PortScan is poorly separated with the current eight features. Investigate flow/temporal features and preprocessing.
3. DDoS and PortScan differ; report per-attack results rather than only a binary aggregate.
4. A closed-set multiclass classifier cannot output classes it never saw in training. Train on examples of target classes or treat unseen attacks as a separate anomaly/open-set detection problem.
5. Rare labels (e.g. HEARTBLEED with 11 training rows; SQL Injection previously only 21 rows) yield unstable metrics. State support and limitations.
6. Audit `guide.html`; prior checklist included UDP flood + severity, `generate_traffic.py`, tests with >=90% coverage, dual-panel chart in `report.py`, Isolation Forest in `ml_detector.py`, CIC evaluation in `evaluate.py`, hybrid pipeline in `main.py`, Streamlit `app.py`, and dependencies (sklearn/streamlit/numpy). Confirm each from the actual repository.
7. Keep rule-based detection, packet-window Isolation Forest, supervised binary classification, and multiclass classification clearly distinguished in documentation.

## Safe cleanup and Git push

Run from the repository root in PowerShell:

```powershell
git status --short
git diff --stat
git diff
git ls-files
git branch --show-current
git remote -v
```

Inspect changes before staging. Do not blindly delete untracked files. Normally do not commit raw CIC CSVs, large PCAPs, generated `output/`, `.env`/credentials, virtual environments, caches, or model artifacts unless the team explicitly requires them. Check existing `.gitignore` before changing it. Typical patterns to consider:

```gitignore
__pycache__/
*.py[cod]
.pytest_cache/
.venv/
venv/
.env
.env.*
output/
data/cic-ids2017/*.csv
*.pcap
*.pcapng
```

Review the status after changing `.gitignore`. Then stage only reviewed source/docs files that actually exist, for example:

```powershell
git add detector.py main.py requirements.txt test_detector.py evaluate.py evaluate_supervised.py evaluate_binary.py evaluate_multiclass.py .gitignore HANDOFF_NETWORK_TRAFFIC_ANALYSIS.md
git diff --cached --stat
git diff --cached
python -m pytest -v
```

Adjust the add list to the real tree. If the staged diff is safe and tests pass:

```powershell
git commit -m "Document IDS implementation and evaluation experiments"
git push
```

If shared/protected branch, use a feature branch and PR per team convention. Do not claim a push succeeded until Git confirms it.

## Prompt for the next AI

> Take over this in-progress Network Traffic Analysis / IDS project. First inspect `guide.html`, README, the full repository, `git status`, and diffs. Do not rewrite blindly. Create a requirement checklist from the guide and map each requirement to code/tests. Run the tests and report the actual result. Preserve the rule-based detector, packet-window Isolation Forest, binary Random Forest, and multiclass Random Forest as distinct components unless a justified change is needed.
>
> The CIC-IDS2017 supervised experiments have poor cross-day generalization. A random row split gave ~0.99 validation F1, but threshold 0.763 yielded 0.71% PortScan detection and 0.19% DDoS detection on Friday. A Friday diagnostic showed DDoS precision 0.978 / recall 0.686 at threshold 0.05, but Friday has already been inspected and is not an untouched test. Do not tune and report metrics on the same test set. PortScan remains poorly separated by the current features. Multiclass 0% on Friday PortScan/DDoS happened because those exact labels were not present in training; this is an unseen-label issue, not a fair binary-vs-multiclass comparison.
>
> Establish a day-separated evaluation plan, normalize labels, fit preprocessing only on training, select thresholds only on validation, and use a new untouched test split/day for final metrics. Report per-attack precision/recall/F1 and confusion matrices, not accuracy alone. Investigate temporal/flow features for PortScan and distinguish known-class classification from unseen-attack/anomaly detection. Audit every `guide.html` requirement and mark implemented/partial/missing with evidence. Keep raw datasets, PCAPs, generated output, secrets, and environment files out of Git unless explicitly required. Make minimal tested changes and document limitations honestly.
