"""
app.py  —  Streamlit dashboard for the Network IDS
Run: streamlit run app.py
"""
import io
import tempfile
import streamlit as st
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from packet_parser import parse_pcap
from detector      import detect_all
from ml_detector   import train_model, detect_anomalies

st.set_page_config(page_title="Network IDS", page_icon="🛡️", layout="wide")

# ── Sidebar ───────────────────────────────────────────────────────
st.sidebar.title("🛡️ Network IDS")
use_ml      = st.sidebar.checkbox("Enable ML detector", value=True)
window_size = st.sidebar.slider("Time window (s)", 5, 30, 10)
st.sidebar.markdown("---")
st.sidebar.markdown("Upload a `.pcap` file to analyse traffic.")

# ── Main ──────────────────────────────────────────────────────────
st.title("Network Traffic Anomaly Detection")

uploaded = st.file_uploader("Upload a pcap file", type=["pcap", "pcapng"])

if uploaded is None:
    st.info("Upload a pcap file using the control above to begin analysis.")
    st.markdown("### Detection Capabilities")
    cap_df = pd.DataFrame({
        "Attack Type":     ["Port Scan", "SYN Flood", "ICMP Flood", "UDP Flood", "ML Anomaly"],
        "Method":          ["Rule", "Rule", "Rule", "Rule", "Isolation Forest"],
        "Threshold":       ["15 ports/10s", "100 SYN/10s", "50 ICMP/10s", "100 UDP/10s", "5% contamination"],
        "Severity Levels": ["LOW/MEDIUM/HIGH"] * 5,
    })
    st.dataframe(cap_df, use_container_width=True, hide_index=True)
    st.stop()

# ── Parse ─────────────────────────────────────────────────────────
with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
    tmp.write(uploaded.read())
    tmp_path = tmp.name

with st.spinner("Parsing packets …"):
    packets = parse_pcap(tmp_path)

if not packets:
    st.error("No packets could be parsed from this file.")
    st.stop()

# ── Detect ────────────────────────────────────────────────────────
with st.spinner("Running detectors …"):
    rule_alerts = detect_all(packets)
    ml_alerts   = []
    if use_ml:
        cutoff         = max(int(len(packets) * 0.3), 10)
        normal_packets = packets[:cutoff]
        try:
            model     = train_model(normal_packets)
            ml_alerts = detect_anomalies(model, packets)
        except ValueError as e:
            st.warning(f"ML detector skipped: {e}")

all_alerts = sorted(rule_alerts + ml_alerts, key=lambda a: a["time"])

# ── Metrics ───────────────────────────────────────────────────────
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Total Packets",  f"{len(packets):,}")
col2.metric("Total Alerts",   len(all_alerts))
col3.metric("Rule Alerts",    len(rule_alerts))
col4.metric("ML Alerts",      len(ml_alerts))
sev_counts = pd.Series([a.get("severity", "?") for a in all_alerts]).value_counts()
col5.metric("HIGH Severity",  int(sev_counts.get("HIGH", 0)))

# ── Chart ─────────────────────────────────────────────────────────
st.subheader("Traffic Overview")
from collections import defaultdict
from math import floor

PROTO_COLORS = {"TCP": "#4c72b0", "UDP": "#dd8452", "ICMP": "#55a868", "OTHER": "#c44e52"}
SEV_COLORS   = {"HIGH": "#d62728", "MEDIUM": "#ff7f0e", "LOW": "#f4d03f"}

def _bucket(pkts, win):
    counts = defaultdict(lambda: defaultdict(int))
    for p in pkts:
        w     = floor(p["time"] / win) * win
        proto = p["proto"] if p["proto"] in PROTO_COLORS else "OTHER"
        counts[w][proto] += 1
    return counts

counts  = _bucket(packets, window_size)
windows = sorted(counts)
x       = list(range(len(windows)))

fig, ax = plt.subplots(figsize=(12, 4))
bottom  = [0] * len(windows)
for proto, color in PROTO_COLORS.items():
    vals = [counts[w].get(proto, 0) for w in windows]
    ax.bar(x, vals, bottom=bottom, color=color, label=proto, width=0.7)
    bottom = [b + v for b, v in zip(bottom, vals)]

for alert in all_alerts:
    w_key = floor(alert["time"] / window_size) * window_size
    if w_key in windows:
        i     = windows.index(w_key)
        color = SEV_COLORS.get(alert.get("severity", "LOW"), "#999")
        ax.axvline(i, color=color, linewidth=1.5, linestyle="--", alpha=0.8)

ax.set_xticks(x[::max(1, len(x) // 12)])
ax.set_xticklabels([str(windows[i]) for i in x[::max(1, len(x) // 12)]], rotation=45, ha="right")
ax.set_xlabel(f"Time window (every {window_size}s)")
ax.set_ylabel("Packets")
ax.legend(loc="upper right")
ax.grid(axis="y", alpha=0.3)
plt.tight_layout()
st.pyplot(fig)
plt.close(fig)

# ── Alerts Table ──────────────────────────────────────────────────
st.subheader(f"Alerts ({len(all_alerts)})")

if all_alerts:
    df_a = pd.DataFrame(all_alerts)[["time", "type", "severity", "source", "target", "detail"]]

    def colour_sev(val):
        colors = {
            "HIGH":   "background-color:#ffd0d0",
            "MEDIUM": "background-color:#fff3cd",
            "LOW":    "background-color:#d4edda",
        }
        return colors.get(val, "")

    st.dataframe(
        df_a.style.map(colour_sev, subset=["severity"]),
        use_container_width=True,
        hide_index=True,
    )
    st.download_button(
        "⬇️ Download alerts CSV",
        df_a.to_csv(index=False),
        file_name="alerts.csv",
        mime="text/csv",
    )
else:
    st.success("No alerts detected in this traffic sample.")