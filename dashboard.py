"""SOC-style Streamlit dashboard:  py -m streamlit run dashboard.py"""

import sqlite3
from contextlib import closing
from datetime import datetime

import altair as alt
import pandas as pd
import streamlit as st

import db_logger
from db_logger import DB_PATH

st.set_page_config(page_title="DNS Threat Monitor", page_icon="🛡️", layout="wide",
                   initial_sidebar_state="expanded")

# --------------------------------------------------------------------------- #
# Look & feel
# --------------------------------------------------------------------------- #
SEVERITY_COLORS = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308",
                   "low": "#22c55e"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
ACCENT = "#38bdf8"

st.markdown("""
<style>
  .stApp { background: radial-gradient(circle at 20% 0%, #13213f 0%, #0b1220 45%, #070b14 100%); }
  [data-testid="stSidebar"] { background: #0a1020; border-right: 1px solid #1e293b; }
  [data-testid="stHeader"] { background: transparent; }
  .block-container { padding-top: 1.6rem; }
  h1, h2, h3, h4, p, label, span, div { color: #e2e8f0; }

  .hero { display:flex; justify-content:space-between; align-items:center;
          padding: 18px 24px; border-radius: 16px; margin-bottom: 18px;
          background: linear-gradient(120deg, rgba(56,189,248,.16), rgba(129,140,248,.10));
          border: 1px solid rgba(56,189,248,.25); }
  .hero h1 { margin:0; font-size: 1.9rem; letter-spacing: .3px; }
  .hero p  { margin: 4px 0 0; color:#94a3b8; font-size:.95rem; }
  .live { display:flex; align-items:center; gap:8px; font-weight:600; color:#4ade80; }
  .live .dot { width:10px; height:10px; border-radius:50%; background:#4ade80;
               box-shadow:0 0 0 0 rgba(74,222,128,.7); animation:pulse 1.6s infinite; }
  .live small { color:#94a3b8; font-weight:400; margin-left:6px; }
  @keyframes pulse { 0%{box-shadow:0 0 0 0 rgba(74,222,128,.7)}
                     70%{box-shadow:0 0 0 10px rgba(74,222,128,0)}
                     100%{box-shadow:0 0 0 0 rgba(74,222,128,0)} }

  .kpi { background: rgba(15,23,42,.85); border:1px solid #1e293b; border-radius:14px;
         padding:14px 16px; position:relative; overflow:hidden; }
  .kpi::before { content:""; position:absolute; left:0; top:0; bottom:0; width:4px;
                 background: var(--c); }
  .kpi .label { color:#94a3b8; font-size:.78rem; text-transform:uppercase; letter-spacing:.8px; }
  .kpi .value { font-size:1.9rem; font-weight:700; margin-top:2px; color: var(--c); }
  .kpi .icon  { position:absolute; right:14px; top:12px; font-size:1.4rem; opacity:.55; }

  .alert-card { border-radius:12px; padding:10px 14px; margin-bottom:8px;
                background: rgba(15,23,42,.85); border:1px solid #1e293b;
                border-left:4px solid var(--c); }
  .alert-card .top { display:flex; justify-content:space-between; font-size:.8rem; color:#94a3b8; }
  .alert-card .rule { font-weight:700; color: var(--c); }
  .alert-card .desc { font-size:.9rem; margin-top:3px; }
  .badge { padding:1px 8px; border-radius:999px; font-size:.7rem; font-weight:700;
           background: var(--c); color:#0b1220; text-transform:uppercase; }

  .stTabs [data-baseweb="tab-list"] { gap: 6px; }
  .stTabs [data-baseweb="tab"] { background: rgba(15,23,42,.7); border-radius:10px 10px 0 0;
                                 padding: 8px 18px; border:1px solid #1e293b; }
  .stTabs [aria-selected="true"] { background: rgba(56,189,248,.18); border-color: rgba(56,189,248,.5); }
  .section { font-size:1.05rem; font-weight:700; margin: 6px 0 8px; color:#cbd5e1; }
</style>
""", unsafe_allow_html=True)


def _stretch():
    """Full-width keyword for both older and newer Streamlit versions."""
    major, minor = (int(x) for x in st.__version__.split(".")[:2])
    return {"width": "stretch"} if (major, minor) >= (1, 46) else {"use_container_width": True}


STRETCH = _stretch()


def read(query):
    with closing(sqlite3.connect(DB_PATH)) as conn:
        return pd.read_sql_query(query, conn)


def kpi(col, label, value, color, icon):
    col.markdown(f"""<div class="kpi" style="--c:{color}">
        <div class="icon">{icon}</div><div class="label">{label}</div>
        <div class="value">{value:,}</div></div>""", unsafe_allow_html=True)


def severity_style(value):
    color = SEVERITY_COLORS.get(str(value).lower())
    return f"background-color:{color}; color:#0b1220; font-weight:700" if color else ""


def chart_theme(chart):
    return (chart.configure(background="transparent")
            .configure_axis(labelColor="#94a3b8", titleColor="#94a3b8",
                            gridColor="#1e293b", domainColor="#334155")
            .configure_legend(labelColor="#cbd5e1", titleColor="#cbd5e1", orient="top")
            .configure_view(strokeWidth=0))


# --------------------------------------------------------------------------- #
# Sidebar: reset button
# --------------------------------------------------------------------------- #
@st.dialog("Reset all data?")
def confirm_reset():
    st.write("This deletes **all DNS queries and alerts** from the database. "
             "A running sniffer / lab server also clears its detection state within "
             "a few seconds, so the demo can be run again from scratch.")
    clear_ti = st.checkbox("Also clear the threat-intel cache (uses API quota again)")
    left, right = st.columns(2)
    if left.button("🗑️ Yes, reset", type="primary", **STRETCH):
        db_logger.init_db()
        db_logger.reset_data(clear_ti_cache=clear_ti)
        st.session_state["reset_done"] = datetime.now().strftime("%H:%M:%S")
        st.rerun()
    if right.button("Cancel", **STRETCH):
        st.rerun()


with st.sidebar:
    st.markdown("## 🛡️ DNS Threat Monitor")
    st.caption("Bumblebee case study · DGA · C2 · Tunneling")
    st.divider()
    st.markdown("#### Controls")
    if st.button("🔄 Reset queries & alerts", type="primary", **STRETCH):
        confirm_reset()
    if "reset_done" in st.session_state:
        st.success(f"Data reset at {st.session_state['reset_done']}")
    st.divider()
    st.markdown("#### Severity legend")
    for name, color in SEVERITY_COLORS.items():
        st.markdown(f'<span class="badge" style="--c:{color}">{name}</span>',
                    unsafe_allow_html=True)
    st.divider()
    st.caption("Auto-refresh every 5 seconds")


# --------------------------------------------------------------------------- #
# Main view
# --------------------------------------------------------------------------- #
@st.fragment(run_every="5s")
def show_dashboard():
    now = datetime.now().strftime("%H:%M:%S")
    st.markdown(f"""<div class="hero"><div>
        <h1>🛡️ DNS & DGA Threat Monitor</h1>
        <p>Real-time DNS monitoring · DGA detection · C2 beaconing · DNS tunneling ·
           VirusTotal & abuse.ch ThreatFox</p></div>
        <div class="live"><span class="dot"></span>LIVE<small>updated {now}</small></div>
        </div>""", unsafe_allow_html=True)

    if not DB_PATH.exists():
        st.info("Waiting for data - start `sniffer.py` or `dns_server.py`.")
        return
    try:
        db_logger.init_db()
        events = read("SELECT * FROM dns_events ORDER BY id DESC LIMIT 3000")
        alerts = read("SELECT * FROM alerts ORDER BY id DESC LIMIT 1000")
        per_ip = read("""
            SELECT client_ip AS host, COUNT(*) AS queries, SUM(suspicious) AS dga_like,
                   SUM(dns_result = 'NXDOMAIN') AS nxdomain,
                   COUNT(DISTINCT domain) AS unique_domains, MAX(timestamp) AS last_seen
            FROM dns_events GROUP BY client_ip ORDER BY dga_like DESC, queries DESC""")
        ti = read("""SELECT indicator, source, kind, summary,
                            datetime(fetched_at, 'unixepoch', 'localtime') AS checked
                     FROM ti_cache WHERE malicious = 1 ORDER BY fetched_at DESC""")
        totals = read("""SELECT COUNT(*) AS total, COALESCE(SUM(suspicious), 0) AS dga,
                                COALESCE(SUM(dns_result = 'NXDOMAIN'), 0) AS nx,
                                COUNT(DISTINCT client_ip) AS hosts FROM dns_events""").iloc[0]
    except Exception as error:
        st.error(f"Cannot read database: {error}")
        return

    critical = int((alerts["severity"] == "critical").sum()) if not alerts.empty else 0
    cols = st.columns(6)
    kpi(cols[0], "DNS queries", int(totals["total"]), ACCENT, "📡")
    kpi(cols[1], "DGA-like", int(totals["dga"]), "#a78bfa", "🎲")
    kpi(cols[2], "NXDOMAIN", int(totals["nx"]), "#eab308", "❓")
    kpi(cols[3], "Alerts", len(alerts), "#f97316", "🚨")
    kpi(cols[4], "Critical", critical, "#ef4444", "☠️")
    kpi(cols[5], "Hosts", int(totals["hosts"]), "#4ade80", "💻")
    st.write("")

    tab_overview, tab_alerts, tab_hosts, tab_ti, tab_dns = st.tabs(
        ["📊 Overview", f"🚨 Alerts ({len(alerts)})", "💻 Hosts",
         f"🧪 Threat Intel ({len(ti)})", "📡 DNS Queries"])

    if not alerts.empty:
        alerts["order"] = alerts["severity"].map(SEVERITY_ORDER)
        alerts["time"] = pd.to_datetime(alerts["timestamp"], utc=True, errors="coerce") \
            .dt.tz_convert(None)

    # ---- Overview -------------------------------------------------------
    with tab_overview:
        left, right = st.columns([2, 1])
        with left:
            st.markdown('<div class="section">DNS traffic per minute</div>',
                        unsafe_allow_html=True)
            if events.empty:
                st.info("No DNS traffic yet.")
            else:
                ev = events.copy()
                ev["time"] = pd.to_datetime(ev["timestamp"], utc=True, errors="coerce")
                ev = ev.dropna(subset=["time"])
                ev["minute"] = ev["time"].dt.tz_convert(None).dt.floor("min")
                traffic = ev.groupby("minute").agg(
                    Queries=("id", "count"), DGA_like=("suspicious", "sum"),
                    NXDOMAIN=("dns_result", lambda s: int((s == "NXDOMAIN").sum()))
                ).reset_index().melt("minute", var_name="series", value_name="count")
                chart = alt.Chart(traffic).mark_area(opacity=.35, line=True,
                                                     interpolate="monotone").encode(
                    x=alt.X("minute:T", title=None),
                    y=alt.Y("count:Q", title="queries", stack=None),
                    color=alt.Color("series:N", title=None, scale=alt.Scale(
                        domain=["Queries", "DGA_like", "NXDOMAIN"],
                        range=[ACCENT, "#a78bfa", "#eab308"])),
                    tooltip=["minute:T", "series:N", "count:Q"]).properties(height=300)
                st.altair_chart(chart_theme(chart), **STRETCH)
        with right:
            st.markdown('<div class="section">Alerts by rule</div>', unsafe_allow_html=True)
            if alerts.empty:
                st.success("✅ No alerts - traffic looks normal.")
            else:
                by_rule = (alerts.groupby(["rule", "severity"]).size()
                           .reset_index(name="count"))
                chart = alt.Chart(by_rule).mark_bar(cornerRadiusEnd=5).encode(
                    y=alt.Y("rule:N", sort="-x", title=None),
                    x=alt.X("count:Q", title=None),
                    color=alt.Color("severity:N", legend=None, scale=alt.Scale(
                        domain=list(SEVERITY_COLORS), range=list(SEVERITY_COLORS.values()))),
                    tooltip=["rule", "severity", "count"]).properties(height=300)
                st.altair_chart(chart_theme(chart), **STRETCH)

        st.markdown('<div class="section">Latest high-priority alerts</div>',
                    unsafe_allow_html=True)
        top = alerts[alerts["severity"].isin(["critical", "high"])].head(6) \
            if not alerts.empty else alerts
        if top.empty:
            st.caption("No critical or high alerts.")
        else:
            grid = st.columns(2)
            for i, (_, a) in enumerate(top.iterrows()):
                color = SEVERITY_COLORS.get(a["severity"], ACCENT)
                when = a["time"].strftime("%H:%M:%S") if pd.notna(a["time"]) else ""
                grid[i % 2].markdown(f"""<div class="alert-card" style="--c:{color}">
                    <div class="top"><span class="rule">{a['rule']}</span>
                    <span><span class="badge" style="--c:{color}">{a['severity']}</span>
                    &nbsp;{when} UTC</span></div>
                    <div class="desc">💻 <b>{a['client_ip']}</b> → <code>{a['indicator']}</code></div>
                    <div class="desc" style="color:#94a3b8">{a['description']}</div>
                    </div>""", unsafe_allow_html=True)

    # ---- Alerts ---------------------------------------------------------
    with tab_alerts:
        if alerts.empty:
            st.success("✅ No alerts.")
        else:
            c1, c2 = st.columns([1, 2])
            severities = c1.multiselect("Severity", list(SEVERITY_COLORS),
                                        default=list(SEVERITY_COLORS), key="sev_filter")
            rules = c2.multiselect("Rule", sorted(alerts["rule"].unique()), key="rule_filter")
            view = alerts[alerts["severity"].isin(severities)]
            if rules:
                view = view[view["rule"].isin(rules)]
            view = view.sort_values(["order", "id"], ascending=[True, False])[
                ["timestamp", "severity", "rule", "client_ip", "indicator",
                 "description", "mitre"]]
            st.dataframe(
                view.style.map(severity_style, subset=["severity"]),
                hide_index=True, height=520, **STRETCH,
                column_config={
                    "timestamp": st.column_config.TextColumn("Time (UTC)", width="small"),
                    "severity": st.column_config.TextColumn("Severity", width="small"),
                    "rule": "Rule", "client_ip": "Host", "indicator": "Indicator",
                    "description": st.column_config.TextColumn("Description", width="large"),
                    "mitre": "MITRE ATT&CK"})

    # ---- Hosts ----------------------------------------------------------
    with tab_hosts:
        if per_ip.empty:
            st.info("No hosts seen yet.")
        else:
            if not alerts.empty:
                counts = alerts.groupby("client_ip").agg(
                    alerts=("id", "count"),
                    worst=("order", "min")).reset_index().rename(columns={"client_ip": "host"})
                per_ip = per_ip.merge(counts, on="host", how="left")
                inverse = {v: k for k, v in SEVERITY_ORDER.items()}
                per_ip["worst"] = per_ip["worst"].map(inverse).fillna("none")
                per_ip["alerts"] = per_ip["alerts"].fillna(0).astype(int)
            else:
                per_ip["alerts"], per_ip["worst"] = 0, "none"
            per_ip["dga_ratio"] = (per_ip["dga_like"] / per_ip["queries"]).fillna(0)
            st.dataframe(
                per_ip[["host", "worst", "alerts", "queries", "dga_like", "dga_ratio",
                        "nxdomain", "unique_domains", "last_seen"]]
                .style.map(severity_style, subset=["worst"]),
                hide_index=True, **STRETCH,
                column_config={
                    "host": "Host (IP)", "worst": "Worst severity", "alerts": "Alerts",
                    "queries": "Queries", "dga_like": "DGA-like",
                    "dga_ratio": st.column_config.ProgressColumn(
                        "DGA ratio", min_value=0.0, max_value=1.0, format="%.2f"),
                    "nxdomain": "NXDOMAIN", "unique_domains": "Unique domains",
                    "last_seen": "Last seen (UTC)"})

    # ---- Threat intelligence -------------------------------------------
    with tab_ti:
        if ti.empty:
            st.info("No indicator has been confirmed malicious by VirusTotal / ThreatFox yet. "
                    "Lookups need API keys in `.env`.")
        else:
            st.dataframe(ti, hide_index=True, **STRETCH, column_config={
                "indicator": "Indicator", "source": "Source", "kind": "Type",
                "summary": st.column_config.TextColumn("Verdict", width="large"),
                "checked": "Checked at"})

    # ---- DNS queries ----------------------------------------------------
    with tab_dns:
        if events.empty:
            st.info("No DNS queries yet.")
        else:
            c1, c2 = st.columns([1, 2])
            status = c1.selectbox("Show", ["All", "DGA-like", "NXDOMAIN", "Triggered alert"],
                                  key="status_filter")
            search = c2.text_input("Search domain / host", key="search",
                                   placeholder="e.g. .life or 172.19.")
            view = events
            if status == "DGA-like":
                view = view[view["suspicious"] == 1]
            elif status == "NXDOMAIN":
                view = view[view["dns_result"] == "NXDOMAIN"]
            elif status == "Triggered alert":
                view = view[view["alert"] == 1]
            if search:
                mask = (view["domain"].str.contains(search, case=False, regex=False)
                        | view["client_ip"].str.contains(search, case=False, regex=False))
                view = view[mask]
            st.dataframe(
                view[["timestamp", "client_ip", "domain", "query_type", "dns_result",
                      "answers", "score", "source"]].head(500),
                hide_index=True, height=520, **STRETCH,
                column_config={
                    "timestamp": "Time (UTC)", "client_ip": "Host", "domain": "Domain",
                    "query_type": "Type", "dns_result": "Result", "answers": "Resolved to",
                    "score": st.column_config.ProgressColumn(
                        "DGA score", min_value=0.0, max_value=1.0, format="%.2f"),
                    "source": "Source"})


show_dashboard()
