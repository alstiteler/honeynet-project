"""Honeypot Log Collector dashboard (runs on the private log collector).

How it works (4 parts):
  1. Tailer     - remembers how far it has read in each log file, reads only new lines.
  2. Parser     - strips any syslog prefix, parses JSON, counts+skips bad lines.
  3. Normalizer - Cowrie and OpenCanary events -> one common shape.
  4. UI         - Streamlit fragment re-draws every few seconds. No database.

Config (environment variables, all optional):
  LOG_FILES    comma-separated paths   default: the two files below
  EXCLUDE_IPS  comma-separated IPs to ignore (your own probes)  default: 10.0.1.242
  DISPLAY_TZ   default timezone name   default: America/New_York
"""
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from zoneinfo import available_timezones

import pandas as pd
import plotly.express as px
import streamlit as st

LOG_FILES = [p.strip() for p in os.environ.get(
    "LOG_FILES",
    "/var/log/honeypot/cowrie.json,/var/log/honeypot/opencanary.json").split(",") if p.strip()]
EXCLUDE_IPS = {i.strip() for i in os.environ.get("EXCLUDE_IPS", "10.0.1.242").split(",") if i.strip()}
DEFAULT_TZ = os.environ.get("DISPLAY_TZ", "America/New_York")
NC = "Not captured"
SERVICES = {"cowrie": "Cowrie SSH :2222", "http": "OpenCanary HTTP :80",
            "ftp": "OpenCanary FTP :21", "other": "Other"}
# OpenCanary numeric log types (verify against your own samples)
CANARY_TYPES = {2000: "FTP login attempt", 3000: "HTTP GET", 3001: "HTTP POST login attempt",
                1001: "OpenCanary message", 1000: "OpenCanary boot"}


# ---------------------------------------------------------------- 1. TAILER
class Tailer:
    """Reads only new complete lines; handles rotation/truncation and half-written lines."""

    def __init__(self, path):
        self.path, self.pos, self.inode, self.buf = path, 0, None, b""
        self.exists = False

    def read_new(self):
        try:
            st_ = os.stat(self.path)
        except OSError:
            self.exists = False
            return []
        self.exists = True
        if st_.st_ino != self.inode or st_.st_size < self.pos:   # rotated or truncated
            self.inode, self.pos, self.buf = st_.st_ino, 0, b""
        try:
            with open(self.path, "rb") as f:
                f.seek(self.pos)
                data = f.read()
        except OSError:
            return []
        self.pos += len(data)
        lines = (self.buf + data).split(b"\n")
        self.buf = lines.pop()               # last piece may be incomplete: keep for next time
        return [l.decode("utf-8", "replace") for l in lines]


# ------------------------------------------------------------ 3. NORMALIZER
def _base():
    return dict(ts=None, service="other", kind=None, src_ip=None, username=None, password=None,
                command=None, method=None, path=None, details=None, dst_port=None,
                result=None, session=None)


def _cowrie(o):
    e, eid = _base(), str(o.get("eventid"))
    e.update(service="cowrie", kind=eid, ts=o.get("timestamp"), src_ip=o.get("src_ip"),
             username=o.get("username"), password=o.get("password"), session=o.get("session"),
             dst_port=o.get("dst_port"))
    if eid == "cowrie.command.input":
        e["command"] = o.get("input")
    if eid == "cowrie.login.success":
        e["result"] = "success"
    elif eid == "cowrie.login.failed":
        e["result"] = "failed"
    extra = {k: o[k] for k in ("version", "fingerprint", "url", "outfile") if k in o}
    e["details"] = "; ".join(f"{k}: {v}" for k, v in extra.items()) or None
    return e


def _canary(o):
    e = _base()
    ld = o.get("logdata") if isinstance(o.get("logdata"), dict) else {}
    lt, port = o.get("logtype"), o.get("dst_port")
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = None
    svc = "ftp" if (lt == 2000 or port == 21) else "http" if (lt in (3000, 3001) or port == 80) else "other"
    e.update(service=svc, kind=CANARY_TYPES.get(lt, f"logtype {lt}"), ts=o.get("utc_time"),
             src_ip=o.get("src_host") or None, dst_port=port,
             username=ld.get("USERNAME"), password=ld.get("PASSWORD"),
             path=ld.get("PATH"), method={3000: "GET", 3001: "POST"}.get(lt))
    skip = {"PATH", "USERNAME", "PASSWORD"}                  # never put passwords in details
    e["details"] = "; ".join(f"{k}: {v}" for k, v in ld.items() if k not in skip) or None
    return e


def normalize(o):
    if "eventid" in o:
        return _cowrie(o)
    if "logtype" in o or "logdata" in o:
        return _canary(o)
    return None


# ------------------------------------------------------- 2. PARSER + STORE
class Store:
    def __init__(self, paths):
        self.lock = threading.Lock()
        self.tailers = [Tailer(p) for p in paths]
        self.events, self.seen = [], set()
        self.bad = self.dups = self.seq = 0

    def _ingest(self, line):
        line = line.strip()
        i = line.find("{")                       # skip any syslog prefix
        if i < 0:
            if line:
                self.bad += 1
            return
        payload = line[i:]
        h = hashlib.sha1(payload.encode("utf-8", "replace")).hexdigest()
        if h in self.seen:                       # rsyslog resend / replay safety net
            self.dups += 1
            return
        try:
            obj, _ = json.JSONDecoder().raw_decode(payload)
        except ValueError:
            self.bad += 1
            return
        ev = normalize(obj) if isinstance(obj, dict) else None
        if ev is None:
            self.bad += 1
            return
        self.seen.add(h)
        self.seq += 1
        ev["seq"], ev["raw"] = self.seq, obj
        self.events.append(ev)

    def update(self):
        with self.lock:
            for t in self.tailers:
                for line in t.read_new():
                    self._ingest(line)
            return list(self.events)

    def file_status(self):
        return [(t.path, t.exists) for t in self.tailers]


@st.cache_resource
def get_store():
    return Store(LOG_FILES)


# ----------------------------------------------------------------- helpers
def mask(p):
    if p is None or p != p:
        return None
    s = str(p)
    return "•" * min(len(s), 16) + f" ({len(s)})"


def ago(sec):
    sec = int(max(sec, 0))
    return f"{sec}s ago" if sec < 60 else f"{sec // 60}m ago" if sec < 3600 else \
        f"{sec // 3600}h ago" if sec < 86400 else f"{sec // 86400}d ago"


def stretch(fn, *a, **k):
    try:
        return fn(*a, width="stretch", **k)
    except Exception:
        return fn(*a, use_container_width=True, **k)


def build_df(events, tz, use_utc):
    df = pd.DataFrame(events)
    if df.empty:
        return df
    df = df[~df["src_ip"].isin(EXCLUDE_IPS)].copy()
    df["ts"] = pd.to_datetime(df["ts"], utc=True, errors="coerce", format="mixed")
    shown = df["ts"] if use_utc else df["ts"].dt.tz_convert(tz)
    df["time"] = shown.dt.strftime("%Y-%m-%d %H:%M:%S")
    df["pw"] = df["password"].map(mask)
    return df.sort_values(["ts", "seq"], ascending=False, na_position="last")


def table(d, cols, names, new_seq, n=200):
    d = d.head(n)
    flag = d["seq"] > new_seq
    out = d[cols].fillna(NC).astype(str)
    out.columns = names
    styled = out.style.apply(
        lambda r: ["background-color:#0e3a52"] * len(r) if flag.loc[r.name] else [""] * len(r), axis=1)
    stretch(st.dataframe, styled, hide_index=True)


def barh(labels, values, title):
    fig = px.bar(x=list(values), y=list(labels), orientation="h", title=title)
    fig.update_layout(template="plotly_dark", height=280, margin=dict(l=0, r=10, t=40, b=0),
                      yaxis=dict(autorange="reversed", title=None), xaxis_title=None,
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
    stretch(st.plotly_chart, fig, key=f"chart_{title}")


def status(df_all, svc, files_ok):
    if not files_ok:
        return "⚠ log file not found"
    sub = df_all[df_all["service"] == svc]["ts"].dropna()
    if sub.empty:
        return "No events yet"
    age = (datetime.now(timezone.utc) - sub.max()).total_seconds()
    return f"{'ACTIVE' if age < 600 else 'QUIET'} · last event {ago(age)}"


def summary(r):
    if r.service == "cowrie":
        if r.command:
            return f"command: {r.command}"
        if r.result:
            return f"login {r.result}: {r.username}"
        return str(r.kind).replace("cowrie.", "")
    if r.service == "http":
        return f"{r.method or ''} {r.path or ''}".strip() or str(r.kind)
    if r.service == "ftp":
        return f"FTP login attempt: {r.username or NC}"
    return str(r.kind)


# ---------------------------------------------------------------------- UI
st.set_page_config(page_title="Honeypot Log Collector", page_icon="🛡️", layout="wide", initial_sidebar_state="collapsed")
st.markdown("""<style>
:root { color-scheme: dark; }
.stApp { background: radial-gradient(ellipse at 12% 0%, #10243b 0%, #080e19 48%, #070b13 100%); }
.block-container { padding-top: 2.5rem; padding-bottom: 2.5rem; max-width: 1600px; }
[data-testid="stHeader"] { background: rgba(7,11,19,.85); }
[data-testid="stSidebar"] { background: #0b1422; border-right: 1px solid #1b3850; }
[data-testid="stMetric"] {
  background: linear-gradient(145deg, rgba(16,35,55,.96), rgba(10,20,34,.96));
  border: 1px solid #1d4962; border-radius: 10px; padding: 10px 12px;
  box-shadow: 0 5px 22px rgba(0,0,0,.18);
}
[data-testid="stMetricLabel"] { color: #8faec2; font-size: .74rem; }
[data-testid="stMetricValue"] { color: #e8f7ff; font-size: 1.45rem; }
h1, h2, h3 { letter-spacing: .02em; }
h1 { color: #e9f7ff; }
h2, h3 { color: #bfeaff; }
div[data-testid="stDataFrame"] { border: 1px solid #1b4058; border-radius: 10px; overflow: hidden; }
.stCaption { color: #8ba5b8; }
hr { border-color: #1b3850; }
div[data-testid="stAlert"] { border-radius: 10px; }
</style>""", unsafe_allow_html=True)

store = get_store()
with st.sidebar:
    st.header("Controls")
    tzs = sorted(available_timezones())
    tz = st.selectbox("Display timezone", tzs, index=tzs.index(DEFAULT_TZ) if DEFAULT_TZ in tzs else 0)
    use_utc = st.toggle("Show UTC instead", value=False)
    reveal = st.toggle("Reveal passwords", value=False)
    if reveal:
        st.warning("Passwords are visible. Do not screen-share sensitive data.")
    svc_sel = st.multiselect("Service", list(SERVICES), default=["cowrie", "http", "ftp", "other"],
                             format_func=SERVICES.get)
    ip_sel = st.text_input("Source IP (exact, optional)")
    query = st.text_input("Search")
    refresh = st.slider("Refresh every (s)", 2, 15, 3)
    st.caption(f"Ignoring IPs: {', '.join(sorted(EXCLUDE_IPS)) or 'none'}")


def dashboard():
    events = store.update()
    df_all = build_df(events, tz, use_utc)
    st.markdown(
        "<div style='display:flex;align-items:center;gap:12px;margin-bottom:2px'>"
        "<span style='font-size:2rem'>🛡️</span>"
        "<span style='font-size:2rem;font-weight:750;letter-spacing:.04em;color:#e8f7ff'>HONEYPOT LOG COLLECTOR</span>"
        "<span style='margin-left:auto;border:1px solid #1d765b;background:#0c3029;color:#69e0b5;"
        "padding:5px 11px;border-radius:20px;font-size:.78rem;font-weight:700'>● LIVE MONITORING</span></div>",
        unsafe_allow_html=True)
    st.caption("CENTRALIZED HONEYPOT MONITORING  ·  COWRIE SSH  ·  OPENCANARY  ·  AWS")
    fs = store.file_status()
    st.caption("DATA SOURCES  ·  " + "  ·  ".join(
        f"{p} {'🟢' if ok else '🔴 NOT FOUND'}" for p, ok in fs))
    if df_all.empty:
        st.info("No events parsed yet. Check LOG_FILES paths and that the honeypot is forwarding.")
        return

    # High-level monitoring metrics. Authentication outcomes remain in the credential table only.
    c = df_all[df_all["service"] == "cowrie"]
    k = st.columns(5)
    metrics = [
        ("SSH CONNECTIONS", int((c["kind"] == "cowrie.session.connect").sum())),
        ("UNIQUE SOURCE IPs", int(df_all["src_ip"].nunique())),
        ("LOGIN ATTEMPTS", int(c["result"].notna().sum())),
        ("COMMANDS CAPTURED", int((c["kind"] == "cowrie.command.input").sum())),
        ("HTTP REQUESTS", int((df_all["service"] == "http").sum())),
    ]
    for col, (lab, val) in zip(k, metrics):
        col.metric(lab, f"{val:,}")

    # Filters
    df = df_all[df_all["service"].isin(svc_sel)]
    if ip_sel.strip():
        df = df[df["src_ip"] == ip_sel.strip()]
    if query.strip():
        cols = ["src_ip", "username", "command", "path", "session", "details", "kind"]
        hay = df[cols].fillna("").astype(str).agg(" ".join, axis=1)
        df = df[hay.str.contains(query.strip(), case=False, regex=False)]

    prev = st.session_state.get("seen_seq", 0)       # rows newer than last render are highlighted
    st.session_state["seen_seq"] = int(df_all["seq"].max())
    pw = "password" if reveal else "pw"
    df = df.assign(pw_show=df[pw])

    st.subheader("LIVE ACTIVITY FEED")
    # Hide authentication outcome events and command.failed events from the general feed.
    # Credentials are shown in their own table; each entered command appears only once.
    feed = df[~df["kind"].isin(["cowrie.login.success", "cowrie.login.failed", "cowrie.command.failed"])].head(100).copy()
    feed["service_name"] = feed["service"].map(SERVICES)
    feed["summary"] = feed.apply(summary, axis=1)
    table(feed, ["time", "service_name", "src_ip", "summary"],
          ["Time", "Service", "Source IP", "Command / Activity"], prev, 100)

    left, right = st.columns([3, 2])
    with left:
        cd = df[df["service"] == "cowrie"]
        cw = df_all[df_all["service"] == "cowrie"]
        st.subheader("COWRIE SSH  /  PORT 2222")
        st.caption(status(df_all, "cowrie", any(ok_ for _, ok_ in fs)))
        a, b, c3 = st.columns(3)
        a.metric("Connections", int((cw["kind"] == "cowrie.session.connect").sum()))
        b.metric("Unique IPs", cw["src_ip"].nunique())
        c3.metric("Login attempts", int(cw["result"].notna().sum()))

        st.markdown("#### Captured credentials")
        creds = cd[cd["kind"].isin(["cowrie.login.success", "cowrie.login.failed"])].copy()
        creds["auth_result"] = creds["result"].str.upper()
        table(creds, ["time", "src_ip", "username", "pw_show", "auth_result", "session"],
              ["Time", "Source IP", "Username", "Attempted password", "Auth result", "Session"], prev, 100)

    with right:
        h = df[df["service"] == "http"]
        hw = df_all[df_all["service"] == "http"]
        st.subheader("OpenCanary HTTP · :80")
        st.caption(status(df_all, "http", any(ok_ for _, ok_ in fs)))
        a, b = st.columns(2)
        a.metric("Requests", len(hw))
        b.metric("Unique IPs", hw["src_ip"].nunique())
        table(h, ["time", "src_ip", "username", "pw_show", "method", "path", "details", "dst_port"],
              ["Time", "Source IP", "Username", "Attempted password", "Method", "Path", "Details", "Dest port"], prev, 100)
        f = df[df["service"] == "ftp"]
        fw = df_all[df_all["service"] == "ftp"]
        st.subheader("OpenCanary FTP · :21")
        st.caption(status(df_all, "ftp", any(ok_ for _, ok_ in fs)))
        a, b = st.columns(2)
        a.metric("Connections", len(fw))
        b.metric("Login attempts", int(fw["username"].notna().sum()))
        table(f, ["time", "src_ip", "username", "pw_show", "result", "kind"],
              ["Time", "Source IP", "Username", "Password", "Result", "Event"], prev, 100)

    st.subheader("ATTACKER ACTIVITY ANALYSIS")
    r1 = st.columns(4)
    with r1[0]:
        t = df["src_ip"].value_counts().head(8)
        barh(t.index, t.values, "Top source IPs")
    with r1[1]:
        t = df["username"].dropna().value_counts().head(8)
        barh(t.index, t.values, "Top usernames")
    with r1[2]:
        t = df["password"].dropna().value_counts().head(8)
        labels = list(t.index) if reveal else [f"Password #{i + 1} ({len(p)} chars)" for i, p in enumerate(t.index)]
        barh(labels, t.values, "Top passwords" + ("" if reveal else " (masked)"))
    with r1[3]:
        t = df["command"].dropna().value_counts().head(8)
        barh(t.index, t.values, "Top commands")

    r2 = st.columns([2, 1])
    with r2[0]:
        d = df.dropna(subset=["ts"])
        if not d.empty:
            span = d["ts"].max() - d["ts"].min()
            freq = "1min" if span < pd.Timedelta(hours=3) else "15min" if span < pd.Timedelta(days=2) else "1h"
            g = d.groupby([pd.Grouper(key="ts", freq=freq), "service"]).size().reset_index(name="events")
            fig = px.bar(g, x="ts", y="events", color="service", title=f"Activity over time ({freq} buckets)")
            fig.update_layout(template="plotly_dark", height=300, margin=dict(l=0, r=10, t=40, b=0),
                              paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
            stretch(st.plotly_chart, fig, key="chart_time")
    with r2[1]:
        st.metric("Unique SSH sessions", df.loc[df["service"] == "cowrie", "session"].nunique())
        st.metric("Captured credentials", int(df.loc[
            df["kind"].isin(["cowrie.login.success", "cowrie.login.failed"]), "username"
        ].notna().sum()))

    st.subheader("SESSION REPLAY  /  COMMAND HISTORY")
    cmds = df_all[(df_all["service"] == "cowrie") & df_all["command"].notna()]
    sessions = cmds["session"].dropna().unique().tolist()
    if sessions:
        sid = st.selectbox("Session ID", sessions, key="replay")
        s = cmds[cmds["session"] == sid].sort_values(["ts", "seq"])
        st.caption(f"Source IP: {s['src_ip'].iloc[0]}")
        s = s.assign(n=range(1, len(s) + 1))
        table(s, ["n", "time", "command"], ["#", "Time", "Command entered"], prev)
    else:
        st.caption("No commands recorded yet.")

    st.subheader("RAW EVENT INSPECTOR")
    recent = df.head(200)
    if not recent.empty:
        opts = {int(r.seq): f"{r.time} | {SERVICES[r.service]} | {r.src_ip or NC} | {summary(r)}"
                for r in recent.itertuples()}
        pick = st.selectbox("Event", list(opts), format_func=opts.get, key="inspect")
        raw = dict(next(e for e in events if e["seq"] == pick)["raw"])
        if not reveal:
            for key in list(raw):
                if "pass" in key.lower():
                    raw[key] = "•••• (hidden)"
            if isinstance(raw.get("logdata"), dict):
                raw["logdata"] = {k: ("•••• (hidden)" if "pass" in k.lower() else v)
                                  for k, v in raw["logdata"].items()}
        st.json(raw)

    st.caption(f"Parsed {len(events):,} events · malformed/unrecognised lines skipped: {store.bad} · "
               f"duplicates skipped: {store.dups}")


st.fragment(run_every=refresh)(dashboard)()
