import io
import re
from collections import defaultdict
from datetime import datetime

import streamlit as st
import pandas as pd
import numpy as np

st.set_page_config(page_title="SIEM Log Analyzer", layout="wide")

st.title("SIEM Log Analyzer")
st.write("Upload a SIEM log file (CSV, JSON lines, or plain text/syslog-like) to analyze and visualize security events.")


@st.cache_data
def detect_format_and_read(uploaded_file) -> tuple[pd.DataFrame, list]:
    """Detect simple formats and return a DataFrame and list of raw lines.

    Returns dataframe with at least a 'raw' column when structured parsing fails.
    """
    raw = uploaded_file.read()
    # try decode
    try:
        text = raw.decode('utf-8', errors='replace')
    except AttributeError:
        # already bytes-like? convert to str
        text = str(raw)

    # If looks like CSV header
    first_chunk = text.strip().splitlines()[:5]
    # try CSV
    if '\n' in text and (',' in first_chunk[0] or first_chunk[0].count(',') >= 1):
        try:
            df = pd.read_csv(io.StringIO(text))
            if df.empty:
                raise ValueError
            # keep raw
            df['raw'] = df.apply(lambda r: ','.join([str(x) for x in r.tolist()]), axis=1)
            return df, text.splitlines()
        except Exception:
            pass

    # try json lines
    if text.lstrip().startswith('{') or '\n{'.encode().decode('utf-8') in text:
        try:
            lines = [l for l in text.splitlines() if l.strip()]
            objs = [pd.json.loads(l) if isinstance(l, str) else {} for l in lines]
        except Exception:
            objs = []
        try:
            if objs:
                df = pd.DataFrame(objs)
                df['raw'] = lines
                return df, lines
        except Exception:
            pass

    # fallback: plain text / syslog-like
    lines = text.splitlines()
    df = pd.DataFrame({'raw': lines})
    return df, lines


IP_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")


def extract_fields_from_raw(df: pd.DataFrame) -> pd.DataFrame:
    """Try to extract timestamp, src_ip, user, severity, message from a raw text column."""
    raws = df['raw'].fillna('').astype(str)

    ts_list = []
    ips = []
    users = []
    sev = []
    msgs = []

    # basic syslog timestamp detection (e.g., 'Dec 12 10:11:12') or ISO
    for line in raws:
        # timestamp
        t = None
        # ISO-like
        iso_match = re.search(r"(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)", line)
        if iso_match:
            try:
                t = pd.to_datetime(iso_match.group(1), utc=False, errors='coerce')
            except Exception:
                t = None

        if t is None:
            # syslog like 'Dec 12 10:11:12'
            syslog_match = re.match(r"([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})", line)
            if syslog_match:
                try:
                    t = pd.to_datetime(syslog_match.group(1), format='%b %d %H:%M:%S', errors='coerce')
                except Exception:
                    t = None

        ts_list.append(t)

        # ip
        ipm = IP_RE.search(line)
        ips.append(ipm.group(0) if ipm else None)

        # user
        userm = re.search(r"user(?:name)?\s*[:=]\s*(\S+)|for\s+user\s+(\S+)|user=?(\S+)", line, re.I)
        user = None
        if userm:
            for g in userm.groups():
                if g:
                    user = g.strip("'\".,")
                    break
        users.append(user)

        # severity heuristics
        if re.search(r"\b(failed|failure|unauthorized|denied|invalid)\b", line, re.I):
            sev.append('warning')
        elif re.search(r"\b(error|critical|panic)\b", line, re.I):
            sev.append('critical')
        elif re.search(r"\b(info|notice)\b", line, re.I):
            sev.append('info')
        else:
            sev.append(None)

        # message (strip leading syslog prefix)
        # attempt to remove timestamp and host
        msg = re.sub(r"^[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+\s+\S+:?\s*", '', line)
        msgs.append(msg)

    df = df.copy()
    df['timestamp'] = pd.to_datetime(ts_list, errors='coerce')
    df['src_ip'] = ips
    df['user'] = users
    df['severity'] = sev
    df['message'] = msgs
    return df


def summarize(df: pd.DataFrame):
    out = {}
    out['total_events'] = len(df)
    out['with_ip'] = df['src_ip'].notna().sum()
    out['with_user'] = df['user'].notna().sum()
    out['time_span'] = None
    if df['timestamp'].notna().any():
        try:
            mn = df['timestamp'].min()
            mx = df['timestamp'].max()
            out['time_span'] = f"{mn} -> {mx}"
        except Exception:
            out['time_span'] = None
    return out


def find_failed_logins(df: pd.DataFrame) -> pd.DataFrame:
    mask = df['raw'].str.contains('failed password|authentication failure|invalid user|login failed', case=False, na=False)
    return df[mask]


def top_sources(df: pd.DataFrame, n=10):
    return df['src_ip'].value_counts().dropna().head(n)


# --- Streamlit UI ---
uploaded_file = st.file_uploader("Choose a log file", type=["log", "txt", "csv", "json"])

if uploaded_file is not None:
    st.sidebar.header('Parsing options')
    show_raw = st.sidebar.checkbox('Show raw preview', value=True)

    df, lines = detect_format_and_read(uploaded_file)

    st.sidebar.markdown(f"Detected {len(df)} rows")

    # extract fields if only raw
    if 'raw' in df.columns:
        df = extract_fields_from_raw(df)

    st.header('Summary')
    s = summarize(df)
    col1, col2, col3 = st.columns(3)
    col1.metric('Total events', s['total_events'])
    col2.metric('Events with IP', s['with_ip'])
    col3.metric('Events with user', s['with_user'])
    if s['time_span']:
        st.write('Time span:', s['time_span'])

    if show_raw:
        st.subheader('Raw preview')
        st.dataframe(df[['timestamp', 'src_ip', 'user', 'severity', 'message', 'raw']].head(200))

    st.subheader('Visualizations')
    viz_col1, viz_col2 = st.columns(2)

    # severity counts
    if 'severity' in df.columns:
        sev_counts = df['severity'].fillna('unknown').value_counts()
        viz_col1.bar_chart(sev_counts)

    # top source IPs
    ts = top_sources(df, n=20)
    viz_col2.write('Top source IPs')
    viz_col2.bar_chart(ts)

    # timeline
    st.subheader('Events over time')
    if df['timestamp'].notna().any():
        timeline = df.set_index('timestamp').resample('1H').size()
        st.line_chart(timeline)
    else:
        st.info('No parsable timestamps found to produce a timeline')

    st.subheader('Simple detections / alerts')
    failed = find_failed_logins(df)
    st.write(f'Failed/unauthorized-like events: {len(failed)}')
    if not failed.empty:
        st.dataframe(failed[['timestamp', 'src_ip', 'user', 'message']].head(200))

    # threshold rule: failed logins per IP in dataset
    st.sidebar.header('Alert rules')
    threshold = st.sidebar.number_input('Flag IPs with more than N failed events', min_value=1, value=5)
    window_hours = st.sidebar.number_input('Consider events in the last (hours). 0 = whole file', min_value=0, value=24)

    failed_by_ip = failed['src_ip'].value_counts().dropna()
    flagged = failed_by_ip[failed_by_ip > threshold]

    if window_hours > 0 and df['timestamp'].notna().any():
        cutoff = pd.Timestamp.now() - pd.Timedelta(hours=int(window_hours))
        recent = failed[failed['timestamp'] >= cutoff]
        recent_by_ip = recent['src_ip'].value_counts().dropna()
        flagged_recent = recent_by_ip[recent_by_ip > threshold]
    else:
        flagged_recent = flagged

    st.write('Flagged IPs (whole file):')
    if not flagged.empty:
        st.dataframe(flagged.rename('failed_count').reset_index().rename(columns={'index':'src_ip'}))
    else:
        st.write('None')

    st.write(f'Flagged IPs (last {window_hours} hours):')
    if not flagged_recent.empty:
        st.dataframe(flagged_recent.rename('failed_count').reset_index().rename(columns={'index':'src_ip'}))
    else:
        st.write('None')

    st.markdown('---')
    st.write('Download processed CSV:')
    csv_bytes = df.to_csv(index=False).encode('utf-8')
    st.download_button('Download CSV', data=csv_bytes, file_name='siem_parsed.csv', mime='text/csv')

else:
    st.info('Upload a log file to begin analysis')

