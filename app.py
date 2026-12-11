"""HistorianDNS for Streamlit.

Looks up current and historical DNS records on dnshistory.org (SOA, NS, MX, A,
AAAA, CNAME, PTR, TXT), shows them in tables and lets you download the result.
Includes a live-DNS tab (dnspython) that works even when dnshistory.org is blocked.

Based on https://github.com/BirdsAreFlyingCameras/HistorianDNS (terminal script).
"""
import io
import re
import time

import pandas as pd
import requests
import streamlit as st
from bs4 import BeautifulSoup

BASE = "https://dnshistory.org"
RECORD_TYPES = ["SOA", "NS", "MX", "A", "AAAA", "CNAME", "PTR", "TXT"]
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                  "(KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
}
DATE_RE = re.compile(r"(\d{4}-\d{2}-\d{2})\s*(?:->|&gt;|→|⇒|>|–|—|\||,|to)?\s*(\d{4}-\d{2}-\d{2})")
BLOCK_MARKERS = ("just a moment", "cf-chl", "attention required", "checking your browser",
                 "cf-browser-verification", "challenge-platform", "enable javascript and cookies")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class Blocked(Exception):
    """dnshistory.org refused or challenged the request (usually Cloudflare)."""

    def __init__(self, msg, meta=None):
        super().__init__(msg)
        self.meta = meta or {}


def clean_domain(raw: str) -> str:
    d = raw.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0].split("?")[0].split(":")[0].strip(".")
    return d


def fetch(url: str):
    """Returns (html, meta). Raises Blocked for Cloudflare-style refusals or challenge pages."""
    r = requests.get(url, headers=HEADERS, timeout=25)
    body = r.text or ""
    soup = BeautifulSoup(body, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else ""
    for t in soup(["script", "style", "noscript"]):
        t.decompose()
    visible = " ".join(soup.get_text(" ", strip=True).split())
    meta = {"url": url, "status": r.status_code, "final_url": r.url, "chars": len(body),
            "title": title, "snippet": visible[:400]}
    head = body[:8000].lower()
    if r.status_code in (403, 429, 503) or any(m in head for m in BLOCK_MARKERS):
        raise Blocked(f"HTTP {r.status_code}", meta)
    r.raise_for_status()
    return body, meta


def parse_current(html: str) -> dict:
    """Current records: one <h3> per record type, the values are the <p> tags after it."""
    soup = BeautifulSoup(html, "html.parser")
    out = {t: [] for t in RECORD_TYPES}
    for pos, h3 in enumerate(soup.find_all("h3")):
        title = h3.get_text(" ", strip=True).upper()
        rtype = next((t for t in RECORD_TYPES if re.match(rf"^{t}\b", title)), None)
        if rtype is None and pos < len(RECORD_TYPES):
            rtype = RECORD_TYPES[pos]  # same positional order the original script assumes
        if rtype is None:
            continue
        for sib in h3.find_next_siblings():
            if sib.name == "h3":
                break
            if sib.name == "p":
                txt = sib.get_text(" ", strip=True)
                if txt:
                    out[rtype].append(txt)
    return out


def _split_dates(text: str, rtype: str, limit: int = 500) -> list:
    matches = list(DATE_RE.finditer(text))
    rows = []
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
        value = " ".join(text[m.end():end].split())[:limit]
        rows.append({"Type": rtype, "First seen": m.group(1), "Last seen": m.group(2), "Value": value})
    return rows


def parse_history(html: str, rtype: str) -> list:
    """Each record starts with two dates (first seen / last seen) followed by its value.
    Tries the <p> tags first (the original script's approach), then the whole page text
    (tables, divs, lists) as a fallback."""
    soup = BeautifulSoup(html, "html.parser")
    for t in soup(["script", "style", "noscript"]):
        t.decompose()
    rows = _split_dates("\n".join(p.get_text(" ", strip=True) for p in soup.find_all("p")), rtype)
    if not rows:
        rows = _split_dates(soup.get_text("\n", strip=True), rtype, limit=200)
    return rows


@st.cache_data(ttl=3600, show_spinner=False)
def lookup(domain: str, types: tuple):
    """Returns (current_records, history_rows, diagnostics). Cached for an hour."""
    diag = []
    html, meta = fetch(f"{BASE}/dns-records/{domain}")
    current = parse_current(html)
    meta["parsed"] = sum(len(v) for v in current.values())
    diag.append(meta)
    history = []
    for t in types:
        time.sleep(0.4)  # small pause between requests
        html, meta = fetch(f"{BASE}/historical-dns-records/{t.lower()}/{domain}")
        rows = parse_history(html, t)
        meta["parsed"] = len(rows)
        diag.append(meta)
        history += rows
    return current, history, diag


@st.cache_data(ttl=300, show_spinner=False)
def live_dns(domain: str):
    import dns.resolver
    res = dns.resolver.Resolver()
    res.lifetime = 6
    out = {}
    for t in ["SOA", "NS", "MX", "A", "AAAA", "CNAME", "TXT"]:
        try:
            out[t] = [r.to_text() for r in res.resolve(domain, t)]
        except Exception:
            out[t] = []
    return out


def to_text(domain, current, history):
    buf = io.StringIO()
    buf.write(f"HistorianDNS results for {domain}\n{'=' * 40}\n\nCURRENT RECORDS\n")
    for t in RECORD_TYPES:
        buf.write(f"\n[{t}]\n")
        buf.write("\n".join(current.get(t) or ["(none)"]) + "\n")
    buf.write("\nHISTORY\n")
    for t in RECORD_TYPES:
        rows = [r for r in history if r["Type"] == t]
        buf.write(f"\n[{t}]\n")
        for r in rows:
            buf.write(f"{r['First seen']} => {r['Last seen']}  {r['Value']}\n")
        if not rows:
            buf.write("(none)\n")
    return buf.getvalue()


# ----------------------------- UI -----------------------------
st.set_page_config(page_title="HistorianDNS", page_icon="🕰️", layout="wide")
st.title("🕰️ HistorianDNS")
st.caption("Current and historical DNS records from dnshistory.org. "
           "Please keep lookups modest and respect the site's terms.")

with st.form("lookup"):
    c1, c2 = st.columns([3, 2])
    raw = c1.text_input("Domain", placeholder="example.com")
    types = c2.multiselect("History record types", RECORD_TYPES, default=RECORD_TYPES)
    go = st.form_submit_button("Look up", type="primary")

if go:
    domain = clean_domain(raw)
    if not DOMAIN_RE.match(domain):
        st.error("Enter a valid domain such as example.com")
        st.stop()
    st.session_state["domain"] = domain
    st.session_state["types"] = tuple(types) or tuple(RECORD_TYPES)
    st.session_state.pop("error", None)
    st.session_state.pop("diag", None)
    with st.spinner(f"Fetching records for {domain} ..."):
        try:
            st.session_state["result"] = lookup(domain, st.session_state["types"])
        except Blocked as e:
            st.session_state["result"] = None
            st.session_state["diag"] = [e.meta] if e.meta else []
            st.session_state["error"] = f"dnshistory.org blocked the request ({e})."
        except Exception as e:
            st.session_state["result"] = None
            st.session_state["error"] = f"Lookup failed: {e}"

domain = st.session_state.get("domain")
if domain:
    tab_hist, tab_cur, tab_live = st.tabs(["History", "Current (dnshistory.org)", "Live DNS"])
    result = st.session_state.get("result")

    if st.session_state.get("error"):
        st.warning(
            st.session_state["error"] + " dnshistory.org sits behind Cloudflare, which often blocks "
            "shared cloud servers like Streamlit Cloud. Try again later, run the app on your own "
            "computer, or use the Live DNS tab, which does not depend on that site."
        )

    if result:
        current, history, diag = result
        st.session_state["diag"] = diag
        with tab_hist:
            if history:
                df = pd.DataFrame(history)
                pick = st.multiselect("Show types", sorted(df["Type"].unique()), default=sorted(df["Type"].unique()))
                view = df[df["Type"].isin(pick)]
                st.caption(f"{len(view)} historical records")
                st.dataframe(view, width="stretch", hide_index=True)
                d1, d2 = st.columns(2)
                d1.download_button("Download .csv", df.to_csv(index=False), f"{domain}_history.csv", "text/csv")
                d2.download_button("Download .txt", to_text(domain, current, history), f"{domain}_dns.txt")
            else:
                st.info("No historical records were parsed. Open Diagnostics (below the tabs) to see what "
                        "the site returned: a challenge page, an empty page or a different layout.")
        with tab_cur:
            shown = False
            for t in RECORD_TYPES:
                vals = current.get(t) or []
                if vals:
                    shown = True
                    with st.expander(f"{t} ({len(vals)})", expanded=t in ("A", "NS", "MX")):
                        for v in vals:
                            st.code(v, language=None)
            if not shown:
                st.info("No current records were parsed from dnshistory.org for this domain.")

    diag = st.session_state.get("diag")
    if diag:
        with st.expander("Diagnostics: what dnshistory.org sent back"):
            st.caption("If nothing was parsed, this shows why. Copy it if you want help fixing the parser.")
            st.dataframe(pd.DataFrame(diag)[[c for c in ["url", "status", "chars", "title", "parsed", "snippet"]
                                             if c in pd.DataFrame(diag).columns]],
                         width="stretch", hide_index=True)

    with tab_live:
        st.caption("Queried directly from DNS right now, not from history.")
        live = live_dns(domain)
        if not any(live.values()):
            st.info("No records returned (or the lookup timed out).")
        for t, vals in live.items():
            if vals:
                with st.expander(f"{t} ({len(vals)})", expanded=t in ("A", "NS", "MX")):
                    for v in vals:
                        st.code(v, language=None)
