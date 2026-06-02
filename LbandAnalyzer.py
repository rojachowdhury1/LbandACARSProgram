"""
=============================================================================
  L-BAND ACARS INTELLIGENCE ANALYZER
  Passive Inmarsat satellite ACARS intercept analysis tool
  Supports: JAERO packet CSVs, JAERO log window CSVs
=============================================================================
  Usage:
      python lband_analyzer.py ingest <file1.csv> [file2.csv ...]
      python lband_analyzer.py report
      python lband_analyzer.py military
      python lband_analyzer.py aircraft <AES_ID>
      python lband_analyzer.py formations
      python lband_analyzer.py watchlist add <AES_ID> [label]
      python lband_analyzer.py watchlist report
      python lband_analyzer.py theater
      python lband_analyzer.py freqdump
      python lband_analyzer.py reset
=============================================================================
  Requirements:  pip install pandas colorama
=============================================================================
"""

import sys
import os
import re
import sqlite3
import hashlib
import argparse
from datetime import datetime, timezone
from collections import defaultdict

try:
    import pandas as pd
except ImportError:
    print("[ERROR] pandas not installed. Run: pip install pandas")
    sys.exit(1)

try:
    from colorama import Fore, Style, Back, init as colorama_init
    colorama_init(autoreset=True)
    COLOR = True
except ImportError:
    COLOR = False

# ─── Database path (same folder as this script) ───────────────────────────────
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lband_intel.db")

# ─── GES → Region mapping ─────────────────────────────────────────────────────
GES_MAP = {
    "D0": "Pacific/Indian Ocean (POR/IOR) — GES: Burum/Perth",
    "44": "Atlantic West (AOR-W)          — GES: Southbury CT",
    "02": "Atlantic East (AOR-E)          — GES: Aussaguel FR",
    "43": "Atlantic East Alt (AOR-E)      — GES: Thermopylae GR",
    "54": "Pacific East (POR)             — GES: Lake Cowichan CA",
}

# ─── AES prefix → registration nationality ────────────────────────────────────
AES_PREFIXES = {
    "AE": ("USA", True),    # True = military
    "A":  ("USA", False),
    "E4": ("Brazil", False),
    "06": ("Canada", False),
    "3C": ("Germany", False),
    "34": ("France", False),
    "C0": ("Canada", False),
    "40": ("UK", False),
    "71": ("China", False),
    "89": ("Japan", False),
    "84": ("India", False),
    "48": ("Netherlands", False),
    "4B": ("Ireland", False),
    "4C": ("Luxembourg", False),
    "4D": ("Austria", False),
    "39": ("Spain", False),
    "0A": ("Russia", False),
    "0D": ("Ukraine", False),
    "73": ("South Korea", False),
    "78": ("UAE", False),
    "74": ("Singapore", False),
    "E0": ("Argentina", False),
    "E8": ("Colombia", False),
    "C2": ("Mexico", False),
    "C8": ("Venezuela", False),
    "8A": ("Australia", False),
    "86": ("India", False),
}

# ─── Known high-interest watchlist (pre-loaded) ───────────────────────────────
DEFAULT_WATCHLIST = {
    "AE11EA": "E-3C Sentry AWACS / USAF",
    "AE119D": "C-17A Globemaster / USAF",
    "AE07E4": "C-17A Globemaster / USAF",
    "AE20C7": "C-17A Globemaster / USAF",
    "AE07F6": "C-17A Globemaster / USAF",
    "AE07DF": "C-17A Globemaster / USAF",
    "AE5F94": "KC-46 Pegasus / USAF",
    "AE08C0": "C-12C Huron (ISR) / USAF",
    "AE075C": "C-12F Huron (ISR) / USAF",
    "AE0256": "C-130J Hercules / USAF",
    "AE4E0F": "C-130J Hercules / USAF",
    "AE4AFA": "C-130J-30 Hercules / USAF",
    "AE4AF4": "C-130J-30 Hercules / USAF",
    "AE1BEF": "C-130J-30 Hercules / USAF",
    "AE5C99": "C-130J-30 Hercules / USAF",
    "AE4E09": "C-130J-30 Hercules / USAF",
    "AE1BF5": "C-130J-30 Hercules / USAF",
    "AE779F": "Unknown USAF",
    "E49217": "Embraer Legacy 500 / Brazilian AF",
    "E49555": "Embraer Legacy 500 / Brazilian AF",
}

# ─── Color helpers ────────────────────────────────────────────────────────────
def c(text, color):
    if not COLOR: return text
    return color + str(text) + Style.RESET_ALL

def header(title):
    width = 74
    bar = "═" * width
    print()
    print(c(f"╔{bar}╗", Fore.CYAN))
    pad = (width - len(title)) // 2
    print(c(f"║{' ' * pad}{title}{' ' * (width - pad - len(title))}║", Fore.CYAN))
    print(c(f"╚{bar}╝", Fore.CYAN))

def section(title):
    print()
    print(c(f"  ┌─ {title} {'─' * max(0, 66 - len(title))}┐", Fore.YELLOW))

def section_end():
    print(c(f"  └{'─' * 70}┘", Fore.YELLOW))

def row(label, value, alert=False):
    color = Fore.RED if alert else Fore.WHITE
    print(c(f"  │  {label:<28} {value}", color))

def divider():
    print(c(f"  {'─' * 70}", Fore.WHITE + Style.DIM))

# ─── Database setup ───────────────────────────────────────────────────────────
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    cur.executescript("""
    CREATE TABLE IF NOT EXISTS aircraft (
        aes_id          TEXT PRIMARY KEY,
        nationality     TEXT,
        is_military     INTEGER DEFAULT 0,
        first_seen      TEXT,
        last_seen       TEXT,
        total_packets   INTEGER DEFAULT 0,
        session_count   INTEGER DEFAULT 0,
        callsigns       TEXT DEFAULT '',
        ges_stations    TEXT DEFAULT '',
        aircraft_types  TEXT DEFAULT '',
        owners          TEXT DEFAULT '',
        notes           TEXT DEFAULT ''
    );

    CREATE TABLE IF NOT EXISTS packets (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        aes_id          TEXT,
        timestamp       TEXT,
        time_epoch      INTEGER,
        ges             TEXT,
        callsign        TEXT,
        aircraft_type   TEXT,
        owner           TEXT,
        msg_type        TEXT,
        payload_preview TEXT,
        source_file     TEXT
    );

    CREATE TABLE IF NOT EXISTS sessions (
        id              INTEGER PRIMARY KEY AUTOINCREMENT,
        source_file     TEXT UNIQUE,
        file_hash       TEXT,
        ingest_time     TEXT,
        first_packet    TEXT,
        last_packet     TEXT,
        packet_count    INTEGER,
        military_count  INTEGER,
        unique_aircraft INTEGER
    );

    CREATE TABLE IF NOT EXISTS watchlist (
        aes_id  TEXT PRIMARY KEY,
        label   TEXT,
        added   TEXT
    );

    CREATE TABLE IF NOT EXISTS freq_disclosures (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        aes_id      TEXT,
        timestamp   TEXT,
        frequency   TEXT,
        beam_type   TEXT,
        source_file TEXT
    );
    """)
    conn.commit()

    # Seed default watchlist
    for aes, label in DEFAULT_WATCHLIST.items():
        cur.execute("""
            INSERT OR IGNORE INTO watchlist (aes_id, label, added)
            VALUES (?, ?, ?)
        """, (aes, label, datetime.now(timezone.utc).isoformat()))
    conn.commit()
    return conn

# ─── Parsing helpers ──────────────────────────────────────────────────────────
def extract_aes(text):
    if pd.isna(text): return None
    m = re.search(r'AES:([A-F0-9a-f]+)', text)
    return m.group(1).upper() if m else None

def extract_ges(text):
    if pd.isna(text): return None
    m = re.search(r'GES:(\w+)', text)
    return m.group(1) if m else None

def extract_callsign(text):
    if pd.isna(text): return None
    m = re.search(r'\.\s*([A-Z0-9\-]{3,8})\s+\d+\s+_d', text)
    if m: return m.group(1).strip()
    m2 = re.search(r'flight_id[:\s]+([A-Z0-9\-]+)', text)
    return m2.group(1).strip() if m2 else None

def extract_aircraft_type(text):
    if pd.isna(text): return None
    patterns = [
        r'(Boeing\s[\w\-\s]+?(?:Globemaster|Hercules|AWACS|Pegasus|Sentry|\d{3}\w*))',
        r'(McDonnell Douglas\s[\w\-\s]+?(?:Globemaster|\d{3}\w*))',
        r'(Lockheed\s[\w\-\s]+?(?:Hercules|\d{3}\w*))',
        r'(Airbus\s[A-Z]\d+[\w\-\s]*)',
        r'(Beechcraft\s[\w\-\s]+)',
        r'(Embraer\s[\w\-\s]+)',
        r'(Dassault\s[\w\-\s]+)',
    ]
    for pat in patterns:
        m = re.search(pat, text)
        if m: return m.group(1).strip()[:60]
    return None

def extract_owner(text):
    if pd.isna(text): return None
    m = re.search(r'(?:Air Force|Navy|Airlines?|Airways?|Cargo|Express|Logistics|Brasil|Lufthansa|LATAM|UPS|FedEx|Emirates|Finnair|Korean Air|Atlas)', text)
    if m:
        start = max(0, m.start() - 20)
        chunk = text[start:m.end() + 10]
        chunk = re.sub(r'[^A-Za-z\s\-]', ' ', chunk).strip()
        return ' '.join(chunk.split())[:50]
    return None

def classify_msg(text):
    if pd.isna(text): return "Unknown"
    if 'Log on confirm' in text: return "Logon"
    if 'Receive Freq' in text:   return "FreqDisclosure"
    if 'CPDLC' in text:          return "CPDLC"
    if 'MIAM' in text:           return "MIAM"
    if '_d' in text:             return "ACARSDatalink"
    if 'H1' in text:             return "H1-ACARS"
    return "Other"

def get_nationality(aes_id):
    if not aes_id: return ("Unknown", False)
    # Check two-char prefix first
    for prefix_len in [2, 1]:
        prefix = aes_id[:prefix_len]
        if prefix in AES_PREFIXES:
            return AES_PREFIXES[prefix]
    return ("Unknown", False)

def file_hash(filepath):
    h = hashlib.md5()
    with open(filepath, 'rb') as f:
        h.update(f.read(65536))
    return h.hexdigest()

def set_add(existing, new_val):
    """Add value to pipe-delimited set string."""
    if not new_val: return existing
    vals = set(filter(None, existing.split('|')))
    vals.add(str(new_val).strip())
    return '|'.join(sorted(vals))

# ─── Detect file type ─────────────────────────────────────────────────────────
def detect_file_type(df):
    cols = set(df.columns)
    if 'aes_id' in cols and 'first_seen_utc' in cols:
        return 'jaero_log'
    if 'payload_ascii_preview' in cols or 'protocols' in cols:
        return 'packet_csv'
    return 'unknown'

# ─── Ingest packet CSV ────────────────────────────────────────────────────────
def ingest_packet_csv(conn, df, source_file):
    cur = conn.cursor()
    udp = df[df['protocols'] == 'null:ip:udp:data'].copy() if 'protocols' in df.columns else df.copy()

    if 'time_epoch' in udp.columns:
        udp['time_epoch'] = pd.to_numeric(udp['time_epoch'], errors='coerce')

    inserted = 0
    military_count = 0
    seen_aes = set()

    for _, row_data in udp.iterrows():
        payload = row_data.get('payload_ascii_preview', '')
        aes     = extract_aes(payload)
        if not aes: continue

        ges       = extract_ges(payload)
        callsign  = extract_callsign(payload)
        ac_type   = extract_aircraft_type(payload)
        owner     = extract_owner(payload)
        msg_type  = classify_msg(payload)
        ts        = str(row_data.get('timestamp', ''))
        epoch     = int(row_data.get('time_epoch', 0) or 0)

        # Frequency disclosure
        if msg_type == 'FreqDisclosure':
            freq_m = re.search(r'Receive Freq:\s*([\d\.]+)', payload)
            beam_m = re.search(r'(Global Beam|Spot Beam|Regional)', payload)
            freq   = freq_m.group(1) if freq_m else ''
            beam   = beam_m.group(1) if beam_m else ''
            cur.execute("""
                INSERT INTO freq_disclosures (aes_id, timestamp, frequency, beam_type, source_file)
                VALUES (?, ?, ?, ?, ?)
            """, (aes, ts, freq, beam, source_file))

        # Insert packet record
        cur.execute("""
            INSERT INTO packets (aes_id, timestamp, time_epoch, ges, callsign,
                                  aircraft_type, owner, msg_type, payload_preview, source_file)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (aes, ts, epoch, ges, callsign, ac_type, owner,
              msg_type, str(payload)[:200], source_file))

        # Upsert aircraft record
        nationality, is_mil = get_nationality(aes)
        if is_mil: military_count += 1
        seen_aes.add(aes)

        existing = cur.execute("SELECT * FROM aircraft WHERE aes_id = ?", (aes,)).fetchone()
        if existing:
            cur.execute("""
                UPDATE aircraft SET
                    last_seen     = MAX(last_seen, ?),
                    total_packets = total_packets + 1,
                    callsigns     = ?,
                    ges_stations  = ?,
                    aircraft_types = ?,
                    owners        = ?
                WHERE aes_id = ?
            """, (ts,
                  set_add(existing[7], callsign),
                  set_add(existing[8], ges),
                  set_add(existing[9], ac_type),
                  set_add(existing[10], owner),
                  aes))
        else:
            cur.execute("""
                INSERT INTO aircraft (aes_id, nationality, is_military, first_seen, last_seen,
                                      total_packets, session_count, callsigns, ges_stations,
                                      aircraft_types, owners)
                VALUES (?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?)
            """, (aes, nationality, int(is_mil), ts, ts,
                  callsign or '', ges or '', ac_type or '', owner or ''))

        inserted += 1

    return inserted, military_count, len(seen_aes)

# ─── Ingest JAERO log CSV ─────────────────────────────────────────────────────
def ingest_jaero_log(conn, df, source_file):
    cur = conn.cursor()
    inserted = 0
    military_count = 0

    for _, row_data in df.iterrows():
        aes      = str(row_data.get('aes_id', '') or '').strip().upper()
        if not aes or aes == 'NAN': continue

        callsign = str(row_data.get('flight_id', '') or '').strip()
        first_ts = str(row_data.get('first_seen_utc', '') or '').strip()
        last_ts  = str(row_data.get('last_seen_utc', '') or '').strip()
        msg_cnt  = int(row_data.get('message_count', 0) or 0)
        ac_type  = str(row_data.get('aircraft_type_code', '') or '').strip()
        owner    = str(row_data.get('registered_owner', '') or '').strip()
        country  = str(row_data.get('registration_country', '') or '').strip()
        last_msg = str(row_data.get('last_message', '') or '').strip()[:200]

        nationality, is_mil = get_nationality(aes)
        if is_mil: military_count += 1

        existing = cur.execute("SELECT * FROM aircraft WHERE aes_id = ?", (aes,)).fetchone()
        if existing:
            cur.execute("""
                UPDATE aircraft SET
                    last_seen      = ?,
                    total_packets  = total_packets + ?,
                    callsigns      = ?,
                    aircraft_types = ?,
                    owners         = ?,
                    nationality    = COALESCE(NULLIF(?, ''), nationality)
                WHERE aes_id = ?
            """, (last_ts, msg_cnt,
                  set_add(existing[7], callsign if callsign else None),
                  set_add(existing[9], ac_type if ac_type else None),
                  set_add(existing[10], owner if owner else None),
                  country, aes))
        else:
            cur.execute("""
                INSERT INTO aircraft (aes_id, nationality, is_military, first_seen, last_seen,
                                      total_packets, session_count, callsigns, ges_stations,
                                      aircraft_types, owners)
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, '', ?, ?)
            """, (aes, country or nationality, int(is_mil), first_ts, last_ts,
                  msg_cnt, callsign or '', ac_type or '', owner or ''))
        inserted += 1

    return inserted, military_count

# ─── CMD: ingest ──────────────────────────────────────────────────────────────
def cmd_ingest(args):
    conn = init_db()
    cur  = conn.cursor()

    for filepath in args.files:
        if not os.path.exists(filepath):
            print(c(f"[!] File not found: {filepath}", Fore.RED))
            continue

        fname = os.path.basename(filepath)
        fhash = file_hash(filepath)

        # Check if already ingested
        existing = cur.execute("SELECT id FROM sessions WHERE file_hash = ?", (fhash,)).fetchone()
        if existing:
            print(c(f"[SKIP] Already ingested: {fname}", Fore.YELLOW))
            continue

        print(c(f"\n[>>] Ingesting: {fname}", Fore.CYAN))

        try:
            df = pd.read_csv(filepath, low_memory=False)
        except Exception as e:
            print(c(f"[ERROR] Could not read {fname}: {e}", Fore.RED))
            continue

        file_type = detect_file_type(df)
        print(c(f"     Type detected: {file_type} | {len(df)} rows", Fore.WHITE + Style.DIM))

        if file_type == 'packet_csv':
            pkts, mil, uniq = ingest_packet_csv(conn, df, fname)
            first = df['timestamp'].iloc[0] if 'timestamp' in df.columns else ''
            last  = df['timestamp'].iloc[-1] if 'timestamp' in df.columns else ''
            cur.execute("""
                INSERT OR IGNORE INTO sessions
                (source_file, file_hash, ingest_time, first_packet, last_packet,
                 packet_count, military_count, unique_aircraft)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (fname, fhash, datetime.now(timezone.utc).isoformat(),
                  str(first), str(last), pkts, mil, uniq))
            conn.commit()
            print(c(f"     Parsed {pkts} packets | {mil} military | {uniq} unique aircraft", Fore.GREEN))

        elif file_type == 'jaero_log':
            ins, mil = ingest_jaero_log(conn, df, fname)
            cur.execute("""
                INSERT OR IGNORE INTO sessions
                (source_file, file_hash, ingest_time, first_packet, last_packet,
                 packet_count, military_count, unique_aircraft)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (fname, fhash, datetime.now(timezone.utc).isoformat(),
                  '', '', ins, mil, ins))
            conn.commit()
            print(c(f"     Enriched {ins} aircraft records | {mil} military", Fore.GREEN))

        else:
            print(c(f"[!] Unknown file format — skipping", Fore.RED))

    conn.close()
    print(c("\n[✓] Ingest complete.", Fore.GREEN))

# ─── CMD: report ──────────────────────────────────────────────────────────────
def cmd_report(args):
    conn = init_db()
    cur  = conn.cursor()

    header("L-BAND ACARS INTELLIGENCE REPORT")

    # ── Session summary
    sessions = cur.execute("SELECT * FROM sessions ORDER BY ingest_time").fetchall()
    section("COLLECTION SESSIONS")
    if not sessions:
        print(c("  No sessions ingested yet. Run: python lband_analyzer.py ingest <file>", Fore.RED))
    for s in sessions:
        print(c(f"  │  {s[1]:<45}", Fore.WHITE), end='')
        print(c(f"  pkts={s[6]:<6} mil={s[7]:<4} ac={s[8]}", Fore.CYAN))
    section_end()

    # ── Overall stats
    total_ac  = cur.execute("SELECT COUNT(*) FROM aircraft").fetchone()[0]
    total_mil = cur.execute("SELECT COUNT(*) FROM aircraft WHERE is_military = 1").fetchone()[0]
    total_pkts= cur.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    total_freq= cur.execute("SELECT COUNT(*) FROM freq_disclosures").fetchone()[0]

    section("OVERALL STATISTICS")
    row("Total aircraft tracked", c(total_ac, Fore.CYAN))
    row("Military aircraft", c(total_mil, Fore.RED if total_mil > 0 else Fore.WHITE), alert=total_mil > 0)
    row("Total packets indexed", c(total_pkts, Fore.CYAN))
    row("Frequency disclosures", c(total_freq, Fore.RED if total_freq > 0 else Fore.WHITE), alert=total_freq > 0)
    section_end()

    # ── Nationality breakdown
    section("TRAFFIC BY NATIONALITY")
    nations = cur.execute("""
        SELECT nationality, COUNT(*) as cnt, SUM(is_military) as mil
        FROM aircraft GROUP BY nationality ORDER BY cnt DESC
    """).fetchall()
    for n in nations:
        mil_tag = c(f"  [{n[2]} military]", Fore.RED) if n[2] else ''
        nat_str = str(n[0]) if n[0] else 'Unknown'
        print(f"  │  {nat_str:<25} {c(n[1], Fore.CYAN)} aircraft{mil_tag}")
    section_end()

    # ── GES breakdown
    section("TRAFFIC BY SATELLITE REGION (GES)")
    ges_counts = cur.execute("""
        SELECT ges, COUNT(*) FROM packets WHERE ges IS NOT NULL
        GROUP BY ges ORDER BY COUNT(*) DESC
    """).fetchall()
    for g, cnt in ges_counts:
        region = GES_MAP.get(g, f"Unknown region ({g})")
        print(f"  │  GES:{c(g,-4)} {c(cnt, Fore.CYAN):>6} packets  {c(region, Fore.WHITE + Style.DIM)}")
    section_end()

    # ── Message type breakdown
    section("MESSAGE TYPE BREAKDOWN")
    msg_types = cur.execute("""
        SELECT msg_type, COUNT(*) FROM packets
        GROUP BY msg_type ORDER BY COUNT(*) DESC
    """).fetchall()
    for mt, cnt in msg_types:
        print(f"  │  {mt:<20} {c(cnt, Fore.CYAN)} packets")
    section_end()

    # ── Most active aircraft
    section("TOP 15 MOST ACTIVE AIRCRAFT")
    top_ac = cur.execute("""
        SELECT a.aes_id, a.total_packets, a.is_military, a.callsigns,
               a.aircraft_types, a.owners, a.nationality
        FROM aircraft a ORDER BY a.total_packets DESC LIMIT 15
    """).fetchall()
    for ac in top_ac:
        mil_tag = c(" [MIL]", Fore.RED) if ac[2] else ''
        callsigns = (ac[3] or '').split('|')[0]
        ac_type = (ac[4] or '').split('|')[0][:30]
        print(f"  │  {c(ac[0], Fore.YELLOW)}{mil_tag}")
        print(f"  │     Packets:{c(ac[1], Fore.CYAN):<8} Callsign:{callsigns:<12} Type:{ac_type}")
        divider()
    section_end()

    # ── Watchlist hits
    section("WATCHLIST HITS")
    hits = cur.execute("""
        SELECT w.aes_id, w.label, a.total_packets, a.first_seen, a.last_seen,
               a.ges_stations, a.callsigns
        FROM watchlist w JOIN aircraft a ON w.aes_id = a.aes_id
        ORDER BY a.total_packets DESC
    """).fetchall()
    if not hits:
        print(c("  │  No watchlist aircraft detected in current data.", Fore.WHITE + Style.DIM))
    for h in hits:
        ges_list = (h[5] or '').replace('|', ', ')
        calls    = (h[6] or '').replace('|', ', ')
        print(f"  │  {c('★', Fore.RED)} {c(h[0], Fore.YELLOW)} — {c(h[1], Fore.WHITE)}")
        print(f"  │     Packets:{c(h[2], Fore.CYAN):<8} First:{h[3][:22]}  Last:{h[4][:22]}")
        print(f"  │     GES:{ges_list:<20} Callsigns:{calls}")
        divider()
    section_end()

    conn.close()

# ─── CMD: military ────────────────────────────────────────────────────────────
def cmd_military(args):
    conn = init_db()
    cur  = conn.cursor()

    header("MILITARY AIRCRAFT INTELLIGENCE REPORT")

    mil_ac = cur.execute("""
        SELECT a.aes_id, a.total_packets, a.first_seen, a.last_seen,
               a.callsigns, a.ges_stations, a.aircraft_types, a.owners,
               a.nationality, w.label
        FROM aircraft a
        LEFT JOIN watchlist w ON a.aes_id = w.aes_id
        WHERE a.is_military = 1
        ORDER BY a.total_packets DESC
    """).fetchall()

    if not mil_ac:
        print(c("\n  No military aircraft in database. Ingest files first.", Fore.RED))
        conn.close()
        return

    section(f"MILITARY AIRCRAFT DETECTED — {len(mil_ac)} TOTAL")
    for ac in mil_ac:
        aes, pkts, first, last, callsigns, ges_stations, ac_types, owners, nation, wl_label = ac

        # GES history
        ges_list = (ges_stations or '').split('|')
        ges_decoded = [f"GES:{g} ({GES_MAP.get(g, 'Unknown')})" for g in ges_list if g]

        # Callsign list
        calls = [c for c in (callsigns or '').split('|') if c]

        # Time delta
        wl_tag = c(f" ★ WATCHLIST: {wl_label}", Fore.RED + Style.BRIGHT) if wl_label else ''

        print(f"\n  │  {c(aes, Fore.YELLOW + Style.BRIGHT)}{wl_tag}")
        print(f"  │  Aircraft type : {(ac_types or '').split('|')[0][:55]}")
        print(f"  │  Callsigns     : {', '.join(calls) if calls else 'Not decoded'}")
        print(f"  │  Packets       : {c(pkts, Fore.CYAN)}")
        print(f"  │  First seen    : {first[:30] if first else 'Unknown'}")
        print(f"  │  Last seen     : {last[:30] if last else 'Unknown'}")
        print(f"  │  Satellite path:")
        for g_str in ges_decoded:
            print(f"  │    → {g_str}")
        divider()

    # GES theater map for military only
    section("MILITARY THEATER DISTRIBUTION")
    mil_ges = cur.execute("""
        SELECT p.ges, COUNT(DISTINCT p.aes_id) as ac_count, COUNT(*) as pkt_count
        FROM packets p JOIN aircraft a ON p.aes_id = a.aes_id
        WHERE a.is_military = 1 AND p.ges IS NOT NULL
        GROUP BY p.ges ORDER BY pkt_count DESC
    """).fetchall()
    for g, ac_cnt, pkt_cnt in mil_ges:
        region = GES_MAP.get(g, f"Unknown ({g})")
        print(f"  │  GES:{c(g, Fore.YELLOW)}  {c(ac_cnt, Fore.CYAN)} aircraft  {c(pkt_cnt, Fore.WHITE)} packets")
        print(f"  │    {c(region, Fore.WHITE + Style.DIM)}")
    section_end()

    conn.close()

# ─── CMD: aircraft (single lookup) ───────────────────────────────────────────
def cmd_aircraft(args):
    conn = init_db()
    cur  = conn.cursor()
    aes  = args.aes_id.upper().strip()

    header(f"AIRCRAFT PROFILE — AES:{aes}")

    ac = cur.execute("SELECT * FROM aircraft WHERE aes_id = ?", (aes,)).fetchone()
    if not ac:
        print(c(f"\n  AES:{aes} not found in database.", Fore.RED))
        conn.close()
        return

    wl = cur.execute("SELECT label FROM watchlist WHERE aes_id = ?", (aes,)).fetchone()

    section("IDENTITY")
    row("AES ID",         c(aes, Fore.YELLOW + Style.BRIGHT))
    row("Nationality",    ac[2])
    row("Military",       c("YES", Fore.RED) if ac[3] else c("No", Fore.WHITE))
    if wl:
        row("Watchlist label", c(wl[0], Fore.RED + Style.BRIGHT))
    row("Aircraft types",  (ac[9] or '').replace('|', ' / ')[:65])
    row("Registered owner", (ac[10] or '').replace('|', ' / ')[:65])
    section_end()

    section("OBSERVATION HISTORY")
    row("First seen",     ac[4] or 'Unknown')
    row("Last seen",      ac[5] or 'Unknown')
    row("Total packets",  c(ac[6], Fore.CYAN))
    row("Callsigns seen", (ac[7] or '').replace('|', ', '))
    section_end()

    section("SATELLITE PATH (GES HISTORY)")
    for g in (ac[8] or '').split('|'):
        if g:
            region = GES_MAP.get(g, f"Unknown region")
            print(f"  │  GES:{c(g, Fore.YELLOW)}  →  {region}")
    section_end()

    section("PACKET TIMELINE (LAST 20)")
    pkts = cur.execute("""
        SELECT timestamp, ges, callsign, msg_type, payload_preview
        FROM packets WHERE aes_id = ?
        ORDER BY time_epoch DESC LIMIT 20
    """, (aes,)).fetchall()
    for p in reversed(pkts):
        ts_short = (p[0] or '')[:22]
        ges_tag  = f"GES:{p[1]}" if p[1] else "GES:?"
        cs       = p[2] or ''
        mtype    = p[3] or ''
        print(f"  │  {c(ts_short, Fore.WHITE + Style.DIM)}  {c(ges_tag, Fore.YELLOW)}  {c(mtype, Fore.CYAN)}  {cs}")
    section_end()

    conn.close()

# ─── CMD: formations ─────────────────────────────────────────────────────────
def cmd_formations(args):
    conn = init_db()
    cur  = conn.cursor()

    header("FORMATION & COORDINATED ACTIVITY DETECTOR")

    # Find time windows where 2+ military aircraft were simultaneously active on same GES
    # Using 30-minute windows
    section("SIMULTANEOUS MILITARY ACTIVITY (30-min windows, same GES)")

    mil_pkts = cur.execute("""
        SELECT p.aes_id, p.time_epoch, p.ges, p.callsign, p.aircraft_type
        FROM packets p JOIN aircraft a ON p.aes_id = a.aes_id
        WHERE a.is_military = 1 AND p.time_epoch > 0 AND p.ges IS NOT NULL
        ORDER BY p.time_epoch
    """).fetchall()

    if not mil_pkts:
        print(c("  No military packet data found.", Fore.RED))
        section_end()
        conn.close()
        return

    # Bin into 30-min windows
    windows = defaultdict(lambda: defaultdict(set))
    for aes, epoch, ges, cs, ac_type in mil_pkts:
        window = (epoch // 1800) * 1800
        windows[window][ges].add(aes)

    formations_found = 0
    for window_epoch in sorted(windows.keys()):
        for ges, aircraft_set in windows[window_epoch].items():
            if len(aircraft_set) >= 2:
                formations_found += 1
                window_dt = datetime.fromtimestamp(window_epoch, tz=timezone.utc)
                region = GES_MAP.get(ges, f"Unknown ({ges})")
                print(f"\n  │  {c('⚡ FORMATION EVENT', Fore.RED + Style.BRIGHT)}")
                print(f"  │  Window  : {window_dt.strftime('%Y-%m-%d %H:%M')} UTC (30-min)")
                print(f"  │  Region  : GES:{c(ges, Fore.YELLOW)} — {region}")
                print(f"  │  Aircraft: {c(len(aircraft_set), Fore.CYAN)} military simultaneously")
                for ac in sorted(aircraft_set):
                    wl = cur.execute("SELECT label FROM watchlist WHERE aes_id = ?", (ac,)).fetchone()
                    wl_tag = c(f" ★ {wl[0]}", Fore.RED) if wl else ''
                    print(f"  │    → {c(ac, Fore.YELLOW)}{wl_tag}")
                divider()

    if formations_found == 0:
        print(c("  No multi-aircraft formations detected in current data.", Fore.WHITE + Style.DIM))

    section_end()

    # Logon storms
    section("LOGON STORM EVENTS (10+ aircraft logging on in 1-minute window)")
    logon_pkts = cur.execute("""
        SELECT time_epoch, aes_id FROM packets
        WHERE msg_type = 'Logon' AND time_epoch > 0
        ORDER BY time_epoch
    """).fetchall()

    minute_buckets = defaultdict(list)
    for epoch, aes in logon_pkts:
        minute_buckets[epoch // 60].append(aes)

    storms = {m: aes_list for m, aes_list in minute_buckets.items() if len(aes_list) >= 5}
    if storms:
        for minute, aes_list in sorted(storms.items()):
            dt = datetime.fromtimestamp(minute * 60, tz=timezone.utc)
            print(f"  │  {dt.strftime('%Y-%m-%d %H:%M')} UTC — {c(len(aes_list), Fore.CYAN)} logons")
    else:
        print(c("  No significant logon storms detected.", Fore.WHITE + Style.DIM))
    section_end()

    conn.close()

# ─── CMD: watchlist ───────────────────────────────────────────────────────────
def cmd_watchlist(args):
    conn = init_db()
    cur  = conn.cursor()

    if args.action == 'add':
        aes   = args.aes_id.upper().strip()
        label = ' '.join(args.label) if args.label else 'User-defined'
        cur.execute("""
            INSERT OR REPLACE INTO watchlist (aes_id, label, added)
            VALUES (?, ?, ?)
        """, (aes, label, datetime.now(timezone.utc).isoformat()))
        conn.commit()
        print(c(f"\n[✓] Added to watchlist: {aes} — {label}", Fore.GREEN))

    elif args.action == 'report':
        header("WATCHLIST STATUS REPORT")

        all_wl = cur.execute("SELECT w.aes_id, w.label, a.total_packets, a.first_seen, a.last_seen, a.ges_stations FROM watchlist w LEFT JOIN aircraft a ON w.aes_id = a.aes_id ORDER BY a.total_packets DESC NULLS LAST").fetchall()

        seen     = [w for w in all_wl if w[2] is not None]
        not_seen = [w for w in all_wl if w[2] is None]

        section(f"DETECTED ({len(seen)} aircraft)")
        for w in seen:
            ges_list = (w[5] or '').replace('|', ', ')
            print(f"  │  {c('★', Fore.RED)} {c(w[0], Fore.YELLOW)} — {w[1]}")
            print(f"  │     Packets:{c(w[2], Fore.CYAN):<8} First:{(w[3] or '')[:22]}  Last:{(w[4] or '')[:22]}")
            print(f"  │     GES history: {ges_list}")
            divider()
        section_end()

        section(f"NOT YET DETECTED ({len(not_seen)} aircraft)")
        for w in not_seen:
            print(f"  │  {c(w[0], Fore.WHITE + Style.DIM)} — {w[1]}")
        section_end()

    conn.close()

# ─── CMD: theater ─────────────────────────────────────────────────────────────
def cmd_theater(args):
    conn = init_db()
    cur  = conn.cursor()

    header("THEATER MOVEMENT ANALYSIS")

    # Aircraft that appeared on more than one GES
    section("AIRCRAFT WITH MULTI-THEATER ACTIVITY")
    multi = cur.execute("""
        SELECT aes_id, ges_stations, is_military, aircraft_types, callsigns, first_seen, last_seen
        FROM aircraft
        WHERE ges_stations LIKE '%|%'
        ORDER BY is_military DESC, aes_id
    """).fetchall()

    if not multi:
        print(c("  No multi-theater aircraft detected yet.", Fore.WHITE + Style.DIM))
    for ac in multi:
        ges_list = [g for g in (ac[1] or '').split('|') if g]
        mil_tag  = c(" [MILITARY]", Fore.RED) if ac[2] else ''
        ac_type  = (ac[3] or '').split('|')[0][:40]
        calls    = (ac[4] or '').replace('|', ', ')
        print(f"\n  │  {c(ac[0], Fore.YELLOW)}{mil_tag}")
        print(f"  │  Type      : {ac_type}")
        print(f"  │  Callsigns : {calls}")
        print(f"  │  Observed  : {(ac[5] or '')[:22]} → {(ac[6] or '')[:22]}")
        for g in ges_list:
            region = GES_MAP.get(g, 'Unknown region')
            print(f"  │    GES:{c(g, Fore.CYAN)} → {region}")
        divider()
    section_end()

    # Per-GES military aircraft list
    section("MILITARY AIRCRAFT BY THEATER")
    for ges_code, ges_name in GES_MAP.items():
        mil_in_ges = cur.execute("""
            SELECT DISTINCT p.aes_id, a.callsigns, a.aircraft_types
            FROM packets p JOIN aircraft a ON p.aes_id = a.aes_id
            WHERE a.is_military = 1 AND p.ges = ?
        """, (ges_code,)).fetchall()
        if mil_in_ges:
            print(f"\n  │  {c(f'GES:{ges_code}', Fore.YELLOW)} — {ges_name}")
            for ac in mil_in_ges:
                ac_type = (ac[2] or '').split('|')[0][:35]
                calls   = (ac[1] or '').split('|')[0]
                wl = cur.execute("SELECT label FROM watchlist WHERE aes_id = ?", (ac[0],)).fetchone()
                wl_tag = c(f" ★ {wl[0]}", Fore.RED) if wl else ''
                print(f"  │    → {c(ac[0], Fore.YELLOW)}{wl_tag}  {calls:<12} {ac_type}")
    section_end()

    conn.close()

# ─── CMD: freqdump ────────────────────────────────────────────────────────────
def cmd_freqdump(args):
    conn = init_db()
    cur  = conn.cursor()

    header("FREQUENCY DISCLOSURE REPORT")

    freqs = cur.execute("""
        SELECT f.aes_id, f.timestamp, f.frequency, f.beam_type, f.source_file,
               a.aircraft_types, a.is_military, w.label
        FROM freq_disclosures f
        LEFT JOIN aircraft a ON f.aes_id = a.aes_id
        LEFT JOIN watchlist w ON f.aes_id = w.aes_id
        ORDER BY f.timestamp
    """).fetchall()

    section(f"ALL FREQUENCY DISCLOSURES — {len(freqs)} FOUND")
    if not freqs:
        print(c("  No frequency disclosures logged yet.", Fore.WHITE + Style.DIM))
    for f in freqs:
        mil_tag = c(" [MILITARY]", Fore.RED) if f[6] else ''
        wl_tag  = c(f" ★ {f[7]}", Fore.RED) if f[7] else ''
        ac_type = (f[5] or '').split('|')[0][:40]
        print(f"\n  │  {c(f[0], Fore.YELLOW)}{mil_tag}{wl_tag}")
        print(f"  │  Timestamp   : {f[1][:30]}")
        print(f"  │  Frequency   : {c(f[2] + ' MHz', Fore.CYAN)} ({f[3] or 'Unknown beam'})")
        print(f"  │  Aircraft    : {ac_type}")
        print(f"  │  Source file : {f[4]}")
        divider()
    section_end()

    conn.close()

# ─── CMD: reset ───────────────────────────────────────────────────────────────
def cmd_reset(args):
    confirm = input(c("\n  [!] This will DELETE all ingested data. Type YES to confirm: ", Fore.RED))
    if confirm.strip() == 'YES':
        if os.path.exists(DB_PATH):
            os.remove(DB_PATH)
        print(c("  [✓] Database cleared.", Fore.GREEN))
        init_db()
    else:
        print(c("  Cancelled.", Fore.YELLOW))

# ─── Main entry ───────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        prog='lband_analyzer',
        description='L-Band ACARS Intelligence Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__
    )
    sub = parser.add_subparsers(dest='command')

    p_ingest = sub.add_parser('ingest', help='Ingest one or more CSV files')
    p_ingest.add_argument('files', nargs='+', help='CSV file paths to ingest')

    sub.add_parser('report',     help='Full summary report')
    sub.add_parser('military',   help='Military-only report')
    sub.add_parser('formations', help='Formation/coordinated activity detection')
    sub.add_parser('theater',    help='GES/theater movement analysis')
    sub.add_parser('freqdump',   help='All frequency disclosures')

    p_ac = sub.add_parser('aircraft', help='Lookup a single aircraft by AES ID')
    p_ac.add_argument('aes_id', help='AES/ICAO hex ID (e.g. AE11EA)')

    p_wl = sub.add_parser('watchlist', help='Manage watchlist')
    p_wl.add_argument('action', choices=['add', 'report'])
    p_wl.add_argument('aes_id', nargs='?', help='AES ID to add')
    p_wl.add_argument('label',  nargs='*', help='Label/description')

    sub.add_parser('reset', help='Clear all data and start fresh')

    args = parser.parse_args()

    dispatch = {
        'ingest':     cmd_ingest,
        'report':     cmd_report,
        'military':   cmd_military,
        'formations': cmd_formations,
        'theater':    cmd_theater,
        'freqdump':   cmd_freqdump,
        'aircraft':   cmd_aircraft,
        'watchlist':  cmd_watchlist,
        'reset':      cmd_reset,
    }

    if args.command in dispatch:
        dispatch[args.command](args)
    else:
        parser.print_help()

if __name__ == '__main__':
    main()