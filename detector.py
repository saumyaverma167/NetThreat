"""Rule-based detection using sliding time windows."""
import sqlite3, threading, time
from collections import defaultdict, deque
from anomaly import AnomalyModel

# name: (window seconds, threshold, severity)
RULES = {
    "Port Scan":   (10, 15, "Medium"),   # distinct ports
    "SYN Flood":   (10, 100, "High"),    # SYNs to one port
    "ICMP Flood":  (10, 50, "High"),     # ping requests
    "Brute Force": (60, 10, "High"),     # connections to a login port
}
LOGIN_PORTS = {21, 22, 23, 3389}
COOLDOWN = 30

class Detector:
    def __init__(self, db="ids.db"):
        self.lock = threading.Lock()
        self.events = defaultdict(deque)
        self.last_alert = {}
        self.packets = 0
        self.model = AnomalyModel()
        self.db = sqlite3.connect(db, check_same_thread=False)
        self.db.execute("""CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY,
            time TEXT, type TEXT, severity TEXT, source TEXT, detail TEXT)""")

    def process(self, src, proto, dport=None, syn=False, echo=False, now=None, size=60):
        now = now or time.time()
        with self.lock:
            self.packets += 1
            found = self.model.observe(src, proto, dport, syn, size, now)
            if found:
                self._save("Anomaly (ML)", "Medium", src, found, now)
            if proto == "TCP" and syn:
                self._check("Port Scan", src, (src,), dport, now, distinct=True)
                self._check("SYN Flood", src, (src, dport), dport, now)
                if dport in LOGIN_PORTS:
                    self._check("Brute Force", src, (src, dport), dport, now)
            elif proto == "ICMP" and echo:
                self._check("ICMP Flood", src, (src,), None, now)

    def _check(self, rule, src, key, value, now, distinct=False):
        window, limit, severity = RULES[rule]
        q = self.events[(rule, *key)]
        q.append((now, value))
        while q and now - q[0][0] > window:
            q.popleft()
        count = len({v for _, v in q}) if distinct else len(q)
        if count < limit or now - self.last_alert.get((rule, src), 0) < COOLDOWN:
            return
        self.last_alert[(rule, src)] = now
        unit = "ports" if distinct else "packets"
        detail = f"{count} {unit} in {window}s" + (f" (port {value})" if value and not distinct else "")
        self._save(rule, severity, src, detail, now)

    def _save(self, kind, severity, src, detail, now):
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now))
        self.db.execute("INSERT INTO alerts(time,type,severity,source,detail) VALUES(?,?,?,?,?)",
                        (stamp, kind, severity, src, detail))
        self.db.commit()

    def flush(self, now=None):
        now = now or time.time()
        with self.lock:
            for src, found in self.model.flush(now):
                self._save("Anomaly (ML)", "Medium", src, found, now)

    def query(self, sql):
        with self.lock:
            return self.db.execute(sql).fetchall()

    def clear(self):
        with self.lock:
            self.db.execute("DELETE FROM alerts")
            self.db.commit()
            self.events.clear()
            self.last_alert.clear()
            self.model.windows.clear()
            self.packets = 0
