"""Isolation Forest over per-source traffic in 10-second windows."""
from sklearn.ensemble import IsolationForest

WINDOW = 10

def features(w):
    n = w["n"]
    return [n, len(w["ports"]), w["syn"] / n, w["udp"] / n, w["bytes"] / n]

MIN_WINDOWS = 100

class AnomalyModel:
    """Stays off until it has learned from real normal traffic."""
    def __init__(self):
        self.model = None
        self.collected = None
        self.windows = {}

    def fit(self, rows):
        if len(rows) < MIN_WINDOWS:
            raise ValueError(f"Need {MIN_WINDOWS} traffic windows, got {len(rows)}. Capture for longer.")
        self.model = IsolationForest(contamination=0.01, random_state=42).fit(rows)

    def observe(self, src, proto, dport, syn, size, now):
        done = None
        if src in self.windows and now - self.windows[src]["start"] >= WINDOW:
            done = self._score(self.windows.pop(src))
        w = self.windows.setdefault(src, {"start": now, "n": 0, "ports": set(), "syn": 0, "udp": 0, "bytes": 0})
        w["n"] += 1
        w["ports"].add(dport)
        w["syn"] += syn
        w["udp"] += proto == "UDP"
        w["bytes"] += size
        return done

    def flush(self, now):
        old = [s for s, w in self.windows.items() if now - w["start"] >= WINDOW]
        return [(s, r) for s in old if (r := self._score(self.windows.pop(s)))]

    def _score(self, w):
        x = features(w)
        if w["n"] < 20:
            return None
        if self.collected is not None:
            self.collected.append(x)
        if self.model is None or self.model.predict([x])[0] == 1:
            return None
        return f"{x[0]} packets, {x[1]} ports, SYN {x[2]:.0%}, UDP {x[3]:.0%}, avg {x[4]:.0f} B"
