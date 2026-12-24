import argparse, csv, io, os, secrets, threading, time
from flask import Flask, Response, jsonify, render_template, request
from detector import Detector

app = Flask(__name__)
ids = Detector()
status = {"mode": "Stopped", "error": ""}

def handle(pkt):
    from scapy.all import IP, TCP, UDP, ICMP
    if IP not in pkt:
        return
    info = dict(src=pkt[IP].src, proto="OTHER", size=len(pkt), now=float(pkt.time))
    if TCP in pkt:
        flags = pkt[TCP].flags
        info.update(proto="TCP", dport=pkt[TCP].dport, syn=bool(flags & 0x02) and not flags & 0x10)
    elif UDP in pkt:
        info.update(proto="UDP", dport=pkt[UDP].dport)
    elif ICMP in pkt:
        info.update(proto="ICMP", echo=pkt[ICMP].type == 8)
    ids.process(**info)

def analyse_pcap(path):
    status["error"] = ""
    from scapy.all import PcapReader
    status["mode"] = "PCAP analysis"
    try:
        with PcapReader(path) as packets:
            for pkt in packets:
                handle(pkt)
        ids.flush(float("inf") if not ids.model.windows else max(w["start"] for w in ids.model.windows.values()) + 10)
    except Exception as e:
        status["error"] = str(e)

def flusher():
    while True:
        time.sleep(2)
        ids.flush()

@app.before_request
def auth():
    a = request.authorization
    user, pw = os.getenv("IDS_USER", "admin"), os.getenv("IDS_PASSWORD", "admin123")
    if not (a and secrets.compare_digest((a.username or "").encode(), user.encode())
            and secrets.compare_digest((a.password or "").encode(), pw.encode())):
        return Response("Login required", 401, {"WWW-Authenticate": 'Basic realm="SentinelIDS"'})

sniffer = None
capture_lock = threading.Lock()

def running():
    return bool(sniffer and sniffer.thread and sniffer.thread.is_alive())

def start_capture(iface=None):
    global sniffer
    from scapy.all import AsyncSniffer
    with capture_lock:
        if running():
            return
        sniffer = AsyncSniffer(prn=handle, store=False, iface=iface or None)
        sniffer.start()
        time.sleep(1)  # give permission or driver errors time to appear
        if running():
            status.update(mode="Capturing", error="")
        else:
            error = getattr(sniffer, "exception", None) or "check Npcap and run as Administrator"
            status.update(mode="Capture failed", error=str(error))

def stop_capture():
    with capture_lock:
        if running():
            sniffer.stop(join=False)
            sniffer.join(timeout=3)
        status.update(mode="Stopped", error="")

def learn_baseline(path):
    """Fits the anomaly model on a capture of your own normal traffic."""
    ids.model.collected = []
    analyse_pcap(path)
    if status["error"]:
        raise SystemExit(status["error"])
    rows, ids.model.collected = ids.model.collected, None
    try:
        ids.model.fit(rows)
    except ValueError as e:
        raise SystemExit(str(e))
    ids.clear()

@app.get("/")
def home():
    return render_template("index.html")

@app.get("/api/interfaces")
def interfaces():
    from scapy.all import conf
    return jsonify([i.name for i in conf.ifaces.values()])

@app.post("/api/capture/<action>")
def control(action):
    if not request.is_json or action not in ("start", "stop"):  # blocks cross-site form posts
        return "", 400
    if action == "start":
        start_capture(request.get_json().get("iface"))
    else:
        stop_capture()
    return jsonify(status)

@app.get("/api/data")
def data():
    rows = ids.query("SELECT time,type,severity,source,detail FROM alerts ORDER BY id DESC LIMIT 50")
    return jsonify(
        status=status, running=running(), packets=ids.packets,
        total=ids.query("SELECT COUNT(*) FROM alerts")[0][0],
        high=ids.query("SELECT COUNT(*) FROM alerts WHERE severity='High'")[0][0],
        types=ids.query("SELECT type,COUNT(*) FROM alerts GROUP BY type"),
        alerts=rows)

@app.post("/api/clear")
def clear():
    if not request.is_json:  # blocks cross-site form posts
        return "", 400
    ids.clear()
    return jsonify(ok=True)

@app.get("/export")
def export():
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["time", "type", "severity", "source", "detail"])
    w.writerows(ids.query("SELECT time,type,severity,source,detail FROM alerts"))
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=alerts.csv"})

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--baseline", help="capture of normal traffic for the anomaly model")
    p.add_argument("--pcap", help="analyse a capture file")
    p.add_argument("--host", default="127.0.0.1")
    args = p.parse_args()
    target, params = None, ()
    if args.baseline:
        learn_baseline(args.baseline)
    if args.pcap:
        target, params = analyse_pcap, (args.pcap,)
    else:
        threading.Thread(target=flusher, daemon=True).start()
    if target:
        threading.Thread(target=target, args=params, daemon=True).start()
    app.run(host=args.host, port=5000)
