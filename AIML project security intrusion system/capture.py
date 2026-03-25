from scapy.all import sniff, IP, TCP, UDP, Raw
from detector import SignatureDetector, AnomalyDetector, ResponseEngine
from datetime import datetime

def packet_to_dict(pkt):
    data = {}

    if IP in pkt:
        data['src'] = pkt[IP].src
        data['dst'] = pkt[IP].dst
        data['proto'] = pkt[IP].proto

    if TCP in pkt:
        data['sport'] = pkt[TCP].sport
        data['dport'] = pkt[TCP].dport

    if UDP in pkt:
        data['sport'] = pkt[UDP].sport
        data['dport'] = pkt[UDP].dport

    if Raw in pkt:
        data['payload'] = pkt[Raw].load.decode(errors='ignore')

    data['time'] = datetime.now().isoformat()
    return data

sig = SignatureDetector()
anom = AnomalyDetector()
resp = ResponseEngine()

def process(pkt):
    data = packet_to_dict(pkt)

    sig_alert = sig.check(data)
    if sig_alert:
        print("Signature Alert:", sig_alert)
        resp.respond(data)

    anomaly = anom.predict(data)
    if anomaly == -1:
        print("Anomaly Detected:", data)
        resp.respond(data)

sniff(prn=process, store=0)