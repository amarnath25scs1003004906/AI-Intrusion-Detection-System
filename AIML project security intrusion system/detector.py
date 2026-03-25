import json
from joblib import load
import numpy as np

class SignatureDetector:
    def __init__(self):
        with open("rules.json") as f:
            self.rules = json.load(f)

    def check(self, pkt):
        for rule in self.rules:
            if rule["keyword"] in pkt.get("payload", ""):
                return rule
        return None


class AnomalyDetector:
    def __init__(self):
        try:
            self.model = load("model.joblib")
        except:
            self.model = None

    def predict(self, pkt):
        if not self.model:
            return 0

        features = np.array([
            pkt.get("sport", 0),
            pkt.get("dport", 0),
            len(pkt.get("payload", "")),
            pkt.get("proto", 0)
        ]).reshape(1, -1)

        return self.model.predict(features)[0]


class ResponseEngine:
    def respond(self, pkt):
        print("⚠ Blocking IP:", pkt.get("src"))