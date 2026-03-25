import random

for i in range(10):
    print({
        "sport": random.randint(1000, 50000),
        "dport": random.choice([80, 443, 22]),
        "payload": "normal"
    })