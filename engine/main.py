import requests
import time
import docker
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
import subprocess
import os

PROM = "http://kt-prometheus:9090"
CHECK_INTERVAL = 30
COOLDOWN = 300

IGNORE = ["kt-ai", "kt-autheal"]

heal_cache = {}
baseline_containers = set()

client = docker.from_env()

print("KT MCS-AIOps Security Engine started")

model = IsolationForest(contamination=0.15)
history = []

# --------------------------------------------------

def prom(query):
    try:
        r = requests.get(f"{PROM}/api/v1/query", params={"query": query}, timeout=5)
        return r.json()["data"]["result"]
    except:
        return []

# --------------------------------------------------

def restart_container(name):
    now = time.time()

    if name in heal_cache and now - heal_cache[name] < COOLDOWN:
        print("⏳ Cooldown:", name)
        return

    heal_cache[name] = now

    try:
        c = client.containers.get(name)
        c.restart()
        print("✅ Restarted:", name)
    except Exception as e:
        print("Restart failed:", e)

# --------------------------------------------------

def quarantine_container(name):
    try:
        c = client.containers.get(name)
        c.update(mem_limit="256m", cpu_quota=50000)
        print("🛑 Quarantined:", name)
    except Exception as e:
        print("Quarantine failed:", e)

# --------------------------------------------------

def detect_ssh_bruteforce():
    try:
        output = subprocess.check_output(
            "grep 'Failed password' /var/log/auth.log | tail -n 20",
            shell=True
        ).decode()

        if output.count("Failed password") > 5:
            print("🚨 SSH BRUTE FORCE DETECTED")
    except:
        pass

# --------------------------------------------------

def detect_crypto_miner(container):
    try:
        top = container.top()
        for proc in top["Processes"]:
            cmd = " ".join(proc)
            if any(x in cmd.lower() for x in ["xmrig", "miner", "crypto"]):
                print("🚨 Crypto miner detected in", container.name)
                quarantine_container(container.name)
    except:
        pass

# --------------------------------------------------

while True:
    try:
        running = client.containers.list()
        running_names = [c.name for c in running]

        # ---- Drift Detection ----
        if not baseline_containers:
            baseline_containers.update(running_names)

        for cname in running_names:
            if cname not in baseline_containers:
                print("🚨 Container drift detected:", cname)
                quarantine_container(cname)

        # ---- SSH Security ----
        detect_ssh_bruteforce()

        # ---- Metrics ----
        cpu = prom('1 - avg(rate(node_cpu_seconds_total{mode="idle"}[2m]))')
        cpu_val = float(cpu[0]["value"][1]) if cpu else 0

        mem = prom('node_memory_MemAvailable_bytes')
        mem_val = float(mem[0]["value"][1]) if mem else 0

        http = prom('probe_success')
        http_val = np.mean([float(x["value"][1]) for x in http]) if http else 1

        features = [cpu_val, mem_val, http_val]
        history.append(features)
        history = history[-50:]

        if len(history) >= 10:
            df = pd.DataFrame(history, columns=["cpu","mem","http"])
            model.fit(df)
            pred = model.predict([features])

            if pred[0] == -1 or http_val < 0.5:
                print("🚨 Infra anomaly detected")

                for c in running:
                    if c.name in IGNORE:
                        continue
                    if c.status != "running":
                        restart_container(c.name)

        # ---- Container Level Security ----
        for c in running:
            if c.name in IGNORE:
                continue

            detect_crypto_miner(c)

    except Exception as e:
        print("ENGINE ERROR:", e)

    time.sleep(CHECK_INTERVAL)
