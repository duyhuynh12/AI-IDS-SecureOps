import sys
import os
import time
import sqlite3
import numpy as np
import joblib
import warnings
from functools import lru_cache
from collections import defaultdict
from scapy.all import sniff, get_working_ifaces
from scapy.layers.inet import IP, TCP, UDP
from colorama import init, Fore, Style

init(autoreset=True)
warnings.filterwarnings('ignore')

# ==========================================
# CẤU HÌNH ĐƯỜNG DẪN TỰ ĐỘNG & GIỚI HẠN DB
# ==========================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, 'backend', 'ids_logs.db') if os.path.exists(os.path.join(BASE_DIR, 'backend')) else os.path.join(BASE_DIR, 'ids_logs.db')
if os.path.exists(os.path.join(BASE_DIR, 'Model', 'RF_IDS_Multi.pkl')):
    MODEL_PATH = os.path.join(BASE_DIR, 'Model', 'RF_IDS_Multi.pkl')
elif os.path.exists(os.path.join(BASE_DIR, 'backend', 'RF_IDS_Multi.pkl')):
    MODEL_PATH = os.path.join(BASE_DIR, 'backend', 'RF_IDS_Multi.pkl')
else:
    MODEL_PATH = os.path.join(BASE_DIR, 'RF_IDS_Multi.pkl')

MAX_DB_RECORDS = 20000
MAX_FLOWS = 5000
BENIGN_UDP_PORTS = {53, 67, 68, 123, 137, 138, 443, 1900, 5353, 5355}

print(Fore.CYAN + Style.BRIGHT + "=" * 65)
print(Fore.CYAN + Style.BRIGHT + "🛡️ HỆ THỐNG PHÒNG THỦ AI-IDS (CORE ENGINE) 🛡️")
print(Fore.CYAN + Style.BRIGHT + "=" * 65)

# ==========================================
# 1. KHỞI TẠO DATABASE (SQLITE3 - WAL MODE)
# ==========================================
print("[*] Đang kết nối Cơ sở dữ liệu SQLite...")
conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
cursor = conn.cursor()
cursor.execute("PRAGMA journal_mode=WAL;")
cursor.execute("PRAGMA synchronous=NORMAL;")
cursor.execute('''
    CREATE TABLE IF NOT EXISTS attack_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp DATETIME DEFAULT (datetime('now', 'localtime')),
        src_ip TEXT,
        dst_ip TEXT,
        attack_type TEXT,
        severity TEXT
    )
''')
cursor.execute("CREATE INDEX IF NOT EXISTS idx_attack_logs_timestamp ON attack_logs(timestamp DESC);")
conn.commit()
print(Fore.GREEN + f"[+] Database '{DB_PATH}' đã sẵn sàng (WAL Mode | Giới hạn: {MAX_DB_RECORDS:,} dòng)!\n")


# ==========================================
# 2. ĐỊNH NGHĨA KIẾN TRÚC MODEL TỰ XÂY DỰNG (FROM SCRATCH) & TẢI MODEL
# ==========================================
class ScratchDecisionTree:
    """Cây quyết định CART tự cài đặt bằng NumPy."""
    def __init__(self, max_depth=14, min_samples_split=8, max_features='sqrt', n_classes=5):
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.max_features = max_features
        self.n_classes = n_classes
        self.tree = None

    def _predict_batch(self, node, X, indices, out):
        if node['is_leaf']:
            out[indices] = node['value']
            return
        mask = X[indices, node['feature']] <= node['threshold']
        left_idx = indices[mask]
        right_idx = indices[~mask]
        if len(left_idx) > 0:
            self._predict_batch(node['left'], X, left_idx, out)
        if len(right_idx) > 0:
            self._predict_batch(node['right'], X, right_idx, out)

    def predict(self, X):
        if X.shape[0] == 1:
            node = self.tree
            x_row = X[0]
            while not node['is_leaf']:
                if x_row[node['feature']] <= node['threshold']:
                    node = node['left']
                else:
                    node = node['right']
            return np.array([node['value']], dtype=np.int64)

        out = np.empty(X.shape[0], dtype=np.int64)
        self._predict_batch(self.tree, X, np.arange(X.shape[0]), out)
        return out


class CustomRandomForestClassifier:
    """Mô hình Random Forest Đa lớp tự xây dựng."""
    def __init__(self, n_estimators=25, max_depth=14, min_samples_split=8, max_features='sqrt', random_state=42, n_jobs=1):
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.min_samples_split = min_samples_split
        self.max_features = max_features
        self.random_state = random_state
        self.n_jobs = n_jobs
        self.trees = []
        self.n_classes = 5
        self.n_features_in_ = 13

    def predict(self, X):
        X_arr = np.asarray(X, dtype=np.float64)
        if X_arr.ndim == 1:
            X_arr = X_arr.reshape(1, -1)

        if X_arr.shape[0] == 1:
            x_row = X_arr[0]
            votes = np.zeros(self.n_classes, dtype=np.int64)
            for tree in self.trees:
                node = tree.tree
                while not node['is_leaf']:
                    if x_row[node['feature']] <= node['threshold']:
                        node = node['left']
                    else:
                        node = node['right']
                votes[node['value']] += 1
            return np.array([int(np.argmax(votes))], dtype=np.int64)

        tree_preds = np.array([tree.predict(X_arr) for tree in self.trees])
        n_samples = X_arr.shape[0]
        final_preds = np.empty(n_samples, dtype=np.int64)
        for j in range(n_samples):
            final_preds[j] = np.argmax(np.bincount(tree_preds[:, j], minlength=self.n_classes))
        return final_preds


class CustomLinearSVMClassifier:
    """Mô hình Đa lớp Linear SVM (One-vs-Rest) tự xây dựng (Tích hợp Log1p + Z-Score Scaler)."""
    def __init__(self, lr=0.02, reg_lambda=0.0002, n_epochs=60, batch_size=256, random_state=42, n_jobs=1):
        self.lr = lr
        self.reg_lambda = reg_lambda
        self.n_epochs = n_epochs
        self.batch_size = batch_size
        self.random_state = random_state
        self.n_jobs = n_jobs
        self.mean_ = None
        self.std_ = None
        self.W = None
        self.b = None
        self.classes_ = None
        self.n_features_in_ = 13

    def _scale(self, X):
        X_log = np.log1p(np.maximum(0.0, X))
        return (X_log - self.mean_) / self.std_

    def decision_function(self, X):
        X_arr = np.asarray(X, dtype=np.float64)
        if X_arr.ndim == 1:
            X_arr = X_arr.reshape(1, -1)
        X_scaled = self._scale(X_arr)
        return X_scaled @ self.W.T + self.b

    def predict(self, X):
        scores = self.decision_function(X)
        return self.classes_[np.argmax(scores, axis=1)]


import __main__
__main__.ScratchDecisionTree = ScratchDecisionTree
__main__.CustomRandomForestClassifier = CustomRandomForestClassifier
__main__.CustomLinearSVMClassifier = CustomLinearSVMClassifier

try:
    print(f"[*] Đang tải mô hình từ: {MODEL_PATH}")
    model = joblib.load(MODEL_PATH)
    model.n_jobs = 1
    print(Fore.GREEN + f"[+] Tải bộ não AI ({type(model).__name__}) thành công!\n")
except Exception as e:
    print(Fore.RED + f"[!] LỖI: Không tìm thấy file model. Vui lòng kiểm tra lại. Chi tiết: {e}")
    sys.exit(1)


@lru_cache(maxsize=4096)
def predict_cached_13(
    protocol, flow_dur, flow_byts_s, flow_pkts_s, flow_iat_mean,
    min_len, max_len, mean_len, var_len,
    syn, rst, ack, urg
):
    features = np.array([[
        protocol, flow_dur, flow_byts_s, flow_pkts_s, flow_iat_mean,
        min_len, max_len, mean_len, var_len,
        syn, rst, ack, urg
    ]], dtype=np.float64)
    return int(model.predict(features)[0])


@lru_cache(maxsize=4096)
def predict_cached_10(protocol, min_len, max_len, mean_len, var_len, fin, rst, psh, ack, urg):
    features = np.array([[protocol, min_len, max_len, mean_len, var_len, fin, rst, psh, ack, urg]], dtype=np.float64)
    return int(model.predict(features)[0])


MODEL_N_FEATURES = int(getattr(model, 'n_features_in_', 13))
print(Fore.CYAN + f"[*] Hệ thống IDS đang chạy ({MODEL_N_FEATURES} đặc trưng). Đang rà quét card mạng...")

flow_history = defaultdict(list)
MAX_HISTORY = 10
LABELS_MULTI = {
    0: 'SẠCH (BENIGN)', 1: 'SYN FLOOD', 2: 'UDP FLOOD',
    3: 'MSSQL AMPLIFICATION', 4: 'LDAP AMPLIFICATION'
}
LOCAL_IPS = {
    getattr(i, 'ip', '')
    for i in get_working_ifaces()
    if getattr(i, 'ip', '') and getattr(i, 'ip', '') != '127.0.0.1'
}
attack_counter = 0


# ==========================================
# 3. HÀM BẮT GÓI TIN VÀ DỰ ĐOÁN
# ==========================================
def process_packet(packet):
    global attack_counter
    try:
        if not packet.haslayer(IP):
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        if src_ip in LOCAL_IPS and dst_ip not in LOCAL_IPS and dst_ip != '127.0.0.1':
            return

        protocol = packet[IP].proto

        if packet.haslayer(TCP):
            length = len(packet[TCP].payload)
            sport, dport = packet[TCP].sport, packet[TCP].dport
        elif packet.haslayer(UDP):
            length = len(packet[UDP].payload)
            sport, dport = packet[UDP].sport, packet[UDP].dport
        else:
            length = len(packet[IP].payload)
            sport, dport = 0, 0

        if len(flow_history) > MAX_FLOWS:
            flow_history.clear()

        now_ts = float(getattr(packet, 'time', time.time()))
        if sport in (1434, 389):
            flow_key = f"amp:{dst_ip}:{protocol}:{sport}"
        elif dport == 80:
            flow_key = f"Target80:{dst_ip}:{protocol}:{dport}"
        else:
            flow_key = f"{src_ip}->{dst_ip}:{protocol}"

        flow_history[flow_key].append((now_ts, length))
        if len(flow_history[flow_key]) > MAX_HISTORY:
            flow_history[flow_key].pop(0)

        window = flow_history[flow_key]
        lengths = [item[1] for item in window]
        timestamps = [item[0] for item in window]

        min_len = min(lengths)
        max_len = max(lengths)
        mean_len = round(float(np.mean(lengths)), 2)
        var_len = round(float(np.var(lengths)), 2) if len(lengths) > 1 else 0.0

        if len(timestamps) > 1:
            dur_sec = max(timestamps[-1] - timestamps[0], 1e-6)
            flow_dur = round(dur_sec * 1e6, 2)
            flow_byts_s = round(float(sum(lengths)) / dur_sec, 2)
            flow_pkts_s = round(float(len(lengths)) / dur_sec, 2)
            flow_iat_mean = round(float(np.mean(np.diff(timestamps) * 1e6)), 2)
        else:
            flow_dur, flow_byts_s, flow_pkts_s, flow_iat_mean = 1.0, float(length), 1.0, 1.0

        fin, syn, rst, psh, ack, urg = 0, 0, 0, 0, 0, 0
        if packet.haslayer(TCP):
            flags = packet[TCP].flags
            fin = 1 if 'F' in flags else 0
            syn = 1 if 'S' in flags else 0
            rst = 1 if 'R' in flags else 0
            psh = 1 if 'P' in flags else 0
            ack = 1 if 'A' in flags else 0
            urg = 1 if 'U' in flags else 0

        if MODEL_N_FEATURES == 13:
            prediction = predict_cached_13(
                protocol, flow_dur, flow_byts_s, flow_pkts_s, flow_iat_mean,
                min_len, max_len, mean_len, var_len,
                syn, rst, ack, urg
            )
        else:
            prediction = predict_cached_10(protocol, min_len, max_len, mean_len, var_len, fin, rst, psh, ack, urg)

        if prediction != 0:
            if prediction == 1 and (protocol != 6 or psh == 1):
                prediction = 0
            elif prediction in (2, 3, 4) and protocol != 17:
                prediction = 0
            elif prediction in (2, 3, 4) and packet.haslayer(UDP):
                if (sport in BENIGN_UDP_PORTS or dport in BENIGN_UDP_PORTS) and sport not in (1434, 389) and dport != 80:
                    prediction = 0
                elif sport == 389 and max_len >= 1000:
                    prediction = 4
                elif sport == 1434 and 400 <= max_len <= 600:
                    prediction = 3
                elif sport not in (1434, 389) and max_len < 400:
                    prediction = 2

        if prediction != 0:
            attack_counter += 1
            attack_name = LABELS_MULTI.get(prediction, "UNKNOWN")
            severity = "HIGH" if prediction in [3, 4] else "MEDIUM"

            cursor.execute(
                "INSERT INTO attack_logs (timestamp, src_ip, dst_ip, attack_type, severity) "
                "VALUES (datetime('now', 'localtime'), ?, ?, ?, ?)",
                (src_ip, dst_ip, attack_name, severity)
            )
            if attack_counter % 200 == 0:
                cursor.execute(
                    "DELETE FROM attack_logs WHERE id <= (SELECT MAX(id) - ? FROM attack_logs)",
                    (MAX_DB_RECORDS,)
                )
            conn.commit()

            print(Fore.RED + Style.BRIGHT + f"🚨 GHI NHẬN TẤN CÔNG: {src_ip} -> {dst_ip} | {attack_name}")
    except Exception:
        pass


try:
    ifaces = get_working_ifaces()
    BPF_FILTER = "(tcp or udp) and not port 8501"
    sniff(iface=ifaces if len(ifaces) > 1 else None, filter=BPF_FILTER, prn=process_packet, store=False)
except KeyboardInterrupt:
    conn.close()
    print(Fore.YELLOW + "\n[*] Đã đóng Database và dừng hệ thống IDS.")
    sys.exit(0)
