import sys
import os
import time
import threading
import sqlite3
import numpy as np
import joblib
import warnings
from collections import defaultdict
from scapy.all import sniff, get_working_ifaces, conf
from scapy.layers.inet import IP, TCP, UDP
from colorama import init, Fore, Style
from win10toast import ToastNotifier

# Khởi tạo màu sắc và tắt cảnh báo
init(autoreset=True)
warnings.filterwarnings('ignore')

# Khởi tạo đối tượng thông báo Desktop
toaster = ToastNotifier()

# ==========================================
# CẤU HÌNH ĐƯỜNG DẪN TỰ ĐỘNG & GIỚI HẠN HỆ THỐNG
# ==========================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT_DIR = os.path.dirname(BASE_DIR)
DB_PATH = os.path.join(BASE_DIR, 'ids_logs.db')
MODEL_DIR = os.path.join(ROOT_DIR, 'Model')
RF_MODEL_PATH = os.path.join(MODEL_DIR, 'RF_IDS_Multi.pkl') if os.path.exists(os.path.join(MODEL_DIR, 'RF_IDS_Multi.pkl')) else os.path.join(BASE_DIR, 'RF_IDS_Multi.pkl')
SVM_MODEL_PATH = os.path.join(MODEL_DIR, 'SVM_IDS_Multi.pkl')

MAX_DB_RECORDS = 20000  # Giới hạn tối đa 20.000 bản ghi mới nhất (Tự động xoay vòng chống tràn DB)
MAX_FLOWS = 5000        # Giới hạn số luồng IP lưu trong RAM chống tràn bộ nhớ khi bị IP Spoofing
TOAST_COOLDOWN = 10.0   # Thời gian chờ tối thiểu (giây) giữa 2 lần bật Pop-up Desktop chống tràn thread Win32
COMMIT_INTERVAL = 0.2   # Chu kỳ gom nhóm commit SQLite (giây) giúp tăng tốc ghi DB gấp 50 lần khi bị Flood

# Các cổng dịch vụ nền hợp lệ của Windows / Trình duyệt (QUIC 443, DNS 53, mDNS 5353, SSDP 1900, NetBIOS 137/138, DHCP 67/68, NTP 123)
BENIGN_UDP_PORTS = {53, 67, 68, 123, 137, 138, 443, 1900, 5353, 5355}

# Danh sách 13 đặc trưng chuẩn khớp 100% với Model/train-model-ids.ipynb
FEATURES_13 = [
    'Protocol',
    'Flow Duration', 'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean',
    'Min Packet Length', 'Max Packet Length',
    'Packet Length Mean', 'Packet Length Variance',
    'SYN Flag Count', 'RST Flag Count', 'ACK Flag Count', 'URG Flag Count'
]

print(Fore.CYAN + Style.BRIGHT + "=" * 65)
print(Fore.CYAN + Style.BRIGHT + "🛡️ HỆ THỐNG PHÒNG THỦ AI-IDS (CORE ENGINE - 13 FEATURES) 🛡️")
print(Fore.CYAN + Style.BRIGHT + "=" * 65)

# ==========================================
# 1. KHỞI TẠO DATABASE (SQLITE3 - WAL MODE)
# ==========================================
print("[*] Đang kết nối Cơ sở dữ liệu SQLite...")
conn = sqlite3.connect(DB_PATH, check_same_thread=False, timeout=10)
db_lock = threading.Lock()
cursor = conn.cursor()
# Bật chế độ WAL giúp đọc/ghi đồng thời tốc độ cao, không bị lỗi "database is locked"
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
# 2. ĐỊNH NGHĨA KIẾN TRÚC MODEL TỰ XÂY DỰNG (FROM SCRATCH - 13 ĐẶC TRƯNG)
# ==========================================
class ScratchDecisionTree:
    """Cây quyết định CART tự cài đặt bằng NumPy (Tối ưu hóa Vectorized Gini Impurity)."""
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
    """Mô hình Random Forest Đa lớp tự xây dựng (Bootstrap Aggregating + Majority Voting - 13 Đặc trưng)."""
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
        self.history_ = {'train_loss': [], 'val_loss': [], 'train_acc': [], 'val_acc': []}

    def predict(self, X):
        X_arr = np.asarray(X, dtype=np.float64)
        if X_arr.ndim == 1:
            X_arr = X_arr.reshape(1, -1)

        # Đường đi nhanh (Fast-path ~0.03ms/gói) khi dự đoán 1 gói tin đơn lẻ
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
    """Mô hình Đa lớp Linear SVM (One-vs-Rest) tự xây dựng (Tích hợp Log1p + Z-Score Scaler & Hinge Loss)."""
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
        self.history_ = {'train_loss': [], 'val_loss': [], 'train_acc': [], 'val_acc': []}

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


# Đăng ký 3 class vào __main__ để joblib/pickle luôn nạp được model từ thư mục Model/
import __main__
__main__.ScratchDecisionTree = ScratchDecisionTree
__main__.CustomRandomForestClassifier = CustomRandomForestClassifier
__main__.CustomLinearSVMClassifier = CustomLinearSVMClassifier


def load_ai_model():
    if os.path.exists(SVM_MODEL_PATH):
        print(Fore.YELLOW + "CHỌN BỘ NÃO AI PHÂN LOẠI (13 ĐẶC TRƯNG - FROM SCRATCH):")
        print(Fore.GREEN + "  [1] Custom Random Forest (RF_IDS_Multi.pkl - Độ chính xác 99.40%) [Mặc định]" + Fore.RESET)
        print("  [2] Custom Linear SVM    (SVM_IDS_Multi.pkl - Độ chính xác 97.00%)")
        m_choice = input(Fore.CYAN + "[?] Chọn mô hình AI (1-2, Mặc định = 1): ").strip()
        chosen_path = SVM_MODEL_PATH if m_choice == '2' else RF_MODEL_PATH
    else:
        chosen_path = RF_MODEL_PATH

    try:
        print(f"\n[*] Đang tải mô hình từ: {chosen_path}")
        loaded_model = joblib.load(chosen_path)
        loaded_model.n_jobs = 1
        print(Fore.GREEN + f"[+] Tải bộ não AI ({type(loaded_model).__name__} | 13 Đặc trưng) thành công!\n")
        return loaded_model
    except Exception as e:
        print(Fore.RED + f"[!] LỖI: Không thể nạp file model tại '{chosen_path}'. Chi tiết: {e}")
        sys.exit(1)


model = load_ai_model()

# Lưu lịch sử cửa sổ trượt các tuple (timestamp_sec, payload_length)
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
packet_counter = 0
attack_counter = 0
last_toast_time = 0.0
last_commit_time = 0.0
pending_commits = 0


def background_db_flusher():
    """Luồng chạy ngầm tự động đẩy các bản ghi còn chờ xuống đĩa sau 0.2 giây khi hết đợt Flood."""
    global pending_commits, last_commit_time
    while True:
        time.sleep(COMMIT_INTERVAL)
        if pending_commits > 0 and (time.time() - last_commit_time >= COMMIT_INTERVAL):
            with db_lock:
                if pending_commits > 0:
                    try:
                        conn.commit()
                        pending_commits = 0
                        last_commit_time = time.time()
                    except Exception:
                        pass


flusher_thread = threading.Thread(target=background_db_flusher, daemon=True)
flusher_thread.start()


# ==========================================
# 3. HÀM BẮT GÓI TIN VÀ DỰ ĐOÁN (13 ĐẶC TRƯNG)
# ==========================================
def process_packet(packet):
    global packet_counter, attack_counter, last_toast_time, last_commit_time, pending_commits
    try:
        if not packet.haslayer(IP):
            return

        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

        # Bỏ qua gói tin do chính Máy Phòng Thủ gửi đi ra ngoài Internet (tránh tự báo động chính mình khi lướt web)
        if src_ip in LOCAL_IPS and dst_ip not in LOCAL_IPS and dst_ip != '127.0.0.1':
            return

        packet_counter += 1
        protocol = packet[IP].proto

        # Trích xuất độ dài Payload và cổng tầng Giao vận (khớp chuẩn CICFlowMeter / CIC-DDoS2019)
        if packet.haslayer(TCP):
            length = len(packet[TCP].payload)
            sport, dport = packet[TCP].sport, packet[TCP].dport
        elif packet.haslayer(UDP):
            length = len(packet[UDP].payload)
            sport, dport = packet[UDP].sport, packet[UDP].dport
        else:
            length = len(packet[IP].payload)
            sport, dport = 0, 0

        # Giải phóng bộ nhớ nếu số lượng luồng IP giả mạo vượt ngưỡng MAX_FLOWS
        if len(flow_history) > MAX_FLOWS:
            flow_history.clear()

        now_ts = float(getattr(packet, 'time', time.time()))

        # Gom luồng theo Dịch vụ đích (dst_ip, protocol, service_port) đối với luồng nghi vấn Flood/Amplification,
        # giúp tính chính xác tốc độ Flow Bytes/s & Packets/s ngay cả khi kẻ tấn công xoay vòng IP giả mạo (IP Spoofing)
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

        min_len = float(min(lengths))
        max_len = float(max(lengths))
        mean_len = round(float(np.mean(lengths)), 2)
        var_len = round(float(np.var(lengths)), 2) if len(lengths) > 1 else 0.0

        # Tính toán 4 đặc trưng Thời gian & Tốc độ luồng (Đúng đơn vị Micro-giây của CICFlowMeter / CIC-DDoS2019)
        if len(timestamps) > 1:
            dur_sec = max(timestamps[-1] - timestamps[0], 1e-6)
            flow_dur = round(dur_sec * 1e6, 2)
            flow_byts_s = round(float(sum(lengths)) / dur_sec, 2)
            flow_pkts_s = round(float(len(lengths)) / dur_sec, 2)
            iats_us = np.diff(timestamps) * 1e6
            flow_iat_mean = round(float(np.mean(iats_us)), 2)
        else:
            # Gói đầu tiên khởi tạo luồng chuẩn đơn vị micro-giây (1 us = 1e-6 s)
            flow_dur = 1.0
            flow_byts_s = round(float(length) * 1e6, 2)
            flow_pkts_s = 1000000.0
            flow_iat_mean = 1.0

        # Trích xuất Cờ TCP (SYN, RST, ACK, URG cho model 13 đặc trưng + PSH cho kiểm duyệt giao thức)
        syn, rst, psh, ack, urg = 0, 0, 0, 0, 0
        if packet.haslayer(TCP):
            flags = packet[TCP].flags
            syn = 1 if 'S' in flags else 0
            rst = 1 if 'R' in flags else 0
            psh = 1 if 'P' in flags else 0
            ack = 1 if 'A' in flags else 0
            urg = 1 if 'U' in flags else 0

        # Đưa vector 13 đặc trưng vào AI dự đoán (Thứ tự khớp 100% với FEATURES_13 trong Model/train-model-ids.ipynb)
        features_13 = np.array([[
            protocol,
            flow_dur, flow_byts_s, flow_pkts_s, flow_iat_mean,
            min_len, max_len, mean_len, var_len,
            syn, rst, ack, urg
        ]], dtype=np.float64)
        prediction = int(model.predict(features_13)[0])

        # Lớp kiểm duyệt hậu xử lý (Protocol Sanity Guard) chống Báo động giả (False Positive) khi bật Wi-Fi lướt web:
        if prediction != 0:
            # 1) SYN Flood (Class 1) bắt buộc phải là gói TCP (proto=6) và không chứa cờ PSH của dữ liệu HTTP/HTTPS
            if prediction == 1 and (protocol != 6 or psh == 1):
                prediction = 0
            # 2) UDP Flood (2), MSSQL Amp (3), LDAP Amp (4) bắt buộc phải là gói UDP (proto=17)
            elif prediction in (2, 3, 4) and protocol != 17:
                prediction = 0
            elif prediction in (2, 3, 4) and packet.haslayer(UDP):
                # 3) Loại trừ lưu lượng UDP nền hợp lệ của Trình duyệt / Windows (QUIC 443, DNS 53, mDNS 5353...)
                if (sport in BENIGN_UDP_PORTS or dport in BENIGN_UDP_PORTS) and sport not in (1434, 389) and dport != 80:
                    prediction = 0
                # 4) Phân định chuẩn xác cổng phản xạ khuếch đại MSSQL (1434), LDAP (389) và UDP Flood (<400 bytes) ngay từ gói đầu tiên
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
            now = time.time()

            with db_lock:
                # Ghi log tấn công vào Database theo đúng múi giờ địa phương (localtime)
                cursor.execute(
                    "INSERT INTO attack_logs (timestamp, src_ip, dst_ip, attack_type, severity) "
                    "VALUES (datetime('now', 'localtime'), ?, ?, ?, ?)",
                    (src_ip, dst_ip, attack_name, severity)
                )
                pending_commits += 1

                # Tự động xoay vòng (Auto-Pruning): Mỗi 200 gói tấn công sẽ xóa bớt log cũ vượt ngưỡng MAX_DB_RECORDS
                if attack_counter % 200 == 0:
                    cursor.execute(
                        "DELETE FROM attack_logs WHERE id <= (SELECT MAX(id) - ? FROM attack_logs)",
                        (MAX_DB_RECORDS,)
                    )

                # Gom nhóm commit theo chu kỳ 0.2s hoặc đủ 50 gói để không nghẽn ổ cứng khi Flood
                if pending_commits >= 50 or (now - last_commit_time >= COMMIT_INTERVAL):
                    conn.commit()
                    pending_commits = 0
                    last_commit_time = now

            # In ra màn hình Terminal
            print(Fore.RED + Style.BRIGHT + f"🚨 [{attack_counter}] TẤN CÔNG: {src_ip} -> {dst_ip} | {attack_name} [{severity}]")

            # Bật cảnh báo Pop-up trên màn hình Desktop (Có giới hạn Cooldown chống treo luồng Win32)
            if severity == "HIGH" and (now - last_toast_time >= TOAST_COOLDOWN):
                last_toast_time = now
                try:
                    toaster.show_toast(
                        "🚨 CẢNH BÁO SOC - AI IDS",
                        f"Phát hiện {attack_name} từ IP: {src_ip}",
                        duration=3,
                        threaded=True
                    )
                except Exception:
                    pass
        else:
            if packet_counter % 50 == 0:
                print(Fore.GREEN + f"[✓] Đã kiểm tra {packet_counter} gói tin (Trạng thái: SẠCH)...")
    except Exception:
        pass


# ==========================================
# 4. CHỌN CARD MẠNG VÀ KÍCH HOẠT SNIFFER
# ==========================================
def select_interfaces():
    ifaces = get_working_ifaces()
    if not ifaces:
        return None

    # Tìm chính xác Card Wi-Fi/LAN thật (bỏ qua VMware, Virtual, Bluetooth, Tailscale và IP 169.254.x.x không kết nối)
    lan_idx = 0
    loop_idx = 0
    for idx, iface in enumerate(ifaces, start=1):
        ip_addr = getattr(iface, 'ip', '') or ''
        desc = iface.description.lower()
        if ip_addr == '127.0.0.1' or 'loopback' in desc:
            loop_idx = idx
        elif (
            ip_addr
            and not ip_addr.startswith('169.254.')
            and not any(k in desc for k in ('vmware', 'virtual', 'bluetooth', 'tailscale', 'loopback'))
        ):
            lan_idx = idx

    # Chế độ [0] chỉ gộp đúng Card LAN/Wi-Fi thật + Card Loopback (tránh bị kẹt bởi các card ảo Tailscale/Bluetooth ngắt kết nối)
    smart_pair = []
    if lan_idx > 0:
        smart_pair.append(ifaces[lan_idx - 1])
    if loop_idx > 0:
        smart_pair.append(ifaces[loop_idx - 1])
    if not smart_pair:
        smart_pair = [ifaces[0]]

    print(Fore.YELLOW + "DANH SÁCH CARD MẠNG (NPCAP INTERFACES):")
    print(Fore.GREEN + "  [0] Chế độ Kép Thông Minh: Card Wi-Fi/LAN chính + Card Loopback 127.0.0.1 [Mặc định]" + Fore.RESET)
    for idx, iface in enumerate(ifaces, start=1):
        ip_addr = getattr(iface, 'ip', '') or 'N/A'
        if idx == lan_idx:
            hint = Fore.CYAN + " <-- [Card Wi-Fi/LAN chính khi test 2 máy]" + Fore.RESET
        elif idx == loop_idx:
            hint = Fore.MAGENTA + " <-- [Card Loopback khi test Local 127.0.0.1]" + Fore.RESET
        else:
            hint = ""
        print(f"  [{idx}] {iface.description} (IP: {ip_addr}){hint}")

    if len(ifaces) == 1 and "Loopback" in ifaces[0].description:
        print(Fore.RED + "\n[!] CẢNH BÁO: Npcap hiện chỉ nhìn thấy Card Loopback (127.0.0.1)!")
        print(Fore.YELLOW + "    Nếu muốn bắt gói tin từ máy khác trong mạng LAN/Wi-Fi, hãy mở CMD/PowerShell")
        print(Fore.YELLOW + "    với quyền Administrator và chạy: & \"C:\\Program Files\\Npcap\\NPFInstall.exe\" -r2\n")

    choice = input(Fore.CYAN + f"[?] Chọn card mạng cần giám sát (0-{len(ifaces)}, Mặc định = 0): ").strip()
    if choice.isdigit():
        idx = int(choice)
        if 1 <= idx <= len(ifaces):
            return ifaces[idx - 1]
    return smart_pair if len(smart_pair) > 1 else smart_pair[0]


try:
    selected_iface = select_interfaces()
    # Loại trừ cổng 8501 của Streamlit Dashboard để không bắt nhầm lưu lượng tự làm mới giao diện Web
    BPF_FILTER = "(tcp or udp) and not port 8501"
    if isinstance(selected_iface, list):
        names = " + ".join(getattr(i, 'description', str(i)) for i in selected_iface)
        iface_desc = f"Chế độ Kép ({names})"
    elif selected_iface is not None:
        iface_desc = getattr(selected_iface, 'description', str(selected_iface))
    else:
        iface_desc = "Mặc định"

    print(Fore.CYAN + f"\n[*] Đang giám sát tốc độ cao trên: {iface_desc}")
    print(Fore.CYAN + f"[*] Bộ lọc BPF: {BPF_FILTER}\n")
    if selected_iface:
        sniff(iface=selected_iface, filter=BPF_FILTER, prn=process_packet, store=False)
    else:
        sniff(filter=BPF_FILTER, prn=process_packet, store=False)
except KeyboardInterrupt:
    with db_lock:
        conn.commit()
        conn.close()
    print(Fore.YELLOW + "\n[*] Đã đóng Database và dừng hệ thống IDS.")
    sys.exit(0)
