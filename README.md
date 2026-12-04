# 🛡️ SecureOps - Hệ Thống Phát Hiện Xâm Nhập Mạng Ứng Dụng AI (AI-IDS)

**SecureOps AI-IDS** là hệ thống Phát hiện Xâm nhập Mạng theo thời gian thực (**Real-time Network Intrusion Detection System**) kết hợp mô hình Học máy tự xây dựng từ đầu (**From-Scratch Custom Random Forest & Custom Linear SVM Multi-Class** với **13 đặc trưng Vật lý & Thời gian** huấn luyện trên bộ dữ liệu chuẩn **CIC-DDoS2019**), công cụ bắt gói tin tầng thấp (**Scapy & Npcap**), giao diện trung tâm điều hành an ninh mạng (**SOC Dashboard v1.3.0 - Streamlit**) và bộ công cụ giả lập tấn công kiểm thử xâm nhập tốc độ cao (**Pentest Traffic Engine L2/L3**).

---

## 🌟 Tính Năng Nổi Bật

### 1. Bộ Não AI Đa Lớp Tự Xây Dựng (`Model/RF_IDS_Multi.pkl` & `Model/SVM_IDS_Multi.pkl`)
Hệ thống tự cài đặt thuật toán **Custom Random Forest (25 cây CART + Bootstrap Aggregating)** và **Custom Linear SVM (One-vs-Rest Hinge Loss SGD + Log1p Z-Score Scaler)** bằng NumPy thuần, xử lý triệt để xung đột nhãn trên tập `CIC-DDoS2019` (`0` xung đột nhãn) và trích xuất trực tiếp **13 đặc trưng Vật lý & Thời gian thực** bằng thuật toán **Cửa sổ trượt (Sliding Window)**:

| Nhóm đặc trưng | Danh sách đặc trưng (`FEATURES_13`) |
| :--- | :--- |
| **Giao thức tầng 4** | `Protocol` (TCP = 6, UDP = 17) |
| **Động lực học & Tốc độ luồng** | `Flow Duration` ($\mu s$), `Flow Bytes/s`, `Flow Packets/s`, `Flow IAT Mean` ($\mu s$) |
| **Thống kê kích thước Payload** | `Min Packet Length`, `Max Packet Length`, `Packet Length Mean`, `Packet Length Variance` |
| **Cờ điều khiển TCP** | `SYN Flag Count`, `RST Flag Count`, `ACK Flag Count`, `URG Flag Count` |

Phân loại chính xác **5 trạng thái lưu lượng mạng** (Kiểm định: **Custom Random Forest đạt 99.40%**, **Custom Linear SVM đạt 97.00%**):
* `0` — **SẠCH (`BENIGN`)**: Lưu lượng mạng thông thường.
* `1` — **TCP SYN Flood (`MEDIUM`)**: Tấn công làm cạn kiệt tài nguyên kết nối ở tầng Giao vận (L4).
* `2` — **UDP Flood (`MEDIUM`)**: Tấn công làm ngập lụt băng thông mạng bằng gói tin UDP.
* `3` — **MSSQL Amplification (`HIGH`)**: Tấn công khuếch đại phản xạ qua giao thức MSSQL (Port `1434`).
* `4` — **LDAP Amplification (`HIGH`)**: Tấn công khuếch đại phản xạ cường độ cao qua giao thức LDAP (Port `389`).

### 2. Core IDS Sniffer (`backend/defender.py`)
* **Khởi chạy tự động hoàn toàn (Zero-Prompt Auto-Start)**: Tự động nạp mặc định bộ não **Custom Random Forest (`Model/RF_IDS_Multi.pkl` — 99.40%)** và chạy ngay không cần nhập lựa chọn thủ công.
* **Lắng nghe Đa Luồng Độc Lập trên mọi Card mạng hoạt động (`Multi-Threaded AsyncSniffer`)**: Tự động bỏ qua các card ảo ngắt kết nối (`169.254.x.x`, Bluetooth, Wi-Fi Direct) và mở 1 luồng bắt gói riêng biệt cho từng card đang hoạt động (**Wi-Fi, LAN, VMware VMnet, Loopback `127.0.0.1`**), đảm bảo bắt gói tin tức thời cả khi test 1 máy lẫn 2 máy mà không bị trễ chéo giữa các card.
* **Kiểm duyệt Giao thức Tầng 4 (`Protocol Sanity Guard` & `Inbound Filter`)**: Loại bỏ lưu lượng tự gửi đi của máy phòng thủ, lọc bỏ cổng `8501` của Dashboard và các dịch vụ nền hợp lệ (`QUIC 443`, `DNS 53`, `mDNS 5353`, `SSDP 1900`, `DHCP`, `NTP`) để ngăn chặn báo động giả (False Positive).
* **SQLite tốc độ cao (`WAL Mode` + Micro-Batch Commit)**: Gom nhóm commit theo chu kỳ `0.2s` (hoặc mỗi 50 gói) kèm luồng `background_db_flusher()`, lưu đúng giờ địa phương (`localtime`), tự động xoay vòng giữ tối đa `20.000` bản ghi mới nhất và giới hạn `5.000` luồng RAM chống tràn bộ nhớ khi bị giả mạo IP (`IP Spoofing`).
* **Cảnh báo Desktop (`Windows Toast Notification`)**: Tự động bật Pop-up khi phát hiện tấn công mức độ `CAO` (có `Cooldown 10 giây` chống tràn luồng Win32).

### 3. Trung Tâm Điều Hành SOC Dashboard (`backend/ids_dashboard.py` — v1.3.0)
Giao diện **Dark SOC Theme** cập nhật tự động mỗi 2 giây gồm 4 phân hệ chuyên sâu:
1. **📊 Bảng Điều Khiển (Real-time Dashboard)**:
   * **Thanh Top Bar**: Hiển thị tình trạng hệ thống, mức độ đe dọa chớp nháy, **Đồng hồ SOC thời gian thực** và dung lượng Database.
   * **4 Thẻ KPI Tổng quan** + **4 Thẻ Telemetry Thời gian đợt tấn công** (`Thời điểm bắn gói gần nhất` + đếm lùi giây, `Khung giờ & Thời lượng chiến dịch`, `Cường độ bắn đỉnh điểm Peak Rate`, `Mũi tấn công vừa ghi nhận`).
   * **Biểu đồ đa đường theo chu kỳ 10 giây** tách màu riêng cho 4 loại vũ khí, **Biểu đồ tròn phân bố tỷ lệ** và **Bảng Luồng Gói Tin Trực Tiếp (10 gói mới nhất)** tự động cuộn ngay tại trang chủ.
2. **🚨 Cảnh Báo (Alerts Center)**: Bộ lọc đa chiều theo **Khung thời gian bắn (`1 phút`, `5 phút`, `15 phút`, `1 giờ gần nhất`)**, Mức độ nguy hiểm (`CAO`, `TRUNG BÌNH`) và IP nguồn.
3. **🔍 Điều Tra (Threat Hunting & IP Forensics)**: Biểu đồ **Top 10 IP tấn công mạnh nhất**, tương quan vũ khí và **Hồ sơ truy vết chuyên sâu từng IP** (tổng số gói, thời gian hoạt động, vũ khí chủ lực và nhật ký chi tiết).
4. **📄 Báo Cáo (SOC Incident Reporting)**: Bảng tổng hợp thời lượng/tỷ lệ theo từng đợt bắn và hỗ trợ trích xuất hồ sơ ra 3 định dạng: **Excel/CSV (`.csv` UTF-8-SIG)**, **SIEM Log (`.json`)** và **Báo cáo Tóm tắt (`.md`)**.
* Tích hợp tính năng **Reset Database có xác nhận bảo mật 2 bước (2-Step Confirmation)** kèm reset `ID` về `1` và thu hồi dung lượng bằng `VACUUM`.

### 4. Hệ Thống Giả Lập Tấn Công Kiểm Thử (`attack/attacker.py` & `attack/pentest_traffic.py`)
* **Tốc độ bắn siêu cao (`1.500 – 3.000 gói/giây`)**: Giữ duy nhất 1 kết nối Npcap Socket cho cả chiến dịch 1.000 gói.
* **Tự động nhận diện môi trường Local & 2 Máy**:
  * Tự khóa đúng card `Software Loopback Interface 1 (127.0.0.1)` khi test trên 1 máy.
  * Tự gợi ý card cùng dải mạng và bắn gói hỏi **ARP lấy Unicast MAC thật** của máy mục tiêu khi test 2 máy qua LAN/Wi-Fi (tránh bị Router Wi-Fi bóp băng thông gói Broadcast).
* **7 chế độ kịch bản lưu lượng chuẩn hóa theo 13 đặc trưng**:
  * `[1]` TCP SYN Flood (`Protocol=6`, `flags="SA"`, `Len=6`)
  * `[2]` UDP Flood (`Protocol=17`, `dport=80`, `Len=310..390`)
  * `[3]` MSSQL Amplification (`Protocol=17`, `sport=1434`, `Len=410`)
  * `[4]` LDAP Amplification (`Protocol=17`, `sport=389`, `Len=1472`)
  * `[5]` **Tổng tấn công đa hướng (`Multi-Vector DDoS`)** — bắn trộn cả 4 loại theo từng chùm (`Micro-Bursts 20 gói`) để bảo toàn đặc trưng thời gian/tốc độ.
  * `[6]` **Mô phỏng Thực tế (`Mixed Traffic`)** — trộn 50% Lưu lượng Sạch (`HTTPS 443`, `DNS 53`, `SSH 22`) xen kẽ 50% DDoS Đa hướng để kiểm chứng khả năng lọc tách chính xác.
  * `[7]` **Kiểm thử Độ tin cậy (`Benign Only`)** — chỉ gửi 500 gói Lưu lượng Sạch hợp lệ để chứng minh tỷ lệ Báo động giả (`FPR = 0%`).

---

## 📁 Cấu Trúc Thư Mục Dự Án

```text
Pentest_Project/
├── Model/
│   ├── train-model-ids.ipynb    # Notebook tiền xử lý 13 đặc trưng & huấn luyện Custom RF / SVM từ đầu
│   ├── RF_IDS_Multi.pkl         # Mô hình Custom Random Forest 13 đặc trưng (Độ chính xác 99.40%)
│   └── SVM_IDS_Multi.pkl        # Mô hình Custom Linear SVM 13 đặc trưng (Độ chính xác 97.00%)
├── attack/
│   ├── attacker.py              # Công cụ giả lập tấn công tốc độ cao (Hỗ trợ cả 2 máy LAN L2 & Local L3)
│   └── pentest_traffic.py       # Công cụ giả lập tấn công nhanh trên Localhost (L3)
├── backend/
│   ├── defender.py              # Core Engine: Bắt gói tin, trích xuất 13 đặc trưng, AI dự đoán & ghi DB
│   ├── ids_dashboard.py         # Giao diện Web SOC Dashboard v1.3.0 (Streamlit)
│   └── ids_logs.db              # Cơ sở dữ liệu SQLite3 lưu nhật ký tấn công (tự động khởi tạo)
├── frontend/
│   └── CSS/
│       └── style.css            # Giao diện Dark SOC Theme, thẻ Telemetry & hiệu ứng chớp cảnh báo
├── sniffer_engine.py            # Bản Sniffer rút gọn chạy trên Terminal
├── requirements.txt             # Danh sách các thư viện Python cần cài đặt
├── .gitignore                   # Cấu hình loại trừ cache & file tạm SQLite WAL khỏi Git
└── README.md                    # Tài liệu hướng dẫn sử dụng dự án
```

---

## ⚙️ Hướng Dẫn Cài Đặt

### Bước 1: Yêu cầu hệ thống
1. **Python**: Phiên bản `3.10` trở lên.
2. **Npcap** (Bắt buộc trên Windows để Scapy bắt và gửi gói tin thô):
   * Tải và cài đặt từ [https://npcap.com/](https://npcap.com/).
   * Khi cài đặt, tích chọn:
     * ✅ *Support loopback traffic ("Npcap Loopback Adapter" will be created)*
     * ✅ *Install Npcap in WinPcap API-compatible Mode*

> **💡 Khắc phục nhanh nếu Npcap chỉ nhận Card Loopback mà chưa nhận Card Wi-Fi / LAN:**
> Mở **PowerShell bằng quyền Administrator** và chạy:
> ```powershell
> & "C:\Program Files\Npcap\NPFInstall.exe" -r2
> net stop npcap
> net start npcap
> ```

### Bước 2: Cài đặt thư viện Python
Mở Terminal tại thư mục gốc `Pentest_Project` và chạy:

```powershell
pip install -r requirements.txt
```

*(Nếu cài đặt trên máy tấn công phụ chỉ để chạy riêng file `attack/attacker.py`, chỉ cần cài: `pip install scapy colorama`).*

---

## 🚀 Hướng Dẫn Khởi Chạy & Kiểm Thử

### Kịch bản 1: Kiểm thử nhanh trên 1 máy (Localhost `127.0.0.1`)
Mở **3 cửa sổ Terminal với quyền Administrator**:

1. **Terminal 1 — Khởi chạy Core IDS (`backend/defender.py`):**
   ```powershell
   python backend/defender.py
   ```
   * Hệ thống sẽ tự động nạp mô hình **Custom Random Forest** và tự động lắng nghe đa luồng trên tất cả các card mạng đang hoạt động (gồm cả `Loopback 127.0.0.1`, `Wi-Fi/LAN` và `VMware`).

2. **Terminal 2 — Khởi chạy SOC Dashboard (`backend/ids_dashboard.py`):**
   ```powershell
   streamlit run backend/ids_dashboard.py
   ```
   * Truy cập giao diện web tại: `http://localhost:8501`.

3. **Terminal 3 — Khai hỏa tấn công (`attack/attacker.py`):**
   ```powershell
   python attack/attacker.py
   ```
   * Nhấn `Enter` chọn mặc định `127.0.0.1` $\rightarrow$ Nhập phím **`5`** (Tổng tấn công đa hướng) hoặc `1`..`4`.

---

### Kịch bản 2: Kiểm thử thực tế trên 2 máy (1 Máy Phòng Thủ — 1 Máy Tấn Công)
1. Kết nối cả 2 máy vào cùng một mạng Wi-Fi/LAN (hoặc máy ảo VMware chế độ Bridged/NAT).
2. **Trên Máy Phòng Thủ:**
   * Gõ `ipconfig` để lấy địa chỉ `IPv4 Address` (ví dụ: `192.168.1.222`).
   * Chạy `python backend/defender.py` (chọn `0` hoặc số thứ tự của Card Wi-Fi/LAN chính) và `streamlit run backend/ids_dashboard.py`.
3. **Trên Máy Tấn Công:**
   * Copy file `attack/attacker.py` sang máy tấn công, mở Terminal quyền Admin (`sudo` trên Linux) và chạy `python attacker.py`.
   * Nhập IP của Máy Phòng Thủ (`192.168.1.222`) $\rightarrow$ Nhấn `Enter` để tự động khóa đúng card mạng cùng dải IP $\rightarrow$ Chọn vũ khí `1..5` để khai hỏa.

---

### 🔎 Đối Chiếu Minh Chứng Trực Tiếp Bằng Wireshark
Bạn có thể mở song song **Wireshark** (chọn `Adapter for loopback traffic capture` khi test Local, hoặc chọn card `Wi-Fi` khi test 2 máy) và dán bộ lọc sau để đối chiếu gói tin mạng thật:

```text
tcp.dstport == 80 or udp.dstport == 80 or udp.srcport == 1434 or udp.srcport == 389
```

---

## ⚠️ Tuyên Bố Miễn Trừ Trách Nhiệm (Disclaimer)
Dự án này được xây dựng **chỉ nhằm mục đích nghiên cứu học thuật, đồ án môn học An toàn thông tin và kiểm thử trong môi trường phòng Lab được cấp phép**. Tuyệt đối không sử dụng các công cụ giả lập lưu lượng (`attack/attacker.py`, `attack/pentest_traffic.py`) để tấn công vào các hệ thống mạng khi chưa có sự cho phép hợp pháp.
