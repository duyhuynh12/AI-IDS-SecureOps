# 🛡️ SecureOps - Hệ Thống Phát Hiện Xâm Nhập Mạng Ứng Dụng AI (AI-IDS)

**SecureOps AI-IDS** là hệ thống Phát hiện Xâm nhập Mạng theo thời gian thực (**Real-time Network Intrusion Detection System**) kết hợp mô hình Học máy tự xây dựng từ đầu (**From-Scratch Custom Random Forest & Custom Linear SVM Multi-Class** với **13 đặc trưng Vật lý & Thời gian** huấn luyện trên bộ dữ liệu **CIC-DDoS2019**), công cụ bắt gói tin tầng thấp (**Scapy & Npcap**), hệ thống quản trị giao diện trung tâm điều hành an ninh mạng (**SOC Dashboard - Streamlit**) và bộ công cụ giả lập tấn công kiểm thử xâm nhập (**Pentest Traffic Engine**).

---

## 🌟 Tính Năng Nổi Bật

### 1. Bộ Não AI Đa Lớp Tự Xây Dựng (`Model/RF_IDS_Multi.pkl` & `Model/SVM_IDS_Multi.pkl`)
Hệ thống tự cài đặt thuật toán **Custom Random Forest (CART Decision Trees + Bootstrap Aggregating)** và **Custom Linear SVM (One-vs-Rest Hinge Loss SGD + Log1p Z-Score Scaler)** bằng NumPy thuần, trích xuất trực tiếp **13 đặc trưng Vật lý & Thời gian thực** bằng thuật toán **Cửa sổ trượt (Sliding Window)**:
1. `Protocol` (Giao thức tầng Giao vận: TCP=6, UDP=17)
2. `Flow Duration` (Thời lượng luồng tính bằng micro-giây)
3. `Flow Bytes/s` (Tốc độ truyền byte/giây)
4. `Flow Packets/s` (Tốc độ gói tin/giây)
5. `Flow IAT Mean` (Khoảng thời gian trung bình giữa các gói tin đến)
6. `Min Packet Length` (Độ dài payload nhỏ nhất trong cửa sổ)
7. `Max Packet Length` (Độ dài payload lớn nhất trong cửa sổ)
8. `Packet Length Mean` (Độ dài payload trung bình)
9. `Packet Length Variance` (Phương sai độ dài payload)
10. `SYN Flag Count` (Cờ thiết lập kết nối TCP SYN)
11. `RST Flag Count` (Cờ ngắt kết nối TCP RST)
12. `ACK Flag Count` (Cờ xác nhận TCP ACK)
13. `URG Flag Count` (Cờ khẩn cấp TCP URG)

Phân loại chính xác 5 trạng thái lưu lượng mạng (Độ chính xác kiểm định đạt **99.40%**):
* `0` — **SẠCH (`BENIGN`)**: Lưu lượng mạng thông thường.
* `1` — **TCP SYN Flood (`MEDIUM`)**: Tấn công làm cạn kiệt tài nguyên kết nối ở tầng Giao vận (L4).
* `2` — **UDP Flood (`MEDIUM`)**: Tấn công làm ngập lụt băng thông mạng bằng gói tin UDP.
* `3` — **MSSQL Amplification (`HIGH`)**: Tấn công khuếch đại phản xạ qua giao thức MSSQL (Port `1434`).
* `4` — **LDAP Amplification (`HIGH`)**: Tấn công khuếch đại phản xạ cường độ cao qua giao thức LDAP (Port `389`).

### 2. Core IDS Sniffer (`backend/defender.py`)
* **Hỗ trợ đa Card mạng (Multi-Interface Sniffing)**: Tự động liệt kê các card mạng từ driver Npcap, cho phép giám sát đồng thời trên cả mạng LAN/Wi-Fi, mạng máy ảo VMware và Loopback (`127.0.0.1`).
* **Cơ sở dữ liệu SQLite tối ưu tốc độ cao (`WAL Mode` + Micro-Batch Commit)**: Gom nhóm commit theo chu kỳ `0.2s` cùng luồng chạy ngầm `background_db_flusher()`, cho phép ghi hàng nghìn cảnh báo mỗi giây đồng thời với việc truy vấn từ Dashboard mà không xảy ra xung đột khóa (`database is locked`).
* **Kiểm duyệt Giao thức Tầng 4 (`Protocol Sanity Guard`)**: Ngăn chặn 100% báo động giả (False Positive) đối với lưu lượng lướt web nền của Windows và Trình duyệt (HTTPS, QUIC 443, DNS 53, mDNS 5353).
* **Cơ chế tự động xoay vòng (`Auto-Pruning`) & Chống tràn RAM**: Tự động giới hạn tối đa `20.000` bản ghi mới nhất trong DB và giải phóng bộ nhớ luồng `flow_history` khi gặp tấn công giả mạo IP (`IP Spoofing`).
* **Cảnh báo Desktop (`Windows Toast Notification`)**: Tự động bật thông báo Pop-up khi phát hiện tấn công mức độ nguy hiểm `CAO` (có cơ chế `Cooldown 10s` chống tràn luồng hệ điều hành).

### 3. Trung Tâm Điều Hành SOC Dashboard (`backend/ids_dashboard.py`)
Giao diện trực quan theo phong cách **Dark SOC Theme** gồm 4 phân hệ:
1. **📊 Bảng Điều Khiển (Real-time Dashboard)**: Cập nhật tự động mỗi 2 giây các chỉ số KPI (`Tổng Số Cảnh Báo`, `Cảnh Báo Nguy Hiểm`, `Số IP Kẻ Tấn Công`, `Dung lượng DB`), biểu đồ đường xu hướng tấn công theo chu kỳ 10 giây và biểu đồ tròn tỷ lệ các loại tấn công.
2. **🚨 Cảnh Báo (Alerts Center)**: Bộ lọc thông minh cho phép truy vết nhật ký tấn công theo mức độ (`CAO`, `TRUNG BÌNH`) và theo địa chỉ IP nguồn.
3. **🔍 Điều Tra (Threat Hunting & IP Forensics)**: Xếp hạng **Top 10 IP tấn công nguy hiểm nhất**, phân tích tương quan vũ khí DDoS và lập hồ sơ truy vết chuyên sâu cho từng IP kẻ tấn công.
4. **📄 Báo Cáo (SOC Incident Reporting)**: Tổng hợp bảng thống kê tỷ lệ sự cố và hỗ trợ xuất hồ sơ ra 3 định dạng: **Excel/CSV (`.csv`)**, **SIEM Log (`.json`)** và **Báo cáo Tóm tắt (`.md`)**.
* Tích hợp tính năng **Reset Database có xác nhận bảo mật 2 bước (2-Step Confirmation)**.

### 4. Hệ Thống Giả Lập Tấn Công Kiểm Thử (`attack/attacker.py` & `attack/pentest_traffic.py`)
* Hỗ trợ tự động chuyển đổi định tuyến **Tầng 3 (`L3 - conf.L3socket`)** khi kiểm thử trên `127.0.0.1` và **Tầng 2 (`L2 - conf.L2socket` kèm phân giải ARP Unicast MAC)** khi kiểm thử giữa 2 máy qua mạng LAN / Wi-Fi / Máy ảo, đạt tốc độ phát tán **1.500 – 3.000 gói/giây**.
* Tích hợp **5 chế độ vũ khí**:
  * `[1]` TCP SYN Flood
  * `[2]` UDP Flood
  * `[3]` MSSQL Amplification
  * `[4]` LDAP Amplification
  * `[5]` **Tổng tấn công đa hướng (`Multi-Vector DDoS`)** — kết hợp ngẫu nhiên cả 4 loại tấn công trong cùng một chiến dịch.

---

## 📁 Cấu Trúc Thư Mục Dự Án

```text
Pentest_Project/
├── Model/
│   ├── train-model-ids.ipynb    # Notebook tiền xử lý 13 đặc trưng & huấn luyện Custom RF / SVM từ đầu
│   ├── RF_IDS_Multi.pkl         # Mô hình Custom Random Forest 13 đặc trưng (Độ chính xác 99.40%)
│   └── SVM_IDS_Multi.pkl        # Mô hình Custom Linear SVM 13 đặc trưng (Độ chính xác 97.00%)
├── attack/
│   ├── attacker.py              # Công cụ giả lập tấn công Pentest tốc độ cao (Hỗ trợ LAN L2 & Local L3)
│   └── pentest_traffic.py       # Công cụ giả lập tấn công nhanh trên Localhost (L3)
├── backend/
│   ├── defender.py              # Core Engine: Bắt gói tin, trích xuất 13 đặc trưng, AI dự đoán & ghi DB
│   ├── ids_dashboard.py         # Giao diện Web SOC Dashboard (Streamlit)
│   ├── RF_IDS_Multi.pkl         # Bản sao mô hình Custom Random Forest phục vụ Core Engine
│   └── ids_logs.db              # Cơ sở dữ liệu SQLite3 lưu nhật ký tấn công (tự động khởi tạo)
├── frontend/
│   └── CSS/
│       └── style.css            # Tùy chỉnh giao diện Dark Mode & hiệu ứng chớp cảnh báo
├── sniffer_engine.py            # Bản Sniffer rút gọn chạy trên Terminal
├── requirements.txt             # Danh sách các thư viện Python cần cài đặt
└── README.md                    # Tài liệu hướng dẫn sử dụng dự án
```

---

## ⚙️ Hướng Dẫn Cài Đặt

### Bước 1: Cài đặt yêu cầu hệ thống
1. **Python**: Phiên bản `3.10` trở lên.
2. **Npcap** (Bắt buộc trên Windows để Scapy bắt và gửi gói tin thô):
   * Tải và cài đặt từ [https://npcap.com/](https://npcap.com/).
   * Khi cài đặt, tích chọn:
     * ✅ *Support loopback traffic ("Npcap Loopback Adapter" will be created)*
     * ✅ *Install Npcap in WinPcap API-compatible Mode*

> **💡 Lưu ý nếu Npcap chỉ nhìn thấy Card Loopback mà chưa nhận Card Wi-Fi / LAN:**
> Mở **PowerShell với quyền Administrator** và chạy lệnh sau để Npcap gắn kết lại vào tất cả các card mạng:
> ```powershell
> & "C:\Program Files\Npcap\NPFInstall.exe" -r2
> net stop npcap
> net start npcap
> ```

### Bước 2: Cài đặt các thư viện Python
Mở Terminal tại thư mục dự án `Pentest_Project` và chạy:

```powershell
pip install -r requirements.txt
```

---

## 🚀 Hướng Dẫn Khởi Chạy Dự Án

Để vận hành toàn bộ hệ thống (Phòng thủ + Bảng điều khiển + Tấn công kiểm thử), hãy mở **3 cửa sổ Terminal** (mở với quyền **Run as Administrator** để Npcap được cấp quyền truy cập card mạng):

### 🛡️ Terminal 1: Khởi chạy Hệ thống Phòng thủ AI-IDS (`backend/defender.py`)
```powershell
python backend/defender.py
```
* Khi danh sách card mạng hiện ra, nhấn **`Enter`** (mặc định `0`) để hệ thống lắng nghe đồng thời trên tất cả các card mạng (bắt được cả `127.0.0.1` lẫn `LAN/Wi-Fi`), hoặc chọn số thứ tự của card LAN/Wi-Fi cụ thể khi test giữa 2 máy.

### 📊 Terminal 2: Khởi chạy Giao diện SOC Dashboard (`backend/ids_dashboard.py`)
```powershell
streamlit run backend/ids_dashboard.py
```
* Trình duyệt sẽ tự động mở địa chỉ: `http://localhost:8501`.

### ⚔️ Terminal 3: Khởi chạy Công cụ Giả lập Tấn công (`attack/attacker.py`)
```powershell
python attack/attacker.py
```
1. Nhập **IP Mục tiêu**:
   * Nhấn `Enter` để test ngay trên máy cục bộ (`127.0.0.1`).
   * Hoặc nhập **IP LAN/Wi-Fi của máy chạy `defender.py`** (ví dụ: `192.168.1.221`) nếu bắn từ máy thứ 2.
2. Chọn card mạng phát tán (tự động gợi ý card cùng dải mạng với mục tiêu).
3. Chọn vũ khí từ **`1` đến `5`** (khuyên chọn phím **`5`** để test tổng tấn công đa hướng) và quan sát cảnh báo nhảy theo thời gian thực trên cả Terminal 1 lẫn giao diện Dashboard!

---

## ⚠️ Tuyên Bố Miễn Trừ Trách Nhiệm (Disclaimer)
Dự án này được xây dựng **chỉ nhằm mục đích nghiên cứu học thuật, đồ án môn học An toàn thông tin và kiểm thử trong môi trường phòng Lab được cấp phép**. Tuyệt đối không sử dụng công cụ giả lập lưu lượng (`attack/attacker.py`, `attack/pentest_traffic.py`) để tấn công vào các hệ thống mạng khi chưa có sự cho phép hợp pháp.
