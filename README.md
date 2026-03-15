# Tool Quản Lý Mạng Nội Bộ

Công cụ web để **quét và xem danh sách thiết bị** trong cùng mạng LAN. Dùng cho mạng bạn sở hữu hoặc được phép quản trị.

## Chức năng

- Quét và hiển thị thiết bị trong mạng (IP, MAC) qua bảng ARP.
- Hiển thị gateway (router) và link mở trang quản trị router.
- Giao diện tiếng Việt, gọn, chạy trên trình duyệt.

## Cách chạy

### 1. Cài đặt

```bash
cd ToolCatMang
npm install
```

### 2. Chạy server

```bash
npm start
```

Mặc định chạy tại **http://localhost:3789**. Trong mạng nội bộ, các máy khác truy cập bằng **http://&lt;IP-máy-chạy-server&gt;:3789**.

### 3. Mở trình duyệt

- Trên máy chạy server: mở **http://localhost:3789**
- Từ máy khác trong cùng WiFi/LAN: mở **http://&lt;IP-máy-chạy-server&gt;:3789**

Bấm **Quét mạng** để xem danh sách thiết bị.

## Cách “cắt mạng” / chặn thiết bị (hợp pháp)

Tool **không tự động ngắt kết nối** thiết bị. Để chặn một thiết bị khỏi mạng:

1. Dùng link **Mở trang quản trị router** (gateway) trên giao diện.
2. Đăng nhập vào router (thường in ở tem dưới router).
3. Vào mục **Quản lý thiết bị / Parental Control / MAC Filtering / Chặn thiết bị** (tên tùy hãng router).
4. Thêm thiết bị cần chặn theo **địa chỉ MAC** (cột MAC trong bảng của tool).

Chỉ nên chặn thiết bị trên **mạng bạn sở hữu** hoặc khi bạn là quản trị viên được phép.

## Lỗi "Operation not permitted" / "route-sysctl-estimate"

Trên macOS, nếu bạn chạy server **từ Cursor hoặc IDE**, hệ thống có thể chặn lệnh `arp -a` và báo lỗi trên.

**Cách xử lý:**

1. **Chạy server từ Terminal của macOS**  
   Mở app **Terminal** (không dùng terminal trong Cursor), chạy:
   ```bash
   cd /đường/dẫn/ToolCatMang
   npm start
   ```
   Sau đó mở trình duyệt vào http://localhost:3789 và quét lại.

2. **Nếu vẫn lỗi**  
   Vào **Cài đặt (System Settings)** → **Bảo mật & Quyền riêng tư (Privacy & Security)** → **Full Disk Access** (hoặc **Quyền truy cập đầy đủ ổ đĩa**) → thêm **Terminal** (hoặc app bạn dùng để chạy `node`). Chạy lại server từ app đó.

## Yêu cầu

- Node.js >= 16
- Chạy trên macOS, Linux hoặc Windows (dùng lệnh `arp -a`)

## Cấu trúc project

```
ToolCatMang/
├── server.js          # Backend Express, API quét ARP
├── package.json
├── README.md
└── public/
    ├── index.html
    ├── css/style.css
    └── js/app.js
```

## Lưu ý pháp lý

Chỉ sử dụng tool trên **mạng của bạn** hoặc khi bạn **có quyền quản trị**. Việc quét hoặc chặn thiết bị trên mạng người khác mà không được phép có thể vi phạm pháp luật.
