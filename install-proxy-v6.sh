#!/usr/bin/env bash
# Interactive IPv6 proxy installer for Ubuntu 22.04+ (3proxy LTS).
# Run as root in an interactive terminal. No existing Netplan files are edited.
set -euo pipefail
umask 077
if [[ $EUID -ne 0 ]]; then echo "Hãy chạy: sudo bash $0" >&2; exit 1; fi
if ! command -v python3 >/dev/null || ! command -v ip >/dev/null; then
    echo "Cần cài công cụ trước: apt-get install python3 iproute2" >&2
    exit 1
fi
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
cat > "$TMP" <<'PYTHON'
#!/usr/bin/python3
import fcntl
from contextlib import contextmanager
import getpass
import grp
import ipaddress as ia
import json
import os
import re
import secrets
import shutil
import socket
import string
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

BASE = Path("/etc/proxy-v6-managed")
STATE = BASE / "state.json"
CONFIG = BASE / "3proxy.cfg"
LIST = Path("/root/proxy-v6-list.txt")
MAPPING = Path("/root/proxy-v6-mapping.txt")
MANAGER = Path("/usr/local/sbin/proxy-v6-manager")
SERVICE = "proxy-v6-managed.service"
TIMER = "proxy-v6-rotate.timer"
ROTATOR = "proxy-v6-rotate.service"
UNITS = Path("/etc/systemd/system")
MARK = "[proxy-v6]"
GUA = ia.IPv6Network("2000::/3")

def say(msg):
    print(f"{MARK} {msg}", flush=True)

def run(*args, check=True, capture=False, input_text=None):
    return sp.run([str(a) for a in args], check=check, text=True,
                  capture_output=capture, input=input_text)

def output(*args):
    return run(*args, capture=True).stdout.strip()

def ip_json(*args):
    return json.loads(output("ip", "-j", *args) or "[]")

def ask(label, default, validate):
    while True:
        val = input(f"{label} [{default if default else 'bắt buộc'}]: ").strip()
        val = val or default
        try:
            return validate(val)
        except (ValueError, TypeError) as e:
            say(f"Không hợp lệ: {e}")

def number(lo, hi):
    def validate(v):
        if not re.fullmatch(r"[0-9]+", str(v)):
            raise ValueError("Vui lòng nhập số nguyên")
        n = int(v)
        if not lo <= n <= hi:
            raise ValueError(f"Giá trị phải nằm trong khoảng {lo}..{hi}")
        return n
    return validate

def yes(label):
    return input(f"{label} [c/K]: ").strip().lower() in ("c", "co", "có", "y", "yes")

def iface_value(v):
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", v or ""):
        raise ValueError("Tên card mạng không hợp lệ")
    if not Path("/sys/class/net", v).exists():
        raise ValueError("Không tìm thấy card mạng")
    return v

def main_ip(v):
    if "/" not in (v or ""):
        raise ValueError("Nhập IPv6 kèm CIDR, ví dụ 2001:db8:1::1/64")
    obj = ia.IPv6Interface(v)
    if not obj.ip.is_global or not obj.network.subnet_of(GUA):
        raise ValueError("Sử dụng IPv6 Public/CIDR thực tế được ISP cấp")
    if obj.network.prefixlen > 120:
        raise ValueError("Cần subnet có kích thước /120 hoặc rộng hơn; một IP /128 không đủ")
    return obj

def gateway(v):
    obj = ia.IPv6Address(v or "")
    if obj.is_unspecified or obj.is_multicast or obj.is_loopback or "%" in str(obj):
        raise ValueError("Gateway không hợp lệ; không thêm %interface")
    return str(obj)

def ipv4(v):
    obj = ia.IPv4Address(v or "")
    if obj.is_unspecified or obj.is_loopback or obj.is_multicast:
        raise ValueError("Nhập IPv4 của server, không dùng wildcard hoặc loopback")
    return str(obj)

def random_text(n=10):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))

def credential(v):
    if re.fullmatch(r"[A-Za-z0-9]{10}", v or "") is None:
        raise ValueError("Phải đúng 10 ký tự chữ cái ASCII hoặc chữ số")
    return v

def addr_info(iface, family=None, flag=None):
    args = []
    if family:
        args.append(f"-{family}")
    args += ["addr", "show", "dev", iface]
    if flag:
        args.append(flag)
    return [item for row in ip_json(*args) for item in row.get("addr_info", [])]

def existing_v6(iface, flag=None):
    return {str(ia.IPv6Address(x["local"])): x["prefixlen"]
            for x in addr_info(iface, 6, flag) if x.get("family") == "inet6"}

def defaults():
    routes = ip_json("-4", "route", "show", "default")
    iface = routes[0].get("dev", "") if routes else ""
    if not iface:
        iface = next((p.name for p in Path("/sys/class/net").iterdir()
                      if p.name != "lo"), "")
    return iface

def default_ipv6(iface):
    for addr in addr_info(iface, 6):
        if addr.get("scope") == "global" and ia.IPv6Address(addr["local"]).is_global:
            return f'{addr["local"]}/{addr["prefixlen"]}'
    return ""

def default_gateway(iface, main):
    for route in ip_json("-6", "route", "show", "default", "dev", iface):
        if route.get("gateway"):
            return route["gateway"], "default route hiện tại"

    # OpenStack metadata is queried locally on the VPS. Only accept a
    # default gateway for this exact interface and selected IPv6.
    try:
        mac = Path("/sys/class/net", iface, "address").read_text().strip().lower()
        meta = json.loads(output("curl", "--noproxy", "*", "-fsS",
                                 "--max-time", "3",
                                 "http://169.254.169.254/openstack/latest/network_data.json"))
        links = {link.get("id") for link in meta.get("links", [])
                 if link.get("ethernet_mac_address", "").lower() == mac}
        for network in meta.get("networks", []):
            if network.get("link") not in links:
                continue
            if not network.get("type", "").startswith("ipv6"):
                continue
            if not network.get("ip_address") or ia.IPv6Address(network["ip_address"]) != main.ip:
                continue
            for route in network.get("routes", []):
                if route.get("network") == "::" and route.get("netmask") == "::":
                    candidate = gateway(route.get("gateway"))
                    if ia.IPv6Address(candidate) != main.ip:
                        return candidate, "Cloud Metadata (OpenStack)"
    except (OSError, ValueError, TypeError, KeyError, AttributeError, sp.SubprocessError):
        pass

    # The first usable address is a convention, not a routing guarantee.
    candidate = main.network.network_address + 1
    if candidate != main.ip:
        return str(candidate), "gợi ý theo subnet, chưa xác minh với ISP"
    return "", ""

def default_ipv4(iface):
    for addr in addr_info(iface, 4):
        if addr.get("scope") == "global":
            return addr["local"]
    return ""

def atomic(path, content, mode=0o600, group=0):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(prefix=".new-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as f:
            # Set permissions before publishing the file.
            os.fchmod(f.fileno(), mode)
            os.fchown(f.fileno(), 0, group)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def load():
    return json.loads(STATE.read_text())

def addresses(s):
    return set(s["mapping"].values())

def generate(s, exclude=()):
    net = ia.IPv6Network(s["prefix"])
    bits = 128 - net.prefixlen
    used = set(exclude) | set(existing_v6(s["iface"])) | {s["main_ip"],
            str(net.network_address), s["gateway"]}
    occupied = sum(ia.IPv6Address(x) in net for x in used)
    if net.num_addresses - occupied < s["count"]:
        raise RuntimeError("Subnet được cấp không còn đủ địa chỉ chưa sử dụng")
    result = {}
    for port in range(s["start"], s["end"] + 1):
        for _ in range(10000):
            ip = str(ia.IPv6Address(int(net.network_address) | secrets.randbits(bits)))
            if ip not in used:
                used.add(ip)
                result[str(port)] = ip
                break
        else:
            raise RuntimeError("Không thể cấp một địa chỉ IPv6 không trùng")
    return result

def render(s):
    cfg = [
        "nserver 8.8.8.8", "nserver 8.8.4.4",
        "nscache 65536", "nscache6 65536",
        f'maxconn {s["maxconn"]}', "auth strong",
        f'users {s["user"]}:CL:{s["password"]}',
        f'deny * * {s["prefix"]}',
        f'allow {s["user"]} * 2000::/3 80,443',
        "deny *"
    ]
    for p, ip in s["mapping"].items():
        cfg.append(f'proxy -6 -p{p} -i{s["bind"]} -e{ip}')
    return "\n".join(cfg) + "\n"

def save(s):
    group = grp.getgrnam("proxy").gr_gid
    atomic(CONFIG, render(s), 0o640, group)
    atomic(LIST, "".join(f'{s["public"]}:{p}:{s["user"]}:{s["password"]}\n'
                        for p in s["mapping"]))
    atomic(MAPPING, "".join(f'{s["public"]}:{p} -> {ip}\n'
                           for p, ip in s["mapping"].items()))
    atomic(STATE, json.dumps(s, indent=2) + "\n")

def check_route(s):
    routes = ip_json("-6", "route", "show", "default")
    matching = any(r.get("gateway") == s["gateway"] and
                   r.get("dev") == s["iface"] for r in routes)
    if routes and not matching:
        raise RuntimeError("Đã tồn tại default route IPv6 khác; không ghi đè để bảo vệ cấu hình mạng")
    return matching

def wait_dad(s, wanted):
    wanted = set(wanted)
    for _ in range(30):
        failed = set(existing_v6(s["iface"], "dadfailed")) & wanted
        if failed:
            raise RuntimeError(f"Phát hiện IPv6 trùng địa chỉ: {', '.join(failed)}")
        tentative = set(existing_v6(s["iface"], "tentative")) & wanted
        if not tentative:
            if not wanted <= set(existing_v6(s["iface"])):
                raise RuntimeError("Thiếu một hoặc nhiều địa chỉ IPv6 cần thiết")
            return
        time.sleep(1)
    raise RuntimeError("Kiểm tra trùng địa chỉ IPv6 chưa hoàn tất")

def apply(s, pool=True):
    # Do not replace an existing unrelated route or any IPv4 settings.
    routed = check_route(s)
    current = existing_v6(s["iface"])
    if s["main_ip"] not in current:
        run("ip", "-6", "addr", "add", s["main_cidr"], "dev", s["iface"])
    if not routed:
        run("ip", "-6", "route", "add", "default", "via", s["gateway"],
            "dev", s["iface"], "onlink")
    wanted = {s["main_ip"]}
    if pool:
        current = existing_v6(s["iface"])
        for addr in addresses(s):
            if addr not in current:
                run("ip", "-6", "addr", "add", addr + "/128", "dev", s["iface"])
        wanted |= addresses(s)
    wait_dad(s, wanted)
    say(f"IPv6 đã sẵn sàng: {len(wanted)} địa chỉ được quản lý")

def delete_pool(s, items):
    # Remove only /128s generated by this installer, never the primary IP.
    current = existing_v6(s["iface"])
    for addr in items:
        if addr != s["main_ip"] and current.get(addr) == 128:
            run("ip", "-6", "addr", "del", addr + "/128", "dev", s["iface"], check=False)

def listener_ports(bind):
    found = set()
    for line in output("ss", "-H", "-ltn").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        if local.startswith(bind + ":"):
            _, p = local.rsplit(":", 1)
            if p.isdigit():
                found.add(int(p))
    return found

def wait_listeners(s):
    expected = set(range(s["start"], s["end"] + 1))
    for _ in range(15):
        if (run("systemctl", "is-active", "--quiet", SERVICE, check=False).returncode == 0
            and expected <= listener_ports(s["bind"])):
            say(f"Số port đang lắng nghe: {len(expected)}/{s['count']}")
            return
        time.sleep(1)
    raise RuntimeError("Dịch vụ chưa mở đủ số port yêu cầu. Hãy kiểm tra journalctl.")

def test_base(s):
    out = output("curl", "-6", "--noproxy", "*", "--interface", s["main_ip"],
                 "--connect-timeout", "5", "--max-time", "15", "-fsS",
                 "https://api64.ipify.org")
    if ia.IPv6Address(out) != ia.IPv6Address(s["main_ip"]):
        raise RuntimeError("IPv6 đầu ra chính không khớp với địa chỉ dự kiến")
    say(f"Kết nối Internet qua IPv6 chính: THÀNH CÔNG ({out})")

def test(s):
    for p in dict.fromkeys([s["start"], s["end"]]):
        # Credentials passed via stdin, not command-line arguments or logs.
        result = run("curl", "--config", "-", "--proxy",
                     f"http://{s['bind']}:{p}", "--noproxy", "",
                     "--connect-timeout", "5", "--max-time", "12", "-fsS",
                     "https://api64.ipify.org", capture=True,
                     input_text=f'proxy-user = "{s["user"]}:{s["password"]}"\n')
        got = str(ia.IPv6Address(result.stdout.strip()))
        if got != s["mapping"][str(p)]:
            raise RuntimeError(f"Port {p}: IPv6 đầu ra không đúng ({got})")
        say(f"Kiểm tra port {p}: THÀNH CÔNG ({got})")
    # A public proxy must reject unauthenticated traffic.
    noauth = run("curl", "--proxy", f"http://{s['bind']}:{s['start']}",
                 "--noproxy", "", "--connect-timeout", "5", "--max-time", "10",
                 "-sS", "-o", "/dev/null", "-w", "%{http_connect}",
                 "https://api64.ipify.org", capture=True, check=False)
    if noauth.stdout.strip() not in ("407", "403"):
        raise RuntimeError("Kết nối không xác thực chưa bị từ chối rõ ràng")
    say("Yêu cầu không xác thực: đã từ chối")

def install_package():
    if shutil.which("3proxy"):
        say("Sử dụng 3proxy có sẵn, không thay đổi dịch vụ hiện tại")
        return
    say("Đang cài 3proxy LTS từ kho APT chính thức có chữ ký")
    run("apt-get", "update")
    run("apt-get", "install", "-y", "ca-certificates", "curl", "gnupg")
    key = "/usr/share/keyrings/3proxy-managed.asc"
    run("curl", "-fsSL", "https://3proxy.org/repo/3proxy-release-key.asc", "-o", key)
    os.chmod(key, 0o644)
    # APT validates packages and metadata using this repository-specific key.
    # Check the pinned official release key fingerprint before adding the source.
    fingerprints = [r.split(":")[9] for r in output("gpg", "--batch", "--with-colons",
                   "--show-keys", key).splitlines() if r.startswith("fpr:")]
    if "FC12214499FCC7BA1CFF6CDC0312384E3A73940B" not in fingerprints:
        raise RuntimeError("Vân tay khóa phát hành 3proxy không khớp; hãy kiểm tra kho chính thức")
    src = Path("/etc/apt/sources.list.d/3proxy-managed.sources")
    atomic(src, "Types: deb\nURIs: https://3proxy.org/repo/deb\nSuites: lts\n"
               "Components: main\nSigned-By: " + key + "\n", 0o644)
    run("apt-get", "update")
    run("apt-get", "install", "-y", "3proxy")
    # This installer has its own service. Do not leave a newly installed default running.
    run("systemctl", "disable", "--now", "3proxy.service", check=False)

def install_units(s):
    group = grp.getgrnam("proxy").gr_gid
    BASE.mkdir(mode=0o750, parents=True, exist_ok=True)
    os.chown(BASE, 0, group)
    os.chmod(BASE, 0o750)
    atomic(MANAGER, Path(__file__).read_text(), 0o700)
    save(s)
    executable = shutil.which("3proxy")
    if not executable:
        raise RuntimeError("Không tìm thấy 3proxy sau khi cài")
    atomic(UNITS / SERVICE, f"""[Unit]
Description=Managed authenticated IPv6 proxy
Wants=network-online.target
After=network-online.target
[Service]
Type=simple
User=proxy
Group=proxy
ExecStartPre=+{MANAGER} apply
ExecStart={executable} {CONFIG}
Restart=on-failure
RestartSec=10
TimeoutStartSec=180
LimitNOFILE=65536
TasksMax=2048
NoNewPrivileges=true
[Install]
WantedBy=multi-user.target
""", 0o644)
    if s["interval"]:
        write_timer(s["interval"])
    run("systemctl", "daemon-reload")

def install():
    if not sys.stdin.isatty():
        raise RuntimeError("Hãy chạy trong cửa sổ SSH tương tác")
    if STATE.exists() and (UNITS / SERVICE).exists() and MANAGER.exists():
        upgrade_manager()
        menu()
        return
    if STATE.exists() or (UNITS / SERVICE).exists() or MANAGER.exists():
        raise RuntimeError("Phát hiện bản cài chưa hoàn chỉnh; không ghi đè cấu hình")
    for tool in ("ip", "ss", "systemctl", "curl"):
        if not shutil.which(tool):
            raise RuntimeError(f"Thiếu công cụ {tool}; hãy cài thành phần cần thiết trước")
    release = Path("/etc/os-release").read_text()
    if not re.search(r'^ID="?ubuntu"?$', release, re.M):
        raise RuntimeError("Installer hỗ trợ Ubuntu 22.04 trở lên")
    version = re.search(r'^VERSION_ID="?([\d.]+)', release, re.M)
    if not version or tuple(map(int, version.group(1).split("."))) < (22, 4):
        raise RuntimeError("Yêu cầu Ubuntu 22.04 trở lên")
    say("CÀI ĐẶT PROXY IPv6 - HTTP / HTTPS CONNECT")
    iface = ask("Card mạng", defaults(), iface_value)
    main = ask("Địa chỉ IPv6/CIDR do ISP cấp", default_ipv6(iface), main_ip)
    suggested_gw, gw_source = default_gateway(iface, main)
    if suggested_gw:
        say(f"Gateway gợi ý: {suggested_gw} ({gw_source})")
    if gw_source.startswith("gợi ý"):
        say("Gateway ::1 không đúng với mọi ISP. Nhập gateway do ISP cung cấp nếu khác.")
    gw = ask("Default Gateway IPv6", suggested_gw, gateway)
    if gw == str(main.ip):
        raise RuntimeError("Gateway không được trùng với IPv6 của server")
    bind = ask("IPv4 server (địa chỉ lắng nghe)", default_ipv4(iface), ipv4)
    if bind not in {a["local"] for a in addr_info(iface, 4)}:
        raise RuntimeError("IPv4 lắng nghe chưa được gán cho card mạng đã chọn")
    public = ask("IPv4 Public dùng khi xuất danh sách", bind, ipv4)
    if not ia.IPv4Address(public).is_global:
        say("Cảnh báo: IPv4 xuất danh sách không phải IP Public; kiểm tra NAT/chuyển tiếp port")
    count = ask("Số lượng proxy", "100", number(1, 1000))
    if main.network.num_addresses - 4 < count:
        raise RuntimeError("Subnet quá nhỏ so với số lượng proxy yêu cầu")
    start = ask("Port bắt đầu", "10001", number(1024, 65536-count))
    suggested_end = start + count - 1
    def end_validator(v):
        n = number(start, 65535)(v)
        if n != suggested_end:
            raise ValueError(f"Port kết thúc phải bằng port bắt đầu + số lượng - 1 ({suggested_end})")
        return n
    end = ask("Port kết thúc", str(suggested_end), end_validator)
    username = ask("Tài khoản proxy (10 ký tự chữ/số)", random_text(), credential)
    while True:
        val = getpass.getpass("Mật khẩu proxy (10 ký tự chữ/số, Enter = tự sinh): ")
        try:
            password = credential(val or random_text())
            break
        except ValueError as e:
            say(str(e))
    maxconn = ask("Số kết nối đồng thời tối đa mỗi port", "1000", number(1, 1000))
    def interval_validator(v):
        n = number(0, 10080)(v)
        if 0 < n < 5:
            raise ValueError("Nhập 0 nếu IP tĩnh; nếu xoay IP, tối thiểu 5 phút")
        return n
    interval = ask("Chu kỳ tự động xoay IPv6 (phút, 0 = IP tĩnh)", "0",
                   interval_validator)
    s = dict(iface=iface, main_ip=str(main.ip), main_cidr=str(main),
             prefix=str(main.network), gateway=gw, bind=bind, public=public,
             count=count, start=start, end=end, user=username, password=password,
             maxconn=maxconn, interval=interval)
    check_route(s)
    occupied = set()
    for line in output("ss", "-H", "-ltn").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            p = parts[3].rsplit(":", 1)[-1]
            if p.isdigit() and start <= int(p) <= end:
                occupied.add(int(p))
    if occupied:
        raise RuntimeError(f"Các port đã được sử dụng: {sorted(occupied)}")
    print("\n========== XÁC NHẬN CẤU HÌNH ==========")
    for label, val in (("Card mạng", iface), ("IPv6 chính", str(main)),
                       ("Subnet IPv6", str(main.network)), ("Gateway IPv6", gw),
                       ("IPv4 lắng nghe", bind), ("IPv4 xuất danh sách", public),
                       ("Số lượng proxy", count), ("Dải port", f"{start}-{end}"),
                       ("Tài khoản", username), ("Mật khẩu", "**********"),
                       ("Kết nối tối đa/proxy", maxconn),
                       ("Chế độ IP", f"Xoay mỗi {interval} phút (khởi động lại)" if interval else "IP tĩnh")):
        print(f"{label:28s}: {val}")
    say("Truy cập công khai yêu cầu xác thực; hỗ trợ IPv6 HTTP/HTTPS port đích 80/443.")
    say("Thông tin xác thực HTTP proxy không được mã hóa trên kết nối từ máy khách đến proxy.")
    say("Chỉ sử dụng subnet được ISP cho phép. Script không thay đổi firewall hoặc Netplan.")
    if interval:
        say("Xoay IP theo lịch sẽ khởi động lại dịch vụ và ngắt các kết nối đang hoạt động.")
    if not yes("Bạn xác nhận ISP cho phép sử dụng các IPv6 này và đồng ý cài đặt?"):
        say("Đã hủy. Chưa thay đổi mạng hoặc dịch vụ.")
        return
    install_package()
    if not shutil.which("3proxy"):
        raise RuntimeError("Cài đặt 3proxy thất bại")
    grp.getgrnam("proxy")
    s["mapping"] = generate(s)
    apply(s, pool=False)
    test_base(s)
    install_units(s)
    try:
        run("systemctl", "start", SERVICE)
        wait_listeners(s)
        test(s)
    except Exception:
        run("systemctl", "stop", SERVICE, check=False)
        delete_pool(s, addresses(s))
        say("Đã dừng dịch vụ vì kiểm tra thất bại. Hãy kiểm tra nhật ký và cấu hình.")
        raise
    run("systemctl", "enable", SERVICE)
    if interval:
        run("systemctl", "enable", "--now", TIMER)
    say("CÀI ĐẶT HOÀN TẤT")
    print(f"Dịch vụ: {SERVICE}\nDanh sách proxy: {LIST}\nDanh sách port và IPv6: {MAPPING}")
    print("Xem thông tin đăng nhập riêng tư bằng: cat " + str(LIST))
    print("Kiểm tra port và IPv6: " + str(MANAGER) + " status")
    say("Kiểm tra từ máy khác. Firewall của server/ISP phải cho phép các port đã chọn.")
    if yes("Hiển thị danh sách proxy bao gồm mật khẩu?"):
        print(LIST.read_text(), end="")
    menu()

def rotate():
    with open("/run/proxy-v6-managed.lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        old = load()
        if run("systemctl", "is-active", "--quiet", SERVICE, check=False).returncode:
            raise RuntimeError("Dịch vụ proxy đang dừng; bỏ qua xoay IP")
        new = dict(old, mapping=generate(old, addresses(old)))
        say("Đang khởi động lại dịch vụ để thay IPv6")
        run("systemctl", "stop", SERVICE)
        try:
            # Remove the old managed addresses while stopped to avoid temporarily doubling the pool.
            delete_pool(old, addresses(old))
            save(new)
            run("systemctl", "start", SERVICE)
            wait_listeners(new)
            test(new)
        except BaseException:
            run("systemctl", "stop", SERVICE, check=False)
            delete_pool(new, addresses(new))
            save(old)
            run("systemctl", "start", SERVICE)
            wait_listeners(old)
            say("Thay IPv6 thất bại; đã khôi phục danh sách IP cũ")
            raise
        say("Đổi IPv6 thành công; địa chỉ kết nối và tài khoản vẫn giữ nguyên")

def active(unit):
    return run("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0

@contextmanager
def operation_lock():
    with open("/run/proxy-v6-managed.lock", "w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Đang có thao tác khác; vui lòng thử lại sau")
        yield

def write_timer(interval):
    atomic(UNITS / ROTATOR, f"""[Unit]
Description=Scheduled replacement of leased IPv6 proxy addresses
[Service]
Type=oneshot
ExecStart={MANAGER} rotate
TimeoutStartSec=240
""", 0o644)
    atomic(UNITS / TIMER, f"""[Unit]
Description=Scheduled IPv6 proxy maintenance
[Timer]
OnActiveSec={interval}min
OnUnitActiveSec={interval}min
Unit={ROTATOR}
[Install]
WantedBy=timers.target
""", 0o644)

def interval_value(v):
    n = number(0, 10080)(v)
    if 0 < n < 5:
        raise ValueError("Nhập 0 nếu IP tĩnh; nếu xoay IP, tối thiểu 5 phút")
    return n

def configure_interval(interval):
    # Reconfigure only the managed timer, not any unrelated system service.
    with operation_lock():
        old = load()
        new = dict(old, interval=interval)
        timer_path = UNITS / TIMER
        rotator_path = UNITS / ROTATOR
        backups = {p: p.read_text() for p in (timer_path, rotator_path) if p.exists()}
        was_enabled = run("systemctl", "is-enabled", "--quiet", TIMER,
                          check=False, capture=True).returncode == 0
        was_active = active(TIMER)
        try:
            if timer_path.exists():
                run("systemctl", "disable", "--now", TIMER)
            if interval:
                write_timer(interval)
            atomic(STATE, json.dumps(new, indent=2) + "\n")
            run("systemctl", "daemon-reload")
            if interval:
                run("systemctl", "enable", "--now", TIMER)
        except BaseException:
            run("systemctl", "disable", "--now", TIMER, check=False)
            for path in (timer_path, rotator_path):
                if path in backups:
                    atomic(path, backups[path], 0o644)
                elif path.exists():
                    path.unlink()
            atomic(STATE, json.dumps(old, indent=2) + "\n")
            run("systemctl", "daemon-reload")
            if was_enabled:
                run("systemctl", "enable", TIMER)
            if was_active:
                run("systemctl", "start", TIMER)
            say("Đã khôi phục cấu hình lịch xoay IP trước đó")
            raise
    say(f"Tự động xoay IP: {interval} phút" if interval else
        "Đã tắt xoay IP tự động; giữ nguyên IPv6 hiện tại")

def reconfigure(changes):
    # Read the latest state under lock so scheduled replacement cannot
    # overwrite a credential change or race with service restart.
    with operation_lock():
        old = load()
        new = dict(old, **changes)
        was_active = active(SERVICE)
        try:
            save(new)
            if was_active:
                run("systemctl", "restart", SERVICE)
                wait_listeners(new)
                test(new)
        except BaseException:
            save(old)
            if was_active:
                run("systemctl", "restart", SERVICE)
                wait_listeners(old)
            say("Đã khôi phục cấu hình trước đó")
            raise
    say("Đã cập nhật cấu hình; IPv6 và port không thay đổi")

def occupied_tcp_ports():
    """Conservative conflict check across IPv4 and IPv6 listening sockets."""
    ports = set()
    for line in output("ss", "-H", "-ltn").splitlines():
        parts = line.split()
        if len(parts) >= 4:
            port = parts[3].rsplit(":", 1)[-1]
            if port.isdigit():
                ports.add(int(port))
    return ports


def plan_ports(old, start, count):
    if not (1 <= count <= 1000 and 1024 <= start <= 65536 - count):
        raise ValueError("Số lượng hoặc dải port không hợp lệ")
    end = start + count - 1
    ports = [str(p) for p in range(start, end + 1)]
    wanted = set(ports)
    # Preserve mappings for unchanged ports. Reuse already allocated IPv6
    # on moved ports before requesting any additional addresses.
    mapping = {p: old["mapping"][p] for p in ports if p in old["mapping"]}
    available = [ip for p, ip in sorted(old["mapping"].items(),
                                       key=lambda item: int(item[0]))
                 if p not in wanted]
    missing = [p for p in ports if p not in mapping]
    for p, ip in zip(missing, available):
        mapping[p] = ip
    missing = [p for p in ports if p not in mapping]
    if missing:
        generated = generate(dict(old, count=len(missing), start=start, end=start + len(missing) - 1),
                             addresses(old))
        mapping.update(zip(missing, generated.values()))
    return dict(old, start=start, end=end, count=count,
                mapping={p: mapping[p] for p in ports})


def change_ports(start, count, expected):
    with operation_lock():
        old = load()
        if (old["start"], old["count"]) != expected:
            raise RuntimeError("Dải port đã thay đổi; vui lòng mở lại chức năng")
        if (start, count) == expected:
            say("Không có thay đổi")
            return
        was_active = active(SERVICE)
        target = set(range(start, start + count))
        previous = {int(p) for p in old["mapping"]}
        conflicts = occupied_tcp_ports() & (target - previous if was_active else target)
        if conflicts:
            raise RuntimeError(f"Các port đang được sử dụng: {', '.join(map(str, sorted(conflicts)))}")
        new = plan_ports(old, start, count)
        removed = addresses(old) - addresses(new)
        added = addresses(new) - addresses(old)
        before = existing_v6(old["iface"])
        # Keep an on-disk recovery copy of the complete old state (root only).
        backup = BASE / ("state-before-ports-" + str(time.time_ns()) + ".json")
        atomic(backup, json.dumps(old, indent=2) + "\n")
        say(f"Bản sao lưu cấu hình: {backup}")
        if was_active:
            run("systemctl", "stop", SERVICE)
        try:
            conflicts = occupied_tcp_ports() & target
            if conflicts:
                raise RuntimeError(f"Các port đang được sử dụng: {', '.join(map(str, sorted(conflicts)))}")
            save(new)
            delete_pool(old, removed)
            remaining = existing_v6(old["iface"])
            if any(remaining.get(ip) == 128 for ip in removed):
                raise RuntimeError("Không thể thu hồi một hoặc nhiều IPv6 cũ")
            if was_active:
                run("systemctl", "start", SERVICE)
                wait_listeners(new)
                test(new)
        except BaseException:
            try:
                if was_active:
                    run("systemctl", "stop", SERVICE)
                delete_pool(new, added - set(before))
                save(old)
                if was_active:
                    run("systemctl", "start", SERVICE)
                    wait_listeners(old)
                else:
                    current = existing_v6(old["iface"])
                    for ip in removed:
                        if before.get(ip) == 128 and ip not in current:
                            run("ip", "-6", "addr", "add", ip + "/128",
                                "dev", old["iface"])
                say("Cập nhật thất bại; đã khôi phục cấu hình và dải port cũ")
            except BaseException as rollback_error:
                raise RuntimeError(f"Khôi phục tự động thất bại: {rollback_error}. "
                                   f"Bản sao lưu cấu hình: {backup}") from rollback_error
            raise
        say(f"Đã cập nhật: {new['count']} proxy, port {new['start']}-{new['end']}")
        say(f"IPv6 giữ lại: {len(addresses(old) & addresses(new))}; "
            f"cấp thêm: {len(added)}; thu hồi: {len(removed)}")
        if not was_active:
            say("Dịch vụ vẫn đang dừng. Chọn chức năng 10 để chạy, sau đó 8 để kiểm tra proxy")
        say(f"Danh sách proxy: {LIST}")


def edit_ports(resize):
    old = load()
    print("\n========== THAY ĐỔI " + ("SỐ LƯỢNG PROXY" if resize else "DẢI PORT PROXY") + " ==========")
    print(f"Số lượng hiện tại: {old['count']} | Dải port: {old['start']}-{old['end']}")
    if resize:
        start = old["start"]
        count = ask("Nhập số lượng proxy mới", str(old["count"]),
                    number(1, min(1000, 65536 - start)))
    else:
        count = old["count"]
        start = ask("Port bắt đầu mới", str(old["start"]), number(1024, 65536 - count))
    end = start + count - 1
    if (start, count) == (old["start"], old["count"]):
        say("Không có thay đổi")
        return
    print(f"Số lượng mới: {count} | Dải port mới: {start}-{end}")
    print(f"Bổ sung: {max(0, count - old['count'])} | Thu hồi: {max(0, old['count'] - count)} IPv6")
    say("Giữ nguyên tài khoản, mật khẩu và lịch xoay IP; các port bị bỏ sẽ không dùng được nữa")
    if count > old["count"]:
        say("Chỉ bổ sung IPv6 nếu ISP cho phép sử dụng các địa chỉ trong subnet")
    if yes("Xác nhận thay đổi? Dịch vụ đang chạy sẽ khởi động lại và ngắt kết nối hiện tại"):
        change_ports(start, count, (old["start"], old["count"]))
    else:
        say("Đã hủy; không thay đổi cấu hình")


def edit_credentials():
    old = load()
    user = ask("Tài khoản mới (10 ký tự chữ/số; Enter = giữ nguyên)",
               old["user"], credential)
    while True:
        val = getpass.getpass(
            "Mật khẩu mới (10 ký tự chữ/số; Enter = giữ nguyên, R = tự sinh): ")
        try:
            password = old["password"] if not val else credential(
                random_text() if val == "R" else val)
            break
        except ValueError as exc:
            say(str(exc))
    if user == old["user"] and password == old["password"]:
        say("Không có thay đổi")
        return
    if yes("Áp dụng tài khoản mới? Thông tin cũ sẽ hết hiệu lực và kết nối có thể bị ngắt"):
        reconfigure({"user": user, "password": password})

def upgrade_manager():
    # A rerun of this installer on its own managed installation updates only
    # the manager code. No port, password, timer or network changes are made.
    load()
    if Path(__file__).resolve() == MANAGER.resolve():
        return
    if not yes("Đã có bản cài được quản lý. Chỉ cập nhật menu quản lý và mở menu?"):
        raise RuntimeError("Đã hủy nâng cấp menu quản lý")
    with operation_lock():
        backup = MANAGER.with_name(MANAGER.name + ".bak-" + time.strftime("%Y%m%d-%H%M%S"))
        atomic(backup, MANAGER.read_text(), 0o700)
        atomic(MANAGER, Path(__file__).read_text(), 0o700)
    say(f"Đã cập nhật menu. Bản sao lưu: {backup}")
    say("Đã giữ nguyên cấu hình proxy và danh sách IPv6 hiện tại")

def status():
    s = load()
    ready = len(listener_ports(s["bind"]) & set(range(s["start"], s["end"] + 1)))
    print(f"Dịch vụ: {'ĐANG CHẠY' if active(SERVICE) else 'ĐÃ DỪNG'}")
    print(f"IP kết nối: {s['public']} | Port: {s['start']}-{s['end']} | Sẵn sàng: {ready}/{s['count']}")
    print(f"Tài khoản: {s['user']} | Kết nối tối đa/port: {s['maxconn']}")
    print(f"Xoay IP: {s['interval']} phút (0 = tĩnh) | Lịch xoay: {'BẬT' if active(TIMER) else 'TẮT'}")
    print(f"Danh sách proxy: {LIST}\nDanh sách port và IPv6: {MAPPING}")

def menu():
    if not sys.stdin.isatty():
        raise RuntimeError("Hãy mở SSH tương tác để sử dụng menu")
    while True:
        s = load()
        print("\n" + "=" * 54)
        print("                 QUẢN LÝ PROXY IPv6")
        print("=" * 54)
        print(f"Proxy: {s['count']} | Port: {s['start']}-{s['end']} | "
              f"Dịch vụ: {'ĐANG CHẠY' if active(SERVICE) else 'ĐÃ DỪNG'}")
        print(f"Chế độ IP: {'TĨNH' if not s['interval'] else str(s['interval']) + ' phút'} | "
              f"Lịch xoay: {'BẬT' if active(TIMER) else 'TẮT'}")
        print("-" * 54)
        print(" 1. Hiển thị danh sách proxy (tài khoản/mật khẩu)")
        print(" 2. Hiển thị port và IPv6 đầu ra")
        print(" 3. Đổi tài khoản / mật khẩu")
        print(" 4. Đặt chu kỳ xoay IP tự động")
        print(" 5. Tắt xoay IP tự động (giữ nguyên IP hiện tại)")
        print(" 6. Xoay IPv6 ngay")
        print(" 7. Đổi giới hạn kết nối mỗi proxy")
        print(" 8. Kiểm tra proxy mẫu")
        print(" 9. Xem trạng thái dịch vụ / mạng")
        print("10. Khởi động dịch vụ proxy")
        print("11. Khởi động lại dịch vụ proxy")
        print("12. Dừng dịch vụ proxy")
        print("13. Xem nhật ký dịch vụ gần đây")
        print("14. Thay đổi số lượng proxy")
        print("15. Thay đổi dải port proxy")
        print(" 0. Thoát")
        try:
            choice = input("Chọn chức năng: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        try:
            if choice == "0":
                return
            elif choice == "1":
                if yes("Hiển thị thông tin đăng nhập trong cửa sổ này?"):
                    print(LIST.read_text(), end="")
            elif choice == "2":
                print(MAPPING.read_text(), end="")
            elif choice == "3":
                edit_credentials()
            elif choice == "4":
                interval = ask("Chu kỳ xoay IP (0=tĩnh, hoặc 5-10080 phút)",
                               str(s["interval"] or 30), interval_value)
                if yes("Áp dụng chu kỳ xoay? Mỗi lần xoay sẽ ngắt các kết nối đang hoạt động"):
                    configure_interval(interval)
            elif choice == "5":
                if yes("Tắt xoay IP tự động và giữ nguyên IPv6 hiện tại?"):
                    configure_interval(0)
            elif choice == "6":
                if yes("Đổi toàn bộ IPv6 ngay? Các kết nối đang hoạt động sẽ bị ngắt"):
                    rotate()
            elif choice == "7":
                limit = ask("Giới hạn kết nối tối đa mỗi port", str(s["maxconn"]), number(1,1000))
                if limit != s["maxconn"] and yes("Áp dụng giới hạn mới? Dịch vụ sẽ khởi động lại nếu đang chạy"):
                    reconfigure({"maxconn": limit})
            elif choice == "8":
                test(load())
            elif choice == "9":
                status()
                run("systemctl", "status", SERVICE, "--no-pager", check=False)
                run("systemctl", "list-timers", TIMER, "--no-pager", check=False)
            elif choice in ("10", "11", "12"):
                verb = {"10": "start", "11": "restart", "12": "stop"}[choice]
                label = {"start": "Khởi động", "restart": "Khởi động lại", "stop": "Dừng"}[verb]
                if yes(f"{label} dịch vụ proxy?"):
                    with operation_lock():
                        run("systemctl", verb, SERVICE)
                        if verb != "stop":
                            wait_listeners(load())
            elif choice == "13":
                run("journalctl", "-u", SERVICE, "-n", "50", "--no-pager", check=False)
            elif choice in ("14", "15"):
                edit_ports(choice == "14")
            else:
                say("Lựa chọn không hợp lệ")
        except KeyboardInterrupt:
            print()
            say("Đã gián đoạn thao tác")
        except Exception as e:
            say(f"LỖI: {e}")
        try:
            input("\nNhấn Enter để quay lại menu...")
        except (EOFError, KeyboardInterrupt):
            print()
            return

def main():
    if os.getuid() != 0:
        raise RuntimeError("Yêu cầu quyền root")
    action = sys.argv[1] if len(sys.argv) > 1 else "menu"
    if action == "install":
        install()
    elif action == "menu":
        menu()
    elif action == "apply":
        apply(load())
    elif action == "rotate":
        rotate()
    elif action == "test":
        test(load())
    elif action == "status":
        status()
    else:
        raise RuntimeError("Cách dùng: proxy-v6-manager [menu|apply|rotate|test|status]")

if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as e:
        print(f"{MARK} LỖI: {e}", file=sys.stderr)
        sys.exit(1)
PYTHON
python3 "$TMP" "${@:-install}"
