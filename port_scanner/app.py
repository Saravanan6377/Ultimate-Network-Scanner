from flask import Flask, render_template, request, stream_with_context
from flask_cors import CORS
import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import logging
from mac_vendor_lookup import MacLookup, BaseMacLookup
from scapy.all import ARP, Ether, srp, IP, TCP, sr1
import psutil

# Configure logging for better debugging
logging.basicConfig(level=logging.INFO,
                    format='%(asctime)s - %(levelname)s - %(message)s')

app = Flask(__name__)
CORS(app)

# Initialize MAC vendor database
try:
    BaseMacLookup.cache_path = "mac_vendors.txt"
    mac_lookup = MacLookup()
except Exception as e:
    logging.error(f"Could not initialize MAC vendor database: {e}")
    mac_lookup = None

# --- Core Logic ---


def get_vendor(mac):
    if not mac_lookup or not mac or mac == "N/A":
        return "N/A"
    try:
        return mac_lookup.lookup(mac)
    except Exception:
        return "Unknown Vendor"


def resolve_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return "N/A"


def discover_hosts_actively():
    devices = {}
    for iface_name, iface_addresses in psutil.net_if_addrs().items():
        for addr in iface_addresses:
            # --- THIS IS THE CRITICAL FIX ---
            # Ignore loopback, and now also ignore APIPA addresses which cause long scans.
            if addr.family == socket.AF_INET and not addr.address.startswith("127.") and not addr.address.startswith("169.254."):
                network_str = f"{addr.address}/{addr.netmask}"
                try:
                    ip_network = ipaddress.ip_network(
                        network_str, strict=False)
                    if ip_network.is_private:
                        logging.info(
                            f"Scanning active network {str(ip_network)} on interface {iface_name}...")
                        arp_request = ARP(pdst=str(ip_network))
                        ether_frame = Ether(dst="ff:ff:ff:ff:ff:ff")
                        packet = ether_frame / arp_request
                        answered_list, _ = srp(
                            packet, timeout=1, verbose=0, iface=iface_name)
                        for _, received in answered_list:
                            devices[received.psrc] = received.hwsrc.upper()
                except Exception as e:
                    logging.error(
                        f"Error scanning network {network_str} on {iface_name}: {e}")
    return devices


def scan_port(ip, port, timeout=0.2):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                try:
                    service = socket.getservbyport(port, 'tcp')
                except OSError:
                    service = "Unknown"
                return {"ip": ip, "port": port, "service": service}
    except OSError:
        pass
    return None


def scan_port_fin(ip, port, timeout=0.8):
    packet = IP(dst=ip)/TCP(dport=port, flags="F")
    response = sr1(packet, timeout=timeout, verbose=0)
    if response is None:
        return {"ip": ip, "port": port, "service": "open|filtered (FIN scan)"}
    return None

# --- Flask Routes (No changes needed below this line) ---


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/scan', methods=['POST'])
def scan():
    data = request.get_json()
    scan_mode = data.get('scan_mode', 'tcp_connect')
    scan_type = data.get('scan_type', 'common')
    custom_ports_str = data.get('ports', '')
    target_ip = data.get('target_ip', '').strip()

    def generate_results():
        try:
            discovered_hosts = []

            if target_ip:
                yield f"data: Bypassing discovery, targeting specified IP: {target_ip}...\n\n"
                try:
                    ipaddress.ip_address(target_ip)
                    discovered_hosts.append({
                        "ip": target_ip, "mac": "N/A", "hostname": resolve_hostname(target_ip),
                        "vendor": "N/A", "open_ports": []
                    })
                except ValueError:
                    yield f"event: scan_error\ndata: Invalid IP address: {target_ip}\n\n"
                    return
            else:
                yield "data: Actively discovering devices on your network...\n\n"
                devices = discover_hosts_actively()
                if devices:
                    discovered_hosts = [{
                        "ip": ip, "mac": mac, "hostname": resolve_hostname(ip),
                        "vendor": get_vendor(mac), "open_ports": []
                    } for ip, mac in devices.items()]
                else:
                    yield "data: No devices discovered. Falling back to localhost scan...\n\n"
                    discovered_hosts = [
                        {"ip": "127.0.0.1", "mac": "N/A", "hostname": "localhost", "vendor": "Localhost", "open_ports": []}]

            yield f"event: devices_discovered\ndata: {json.dumps(discovered_hosts)}\n\n"

            ports_to_scan = []
            if scan_type == 'custom' and custom_ports_str:
                try:
                    if ',' in custom_ports_str:
                        ports_to_scan = [int(p.strip())
                                         for p in custom_ports_str.split(',')]
                    elif '-' in custom_ports_str:
                        start, end = map(int, custom_ports_str.split('-'))
                        ports_to_scan = list(range(start, end + 1))
                    else:
                        ports_to_scan = [int(custom_ports_str.strip())]
                except (ValueError, TypeError):
                    yield "event: scan_error\ndata: Invalid custom port format.\n\n"
                    return
            else:
                ports_to_scan = [21, 22, 25, 53, 80, 443, 3306, 8080]

            yield f"data: Scanning {len(ports_to_scan)} ports on {len(discovered_hosts)} devices...\n\n"

            scan_function = scan_port_fin if scan_mode == 'fin_scan' else scan_port

            with ThreadPoolExecutor(max_workers=200) as executor:
                futures = {executor.submit(
                    scan_function, host['ip'], port) for host in discovered_hosts for port in ports_to_scan}
                for future in as_completed(futures):
                    result = future.result()
                    if result:
                        yield f"event: port_found\ndata: {json.dumps(result)}\n\n"

            yield "event: scan_complete\ndata: Scan finished.\n\n"

        except Exception as e:
            logging.error(
                f"A critical error occurred during the scan: {e}", exc_info=True)
            yield "event: scan_error\ndata: A critical backend error occurred. Check server logs.\n\n"

    return app.response_class(stream_with_context(generate_results()), mimetype='text/event-stream')


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)
