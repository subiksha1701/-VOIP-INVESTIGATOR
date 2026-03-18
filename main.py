import os
import pyshark
import logging
from datetime import datetime
import ipaddress
import asyncio

# --------------------------------------------------
# LOGGING FIX
# --------------------------------------------------
logging.getLogger("pyshark").setLevel(logging.ERROR)

# --------------------------------------------------
# INTERNAL MODULES
# --------------------------------------------------
from analysis import flow_engine
from analysis.flow_correlation import FlowCorrelationEngine
from analysis.nat_traversal import NATTraversalAnalyzer
from analysis.osint_engine import OSINTEngine
from analysis.app_fingerprint import detect_application
from forensics.evidence_logging import log_evidence
from forensics.call_report import generate_call_report
from analysis.flow_engine import FlowEngine
from analysis.device_tracker import DeviceTracker
from analysis.osint_enrichment import OSINTEnrichment
from analysis.flow_reporting import handle_ended_flows
from analysis.ip_correlation import correlate_flow
from analysis import osint_engine

#-----------------------------------------------------
# ip correlation
#-----------------------------------------------------
def process_packet(src_ip: str, dst_ip: str):
    correlation = correlate_flow(src_ip, dst_ip)

    if correlation is None:
        return  

    direction = correlation["direction"]
    internal_ip = correlation["internal_ip"]
    external_ip = correlation["external_ip"]

    print(f"[{direction}] {internal_ip} <-> {external_ip}")

# --------------------------------------------------
# CONFIG
# --------------------------------------------------
INTERFACE = "Wi-Fi"
FILTER = "port 3478 or port 5060 or udp portrange 10000-20000"
ROUTER_IP = "192.168.0.1"  
MEDIA_IDLE_TIMEOUT = 8
BASE_DIR = r"D:\VoIP_Call_Investigation\VoIP_Call_Investigation"
PCAP_PATH = os.path.join(BASE_DIR, "data", "pcaps", "voip_capture.pcapng")
os.makedirs(os.path.dirname(PCAP_PATH), exist_ok=True)

# =====================================================
# ENTERPRISE ENGINES INITIALIZATION
# =====================================================
enterprise_flow_engine = FlowEngine()
device_tracker = DeviceTracker()
osint_enrichment_engine = OSINTEnrichment()
flow_engine = FlowCorrelationEngine()
nat_analyzer = NATTraversalAnalyzer()

# =====================================================
# Capture interface
# =====================================================
capture = pyshark.LiveCapture(
    interface=INTERFACE,
    bpf_filter=FILTER,
    output_file=PCAP_PATH,
    tshark_path=r"C:\Program Files\Wireshark\tshark.exe"
)

# --------------------------------------------------
# OSINT
# --------------------------------------------------
IPINFO_TOKEN = "e60dcf183b6008"
osint_engine = OSINTEngine(ipinfo_token=IPINFO_TOKEN)

# --------------------------------------------------
# GLOBAL STATE
# --------------------------------------------------
media_peers = set()
ice_candidates = set()
turn_relays = set()
call_active = False
call_answered = False
call_start = None
call_end = None
last_media_ts = None
media_protocol = "UNKNOWN"
confidence = 0
stun_seen = False
dtls_seen = False
quic_seen = False
turn_seen = False
detected_app = None
detected_app_ip = None
detected_app_encrypted = False
answered_device_ip = None
answered_device_mac = None
answered_device_hostname = None
external_peer_ip = None
fallback_media_printed = False

# --------------------------------------------------
# RESET STATE
# --------------------------------------------------
def reset_state():
    global media_peers, ice_candidates, turn_relays
    global call_active, call_answered
    global call_start, call_end, last_media_ts
    global media_protocol, confidence
    global stun_seen, dtls_seen, quic_seen, turn_seen
    global detected_app, detected_app_ip, detected_app_encrypted
    global answered_device_ip, answered_device_mac, answered_device_hostname
    global external_peer_ip
    global fallback_media_printed
    fallback_media_printed = False
    media_peers.clear()
    ice_candidates.clear()
    turn_relays.clear()
    call_active = False
    call_answered = False
    call_start = None
    call_end = None
    last_media_ts = None
    media_protocol = "UNKNOWN"
    confidence = 0
    stun_seen = False
    dtls_seen = False
    quic_seen = False
    turn_seen = False
    detected_app = None
    detected_app_ip = None
    detected_app_encrypted = True

# --------------------------------------------------
# HELPERS
# --------------------------------------------------
def is_valid_peer_ip(ip):
    return not (
        ip.startswith(("224.", "239.")) or
        ip == "255.255.255.255"
    )

def update_media_timing(ts):
    global call_start, last_media_ts, call_answered, call_active

    if not call_active:
        call_start = ts
        call_answered = True
        call_active = True

    last_media_ts = ts


# =====================================================
# ENTERPRISE PACKET METADATA EXTRACTION
# =====================================================
def extract_metadata(pkt):
    try:
        if hasattr(pkt, "ip") and pkt.transport_layer:
            protocol = pkt.transport_layer
            return {
                "timestamp": float(pkt.sniff_timestamp),
                "src_ip": pkt.ip.src,
                "dst_ip": pkt.ip.dst,
                "src_port": int(getattr(pkt[protocol], "srcport", 0)),
                "dst_port": int(getattr(pkt[protocol], "dstport", 0)),
                "protocol": protocol,
                "length": int(pkt.length)
            }
    except:
        return None

# --------------------------------------------------
# PACKET HANDLER
# --------------------------------------------------
def handle_packet(pkt):
    global stun_seen, dtls_seen, quic_seen, turn_seen
    global media_protocol, confidence
    global detected_app, detected_app_ip, detected_app_encrypted
    global answered_device_ip, answered_device_mac, answered_device_hostname
    global external_peer_ip
    global call_active, call_start, last_media_ts
    ts = pkt.sniff_time

    # =====================================================
    # ENTERPRISE FLOW ENGINE + DEVICE TRACKING
    # =====================================================
    metadata = extract_metadata(pkt)
    if metadata:
        enterprise_flow_engine.process_packet(metadata)
        handle_ended_flows(
            enterprise_flow_engine,
            device_tracker,
            osint_enrichment_engine,
            report_dir=os.path.join(BASE_DIR, "reports")
        )

    # --------------------------------------------------
    # APPLICATION DETECTION
    # --------------------------------------------------
    if not detected_app:
        app = detect_application(pkt)
        if app:
            detected_app = app["application"]
            detected_app_ip = app["endpoint_ip"]
            detected_app_encrypted = app["encrypted"]

            print(
                f"[APP DETECTED] {detected_app} | "
                f"Endpoint: {detected_app_ip} | "
                f"Encrypted: {detected_app_encrypted}"
            )

    # --------------------------------------------------
    # TRACK VALID IPs + IP CORRELATION
    # --------------------------------------------------
    src_ip = None
    dst_ip = None
    correlation = None
    if hasattr(pkt, "ip"):
     src_ip = pkt.ip.src
     dst_ip = pkt.ip.dst

    if src_ip and dst_ip:
         # -------- ROUTER FLOW DETECTION --------
         if is_router_flow(src_ip, dst_ip):
             print(f"[ROUTER FLOW DETECTED] {src_ip} <-> {dst_ip}")
             correlation = correlate_flow(src_ip, dst_ip)

    if correlation is not None:
      answered_device_ip = correlation.get("internal_ip")
      external_peer_ip = correlation.get("external_ip")

    if hasattr(pkt, "eth"):
        answered_device_mac = pkt.eth.src

    if src_ip and is_valid_peer_ip(src_ip):
        media_peers.add(src_ip)

    if dst_ip and is_valid_peer_ip(dst_ip):
        media_peers.add(dst_ip)


    if hasattr(pkt, "sip") and hasattr(pkt, "ip"):
        if getattr(pkt.sip, "Method", None) == "INVITE":
            print("\n[CALL INITIATED - SIP]")
            print(f"Caller IP: {pkt.ip.src}")
            print(f"Callee IP: {pkt.ip.dst}")

    if hasattr(pkt, "stun"):
        stun_seen = True
        if hasattr(pkt.stun, "mapped_address"):
            ice_candidates.add(pkt.stun.mapped_address)
        if "turn" in str(pkt.stun).lower() and hasattr(pkt, "ip"):
            turn_seen = True
            turn_relays.add(pkt.ip.dst)
        return

    if hasattr(pkt, "dtls") and stun_seen:
        if not dtls_seen:
            dtls_seen = True
            media_protocol = "SRTP"
            confidence += 50
            detected_app_encrypted = True
            print("[MEDIA] DTLS → Secure media detected")
        update_media_timing(ts)
        return

    if hasattr(pkt, "quic") and stun_seen :
        if not quic_seen:
            quic_seen = True
            media_protocol = "QUIC-SRTP"
            confidence += 40
            detected_app_encrypted = True
            print("[MEDIA] QUIC encrypted media detected")
        update_media_timing(ts)
        return

    if hasattr(pkt, "udp") and stun_seen:
        try:
            if int(pkt.udp.length) > 200:
                if media_protocol == "UNKNOWN":
                    media_protocol = "SRTP"
                    confidence += 30
                    detected_app_encrypted = True
                    print("[MEDIA] Encrypted SRTP inferred")
                update_media_timing(ts)
        except:
            pass

# --------------------------------------------------
# FALLBACK MEDIA DETECTION (WhatsApp / Direct SRTP)
# --------------------------------------------------
    global fallback_media_printed 
    if hasattr(pkt, "udp") and hasattr(pkt, "ip"):
        try:
            if int(pkt.length) > 250:
                if media_protocol == "UNKNOWN":
                    media_protocol = "SRTP"
                detected_app_encrypted = True
                if not fallback_media_printed:
                    print("[MEDIA] Media stream detected (fallback)")
                fallback_media_printed = True
            update_media_timing(ts)
        except:
         pass

def is_public_ip(ip):
    try:
        ip_obj = ipaddress.ip_address(ip)
        return not (
            ip_obj.is_private or
            ip_obj.is_loopback or
            ip_obj.is_reserved or
            ip_obj.is_multicast
        )
    except:
        return False


# --------------------------------------------------
# FINALIZE CALL
# --------------------------------------------------
def finalize_call():
    global call_end, call_active

    if not call_active:
        return

    call_end = last_media_ts
    call_active = False

    peers = list(media_peers)
    private_ips = [ip for ip in peers if not is_public_ip(ip)]
    public_ips = [ip for ip in peers if is_public_ip(ip)]

    caller_ip = private_ips[0] if private_ips else "Unknown"
    callee_ip = public_ips[0] if public_ips else "Unknown / Relay"
#======================================================================
# WhatsApp detection
#======================================================================
    whatsapp_ip = None
    whatsapp_info = None

    for ip in public_ips:
        ip_info = osint_engine.get_ip_details(ip)
        if "error" in ip_info:
            continue

        asn = ip_info.get("asn", "")
        if is_meta_owned(asn):
            whatsapp_ip = ip
            whatsapp_info = ip_info
            break

    duration = 0
    if call_start and call_end:
        duration = int((call_end - call_start).total_seconds())

    print("Call Summary")


    print("\n================ CALL SUMMARY ================")
    print("Call State       :", "Answered" if call_answered else "Not established")
    print("Caller IP        :", caller_ip)
    print("Callee IP        :", callee_ip)
    print("Media Protocol   :", media_protocol)
    print("Duration (sec)   :", duration)
    print("Call Start       :", call_start)
    print("Call End         :", call_end)
    
    if whatsapp_ip:
        print("WhatsApp Infra IP :", whatsapp_ip)

    if detected_app:
        print("Detected App     :", detected_app)
        print("Encrypted Media  :", detected_app_encrypted)

    # ----------------------------------------------------------
    # OSINT ENRICHMENT
    # ----------------------------------------------------------
    print("\n========== OSINT ENRICHMENT ==========")

    for role, ip in [("Caller", caller_ip), ("Callee", callee_ip)]:
        if ip not in ["Unknown", "Unknown / Relay"]:
            ip_info = osint_engine.get_ip_details(ip)

            if "error" not in ip_info:
                print(f"\n[{role}]")
                for k, v in ip_info.items():
                    print(f"{k:15}: {v}")
            else:
                print(f"\n[{role} OSINT ERROR] {ip_info.get('error')}")

    sessions = [{
        "caller_ip": caller_ip,
        "callee_ip": callee_ip,
        "media_protocol": media_protocol,
        "answered_duration": duration,
        "application": detected_app,
        "encrypted": detected_app_encrypted,
        "ice_candidates": list(ice_candidates),
        "turn_relays": list(turn_relays)
    }]

    generate_call_report(sessions)
    log_evidence(PCAP_PATH, sessions)

# ----------------------------------------------------------
# Attach MAC addresses from DeviceTracker
# ----------------------------------------------------------
# ----------------------------------------------------------
# Determine caller and callee from correlation
# ----------------------------------------------------------
caller_ip = answered_device_ip if answered_device_ip else "Unknown"
callee_ip = external_peer_ip if external_peer_ip else "Unknown / Relay"

duration = 0
if call_start and call_end:
    duration = int((call_end - call_start).total_seconds())

src_device = device_tracker.get_device(caller_ip)
dst_device = device_tracker.get_device(callee_ip)

src_mac = src_device["mac"] if src_device else None
dst_mac = dst_device["mac"] if dst_device else None

sessions = [{
    "session_type": "VOIP",
    "src_ip": caller_ip,
    "dst_ip": callee_ip,
    "src_mac": src_mac,
    "dst_mac": dst_mac,
    "protocol": media_protocol,
    "start_time": call_start,
    "end_time": call_end,
    "duration_seconds": duration,
    "attribution": detected_app,
    "confidence": confidence,
    "encrypted": detected_app_encrypted
}]

# --------------------------------------------------
# LIVE CAPTURE
# --------------------------------------------------
def start_live_capture():
    global capture

    reset_state()

    print(f"Starting VoIP capture on interface: {INTERFACE}")
    print("Press CTRL + C to stop\n")

    flow_engine = FlowCorrelationEngine()
    nat_analyzer = NATTraversalAnalyzer()

    capture = pyshark.LiveCapture(
        interface=INTERFACE,
        bpf_filter=FILTER,
        output_file=PCAP_PATH
    )

    try:
        for pkt in capture.sniff_continuously():
            handle_packet(pkt)
            flow_engine.ingest_packet(pkt)
            nat_analyzer.ingest_packet(pkt)

            if call_active and last_media_ts:
                idle = (pkt.sniff_time - last_media_ts).total_seconds()

                if idle >= MEDIA_IDLE_TIMEOUT:
                    print("\n[CALL TERMINATED - MEDIA TIMEOUT]")
                    finalize_call()
                    reset_state()

    except KeyboardInterrupt:
        print("\nCapture stopped by user")
        finalize_call()

    except Exception as e:
        print(f"Capture error: {e}")

    finally:
        try:
            capture.close()
        except:
            pass

        try:
            capture.eventloop.stop()
        except:
            pass

        finalize_call()

        handle_ended_flows(
            enterprise_flow_engine,
            device_tracker,
            osint_enrichment_engine,
            report_dir=os.path.join(BASE_DIR, "reports")
        )

# --------------------------------------------------
# UTILS
# --------------------------------------------------
def is_router_flow(src_ip, dst_ip):
    return ROUTER_IP in (src_ip, dst_ip)
def is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except:
        return False

def is_meta_owned(asn_value):
    if not asn_value:
        return False

    asn_value = asn_value.upper()
    META_KEYWORDS = [
        "FACEBOOK",
        "META",
        "WHATSAPP"
    ]
    return any(keyword in asn_value for keyword in META_KEYWORDS)

# --------------------------------------------------
# MAIN
# --------------------------------------------------
if __name__ == "__main__":
    start_live_capture()