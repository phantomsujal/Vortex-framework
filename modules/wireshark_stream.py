#!/usr/bin/env python3
"""
=============================================================================
 VORTEX FRAMEWORK — Wireshark Live Terminal Traffic Dissector
 File: modules/wireshark_stream.py

 Real-time, colorized, Wireshark-fidelity terminal packet stream viewer.
 Displays traffic in a clean tabular view without the chaotic Bettercap spam.

 Features:
   - Wireshark-exact columns: No., Time (delta), Source, Dest, Proto, Len, Info
   - Protocol color coding (DNS=Cyan, HTTP=Green, TLS=Blue, ARP=Yellow, etc.)
   - High-visibility credential / authentication detection
   - Live statistics banner (packet rate, protocol distribution)
   - Interactive key commands: [p] Pause/Resume, [f] Filter, [c] Clear, [w] GUI, [q] Quit
   - Dual-engine: TShark (primary) with native Wireshark dissection, or fallback
=============================================================================
"""

import os
import sys
import time
import signal
import shutil
import select
import termios
import tty
import argparse
import subprocess
from datetime import datetime

# --- Color Definitions (ANSI) -----------------------------------------------
RESET       = "\033[0m"
BOLD        = "\033[1m"
DIM         = "\033[2m"
ITALIC      = "\033[3m"
UNDERLINE   = "\033[4m"

# Protocol Colors matching Wireshark conventions
C_DNS       = "\033[38;5;81m"    # Soft Light Cyan
C_HTTP      = "\033[38;5;120m"   # Soft Green
C_TLS       = "\033[38;5;75m"    # Soft Blue
C_ARP       = "\033[38;5;221m"   # Amber / Gold
C_ICMP      = "\033[38;5;213m"   # Light Magenta / Pink
C_TCP       = "\033[38;5;250m"   # Light Gray
C_UDP       = "\033[38;5;117m"   # Sky Blue
C_DHCP      = "\033[38;5;178m"   # Warm Gold
C_SSDP_MDNS = "\033[38;5;141m"   # Purple / Lavender
C_ALERT     = "\033[1;97;41m"    # White on Red (Alerts/Credentials)
C_WARN      = "\033[1;33m"       # Yellow Warning
C_HEADER    = "\033[1;38;5;147m" # Light Purple Header
C_BORDER    = "\033[38;5;239m"   # Dark Gray Border
C_MUTED     = "\033[38;5;244m"   # Medium Gray

# Sensitive keywords for credential highlighting (targeted to avoid User-Agent false positives)
SENSITIVE_KEYWORDS = [
    "password", "passwd", "pwd=", "pass=", "username=", "user=",
    "authorization:", "bearer ", "token=", "api_key", "secret=", "login"
]

class WiresharkStream:
    def __init__(self, interface="wlan0", pcap_file=None, bpf_filter="", log_dir="./workspace/logs", pcap_out=None):
        self.interface = interface
        self.pcap_file = pcap_file
        self.bpf_filter = bpf_filter
        self.log_dir = log_dir
        self.pcap_out = pcap_out
        self.running = True
        self.paused = False
        self.packet_count = 0
        self.start_time = time.time()
        self.proto_stats = {
            "DNS": 0, "HTTP": 0, "TLS": 0, "ARP": 0,
            "TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0
        }
        self.credentials_found = []
        self.active_filter = ""
        self.tshark_proc = None
        self.original_termios = None
        self.tshark_version = self._detect_tshark_version()

        # Setup paths
        os.makedirs(self.log_dir, exist_ok=True)
        self.creds_file = os.path.join(self.log_dir, "captured_credentials.txt")

    def _detect_tshark_version(self):
        tshark_bin = shutil.which("tshark")
        if not tshark_bin:
            return "TShark"
        try:
            out = subprocess.check_output([tshark_bin, "--version"], text=True, stderr=subprocess.DEVNULL, timeout=3)
            first_line = out.splitlines()[0] if out else ""
            # e.g. "TShark (Wireshark) 4.6.6."
            parts = first_line.replace(".", " ").split()
            for tok in first_line.split():
                if tok[0].isdigit():
                    return f"TShark {tok.rstrip('.')}"
        except Exception:
            pass
        return "TShark"

    def _setup_terminal(self):
        """Put stdin into raw / non-blocking mode to capture interactive keypresses."""
        if sys.stdin.isatty():
            try:
                self.original_termios = termios.tcgetattr(sys.stdin)
                tty.setcbreak(sys.stdin.fileno())
            except Exception:
                pass

    def _restore_terminal(self):
        """Restore standard terminal attributes."""
        if self.original_termios and sys.stdin.isatty():
            try:
                termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self.original_termios)
            except Exception:
                pass
        # Show cursor
        sys.stdout.write("\033[?25h" + RESET)
        sys.stdout.flush()

    def _get_protocol_color(self, proto, info):
        """Return the ANSI color code matching Wireshark's protocol highlighting."""
        p_up = proto.upper()
        if "DNS" in p_up:
            return C_DNS
        elif "HTTP" in p_up:
            return C_HTTP
        elif "TLS" in p_up or "SSL" in p_up or "HTTPS" in p_up:
            return C_TLS
        elif "ARP" in p_up:
            return C_ARP
        elif "ICMP" in p_up:
            return C_ICMP
        elif "DHCP" in p_up or "BOOTP" in p_up:
            return C_DHCP
        elif "MDNS" in p_up or "SSDP" in p_up or "NBNS" in p_up or "LLMNR" in p_up:
            return C_SSDP_MDNS
        elif "TCP" in p_up:
            return C_TCP
        elif "UDP" in p_up:
            return C_UDP
        return C_MUTED

    def _check_credentials(self, proto, info, raw_line):
        """Check for credentials or authentication tokens in packet info."""
        combined = f"{info} {raw_line}".lower()
        for kw in SENSITIVE_KEYWORDS:
            if kw in combined:
                cred_entry = f"[{datetime.now().strftime('%H:%M:%S')}] [{proto}] {info}"
                if cred_entry not in self.credentials_found:
                    self.credentials_found.append(cred_entry)
                    # Log to file
                    try:
                        with open(self.creds_file, "a") as f:
                            f.write(f"{cred_entry}\n")
                    except Exception:
                        pass
                return True
        return False

    def print_banner(self):
        """Print the sleek Wireshark stream header."""
        term_width = shutil.get_terminal_size((120, 30)).columns
        bar = "═" * (term_width - 2)

        sys.stdout.write("\033[2J\033[H")  # Clear screen and move to top
        sys.stdout.write(f"{C_BORDER}╔{bar}╗{RESET}\n")
        
        title = " 🦈 VORTEX WIRESHARK LIVE TRAFFIC DISSECTOR "
        source_label = os.path.basename(self.pcap_file) if self.pcap_file else self.interface
        mode_label = "PCAP" if self.pcap_file else ("PAUSED" if self.paused else "LIVE")
        meta = f"Source: {BOLD}{source_label}{RESET}  |  Engine: {BOLD}{self.tshark_version}{RESET}  |  Capture: {BOLD}{mode_label}{RESET}"
        
        sys.stdout.write(f"{C_BORDER}║{RESET}  {C_HEADER}{BOLD}{title}{RESET}\n")
        sys.stdout.write(f"{C_BORDER}║{RESET}  {meta}\n")
        
        keys_hint = "Keys: [p/Space] Pause/Resume  |  [f] Filter  |  [c] Clear  |  [w] Open Wireshark GUI  |  [q] Quit"
        sys.stdout.write(f"{C_BORDER}║{RESET}  {C_MUTED}{keys_hint}{RESET}\n")
        sys.stdout.write(f"{C_BORDER}╠{bar}╣{RESET}\n")

        # Table Column Header
        # No.(6) | Time(12) | Source(24) | Dest(24) | Proto(8) | Len(6) | Info(remaining)
        h_no    = "NO."
        h_time  = "TIME (s)"
        h_src   = "SOURCE"
        h_dst   = "DESTINATION"
        h_proto = "PROTO"
        h_len   = "LEN"
        h_info  = "INFO / SUMMARY"

        # Calculate info width
        fixed_w = 6 + 12 + 24 + 24 + 8 + 6 + 18
        info_w = max(20, term_width - fixed_w)

        header_row = (
            f" {BOLD}{C_HEADER}{h_no:<6}{RESET} "
            f"{BOLD}{C_HEADER}{h_time:<12}{RESET} "
            f"{BOLD}{C_HEADER}{h_src:<24}{RESET} "
            f"{BOLD}{C_HEADER}{h_dst:<24}{RESET} "
            f"{BOLD}{C_HEADER}{h_proto:<8}{RESET} "
            f"{BOLD}{C_HEADER}{h_len:>5}{RESET}  "
            f"{BOLD}{C_HEADER}{h_info:<{info_w}}{RESET}"
        )
        sys.stdout.write(f"{C_BORDER}║{RESET}{header_row}\n")
        sub_bar = "─" * (term_width - 2)
        sys.stdout.write(f"{C_BORDER}╠{sub_bar}╣{RESET}\n")
        sys.stdout.flush()

    def print_footer(self):
        """Print bottom status summary."""
        term_width = shutil.get_terminal_size((120, 30)).columns
        elapsed = max(1.0, time.time() - self.start_time)
        rate = self.packet_count / elapsed

        status = (
            f" [Pkts: {BOLD}{self.packet_count}{RESET} | {rate:.1f} pkt/s] "
            f"[DNS: {C_DNS}{self.proto_stats['DNS']}{RESET} | "
            f"HTTP: {C_HTTP}{self.proto_stats['HTTP']}{RESET} | "
            f"TLS: {C_TLS}{self.proto_stats['TLS']}{RESET} | "
            f"ARP: {C_ARP}{self.proto_stats['ARP']}{RESET} | "
            f"TCP: {self.proto_stats['TCP']} | "
            f"UDP: {self.proto_stats['UDP']}]"
        )
        if self.credentials_found:
            status += f"  {C_ALERT} [CREDS: {len(self.credentials_found)}] {RESET}"

        bar = "─" * (term_width - 2)
        sys.stdout.write(f"\n{C_BORDER}╚{bar}╝{RESET}\n")
        sys.stdout.write(f" {status}\n")
        sys.stdout.flush()

    def _handle_key(self, key):
        """Handle interactive keyboard input."""
        if key in ['q', 'Q', '\x03']:  # 'q' or Ctrl+C
            self.running = False
            return False
        elif key in ['p', 'P', ' ']:  # Pause / Resume
            self.paused = not self.paused
            state_str = f"{C_WARN}** CAPTURE PAUSED **{RESET}" if self.paused else f"{C_HTTP}** CAPTURE RESUMED **{RESET}"
            sys.stdout.write(f"\n   >>> {state_str} (Press [p] to toggle)\n")
            sys.stdout.flush()
        elif key in ['c', 'C']:  # Clear
            self.print_banner()
        elif key in ['w', 'W']:  # Launch Wireshark GUI
            self._launch_gui()
        elif key in ['f', 'F']:  # Filter
            self._prompt_filter()
        return True

    def _prompt_filter(self):
        """Interactively prompt user for a protocol filter."""
        self._restore_terminal()
        sys.stdout.write(f"\n{C_HEADER}[?] Quick Protocol Filter (e.g. dns, http, tls, arp, tcp, or press Enter for ALL): {RESET}")
        sys.stdout.flush()
        try:
            choice = sys.stdin.readline().strip().lower()
            self.active_filter = choice
            sys.stdout.write(f"{C_HTTP}[+] Active filter set to: '{self.active_filter or 'ALL'}'{RESET}\n")
        except Exception:
            pass
        self._setup_terminal()
        time.sleep(0.5)
        self.print_banner()

    def _launch_gui(self):
        """Launch Wireshark GUI in the background."""
        if shutil.which("wireshark"):
            sys.stdout.write(f"\n{C_HTTP}[+] Launching Wireshark GUI in background...{RESET}\n")
            sys.stdout.flush()
            try:
                subprocess.Popen(
                    ["wireshark", "-k", "-i", self.interface],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True
                )
            except Exception as e:
                sys.stdout.write(f"{C_WARN}[!] Could not start Wireshark GUI: {e}{RESET}\n")
        else:
            sys.stdout.write(f"{C_WARN}[!] Wireshark GUI binary not found. Install with: sudo apt install wireshark{RESET}\n")

    def run(self):
        """Main execution loop for real-time packet streaming."""
        self._setup_terminal()
        self.print_banner()

        # Build TShark command
        tshark_bin = shutil.which("tshark")
        if not tshark_bin:
            sys.stdout.write(f"{C_ALERT}[-] TShark is required for the Wireshark Stream engine.{RESET}\n")
            sys.stdout.write(f"{C_WARN}[*] Install via: sudo apt install tshark{RESET}\n")
            self._restore_terminal()
            return 1

        cmd = [
            tshark_bin,
            "-l",                 # Flush buffer immediately
            "-t", "r",            # Relative timestamp format
            "-T", "fields",
            "-e", "frame.number",
            "-e", "_ws.col.Time",
            "-e", "_ws.col.Source",
            "-e", "_ws.col.Destination",
            "-e", "_ws.col.Protocol",
            "-e", "frame.len",
            "-e", "_ws.col.Info"
        ]

        if self.pcap_file:
            if not os.path.exists(self.pcap_file):
                sys.stdout.write(f"{C_ALERT}[-] Capture file not found: {self.pcap_file}{RESET}\n")
                self._restore_terminal()
                return 1
            cmd.extend(["-r", self.pcap_file])
            if self.bpf_filter:
                cmd.extend(["-Y", self.bpf_filter])
        else:
            cmd.extend(["-i", self.interface])
            if self.bpf_filter:
                cmd.extend(["-f", self.bpf_filter])
            if self.pcap_out:
                os.makedirs(os.path.dirname(os.path.abspath(self.pcap_out)), exist_ok=True)
                cmd.extend(["-w", self.pcap_out])

        # Start TShark subprocess
        try:
            self.tshark_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )
        except Exception as e:
            self._restore_terminal()
            print(f"[-] Error launching TShark: {e}")
            return 1

        try:
            while self.running:
                # Check for keyboard inputs non-blockingly
                if sys.stdin.isatty() and sys.stdin in select.select([sys.stdin], [], [], 0)[0]:
                    try:
                        ch = sys.stdin.read(1)
                        if not self._handle_key(ch):
                            break
                    except Exception:
                        pass

                # If paused, sleep briefly and loop
                if self.paused:
                    time.sleep(0.1)
                    continue

                # Read line from tshark with 0.1s timeout
                rlist, _, _ = select.select([self.tshark_proc.stdout], [], [], 0.1)
                if not rlist:
                    continue

                line = self.tshark_proc.stdout.readline()
                if not line:
                    if self.tshark_proc.poll() is not None:
                        break
                    continue

                parts = line.rstrip('\n').split('\t')
                if len(parts) < 7:
                    continue

                num, pkt_time, src, dst, proto, length, info = parts[:7]
                self.packet_count += 1

                # Update stats
                p_up = proto.upper()
                if "DNS" in p_up:
                    self.proto_stats["DNS"] += 1
                elif "HTTP" in p_up:
                    self.proto_stats["HTTP"] += 1
                elif "TLS" in p_up or "SSL" in p_up:
                    self.proto_stats["TLS"] += 1
                elif "ARP" in p_up:
                    self.proto_stats["ARP"] += 1
                elif "ICMP" in p_up:
                    self.proto_stats["ICMP"] += 1
                elif "TCP" in p_up:
                    self.proto_stats["TCP"] += 1
                elif "UDP" in p_up:
                    self.proto_stats["UDP"] += 1
                else:
                    self.proto_stats["OTHER"] += 1

                # Apply active filter
                if self.active_filter:
                    if (self.active_filter not in proto.lower() and
                        self.active_filter not in info.lower() and
                        self.active_filter not in src.lower() and
                        self.active_filter not in dst.lower()):
                        continue

                # Credential check
                is_cred = self._check_credentials(proto, info, line)

                # Format columns
                term_width = shutil.get_terminal_size((120, 30)).columns
                fixed_w = 6 + 12 + 24 + 24 + 8 + 6 + 18
                info_w = max(20, term_width - fixed_w)

                proto_color = self._get_protocol_color(proto, info)

                # Truncate source and destination cleanly if too long (e.g. IPv6)
                src_disp = src[:22] + ".." if len(src) > 24 else src
                dst_disp = dst[:22] + ".." if len(dst) > 24 else dst
                info_disp = info[:info_w]

                if is_cred:
                    row = (
                        f" {C_ALERT}{BOLD}{num:<6}{RESET} "
                        f"{C_ALERT}{pkt_time:<12}{RESET} "
                        f"{C_ALERT}{src_disp:<24}{RESET} "
                        f"{C_ALERT}{dst_disp:<24}{RESET} "
                        f"{C_ALERT}{BOLD}{proto:<8}{RESET} "
                        f"{C_ALERT}{length:>5}{RESET}  "
                        f"{C_ALERT}{BOLD}*** CREDENTIAL / AUTH DETECTED: {info_disp} ***{RESET}"
                    )
                else:
                    row = (
                        f" {C_MUTED}{num:<6}{RESET} "
                        f"{C_MUTED}{pkt_time:<12}{RESET} "
                        f"{proto_color}{src_disp:<24}{RESET} "
                        f"{proto_color}{dst_disp:<24}{RESET} "
                        f"{BOLD}{proto_color}{proto:<8}{RESET} "
                        f"{C_MUTED}{length:>5}{RESET}  "
                        f"{proto_color}{info_disp}{RESET}"
                    )

                sys.stdout.write(f" {row}\n")
                sys.stdout.flush()

        except KeyboardInterrupt:
            pass
        finally:
            rc = self._cleanup()

        return rc

    def _cleanup(self):
        """Terminate subprocess and restore terminal state."""
        rc = 0
        stderr_text = ""
        if self.tshark_proc:
            if self.tshark_proc.poll() is None:
                try:
                    self.tshark_proc.terminate()
                    self.tshark_proc.wait(timeout=1)
                except Exception:
                    try:
                        self.tshark_proc.kill()
                    except Exception:
                        pass
            else:
                rc = self.tshark_proc.returncode or 0
                if rc != 0 and self.tshark_proc.stderr:
                    try:
                        stderr_text = self.tshark_proc.stderr.read().strip()
                    except Exception:
                        pass
        self._restore_terminal()
        if stderr_text and rc != 0:
            sys.stdout.write(f"\n{C_ALERT}[-] TShark error (exit {rc}): {stderr_text}{RESET}\n")
        self.print_footer()
        return rc


def main():
    parser = argparse.ArgumentParser(description="Vortex Wireshark Live Terminal Traffic Dissector")
    parser.add_argument("-i", "--interface", default="wlan0", help="Network interface to monitor (e.g. wlan0, eth0)")
    parser.add_argument("-r", "--pcap", default=None, help="Read from PCAP file instead of live interface")
    parser.add_argument("-f", "--filter", default="", help="BPF capture filter (live) or Wireshark display filter (-r)")
    parser.add_argument("-l", "--log-dir", default="./workspace/logs", help="Directory for logs and credentials")
    parser.add_argument("-w", "--pcap-out", default=None, help="Optional PCAP output file path during live capture")
    args = parser.parse_args()

    streamer = WiresharkStream(
        interface=args.interface,
        pcap_file=args.pcap,
        bpf_filter=args.filter,
        log_dir=args.log_dir,
        pcap_out=args.pcap_out
    )

    def sig_handler(sig, frame):
        streamer.running = False

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    sys.exit(streamer.run())


if __name__ == "__main__":
    main()
