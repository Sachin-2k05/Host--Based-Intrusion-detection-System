import ttkbootstrap as tb
import threading
import psutil
import time
import os

# List of known malicious processes
BLACKLISTED_PROCESSES = ["malware.exe", "trojan.exe", "keylogger.exe"]

# List of suspicious IPs
SUSPICIOUS_IPS = ["192.168.1.100", "10.0.0.200"]

# Function to clear logs when the app starts
with open("logs.txt", "w", encoding="utf-8") as log_file:
    log_file.write("")

def monitor_processes():
    """Monitors running processes and detects blacklisted ones."""
    while monitoring:
        with open("logs.txt", "a", encoding="utf-8") as log_file:
            log_file.write("\n" + "=" * 50 + "\n")
            log_file.write("📌 PROCESS MONITORING LOG\n")
            log_file.write("=" * 50 + "\n\n")

            for proc in psutil.process_iter(attrs=['pid', 'name', 'username']):
                process_info = f"[PID: {proc.info['pid']}]  {proc.info['name']}  (User: {proc.info['username']})"
                log_file.write(process_info + "\n")

                if proc.info['name'].lower() in BLACKLISTED_PROCESSES:
                    log_file.write(f"⚠ ALERT: Suspicious Process Detected - {proc.info['name']} (PID: {proc.info['pid']})\n")

            log_file.write("\n" + "-" * 50 + "\n")

        time.sleep(10)

def monitor_network():
    """Monitors network connections and flags suspicious IPs."""
    while monitoring:
        with open("logs.txt", "a", encoding="utf-8") as log_file:
            log_file.write("\n" + "=" * 50 + "\n")
            log_file.write("🌐 NETWORK MONITORING LOG\n")
            log_file.write("=" * 50 + "\n\n")

            for conn in psutil.net_connections(kind='inet'):
                laddr = f"{conn.laddr.ip}:{conn.laddr.port}"
                raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"
                log_file.write(f"🔹 Local: {laddr}  →  Remote: {raddr}  [Status: {conn.status}]\n")

                if conn.raddr and conn.raddr.ip in SUSPICIOUS_IPS:
                    log_file.write(f"🚨 ALERT: Suspicious Network Connection to {conn.raddr.ip}\n")

            log_file.write("\n" + "-" * 50 + "\n")

        time.sleep(10)


def start_detection():
    """Starts monitoring processes and network activity."""
    global monitoring
    monitoring = True

    threading.Thread(target=monitor_processes, daemon=True).start()
    threading.Thread(target=monitor_network, daemon=True).start()

    popup = tb.Toplevel(root)
    popup.title("✅ Monitoring Started")
    popup.geometry("400x200")

    popup.update_idletasks()
    x = (root.winfo_screenwidth() - popup.winfo_width()) // 2
    y = (root.winfo_screenheight() - popup.winfo_height()) // 2
    popup.geometry(f"400x200+{x}+{y}")

    tb.Label(popup, text="STARTED",
             font=("Arial", 14, "bold"), bootstyle="info").pack(pady=30)

    tb.Button(popup, text="OK", command=popup.destroy, bootstyle="success", padding=10).pack(pady=10)

def stop_detection():
    """Stops monitoring."""
    global monitoring
    monitoring = False

    popup = tb.Toplevel(root)
    popup.title("⏹ Monitoring Stopped")
    popup.geometry("400x200")

    popup.update_idletasks()
    x = (root.winfo_screenwidth() - popup.winfo_width()) // 2
    y = (root.winfo_screenheight() - popup.winfo_height()) // 2
    popup.geometry(f"400x200+{x}+{y}")

    tb.Label(popup, text="STOPPED",
             font=("Arial", 14, "bold"), bootstyle="danger").pack(pady=30)

    tb.Button(popup, text="OK", command=popup.destroy, bootstyle="secondary", padding=10).pack(pady=10)

def view_summary():
    """Displays logs in a pop-up."""
    if os.path.exists("logs.txt") and os.path.getsize("logs.txt") > 0:
        with open("logs.txt", "r", encoding="utf-8") as log_file:
            logs = log_file.read()
    else:
        logs = "No logs available."

    popup = tb.Toplevel(root)
    popup.title("📜 Monitoring Summary")
    popup.geometry("600x400")

    text_widget = tb.Text(popup, wrap="word", height=20, width=70)
    text_widget.pack(padx=10, pady=10)
    text_widget.insert("1.0", logs)
    text_widget.config(state="disabled")  # Make logs read-only

def send_summary():
    """Simulates sending logs via email (can be extended later)."""
    popup = tb.Toplevel(root)
    popup.title("✉ Email Status")
    popup.geometry("400x200")

    popup.update_idletasks()
    x = (root.winfo_screenwidth() - popup.winfo_width()) // 2
    y = (root.winfo_screenheight() - popup.winfo_height()) // 2
    popup.geometry(f"400x200+{x}+{y}")

    tb.Label(popup, text="Summary Sent via Email.",
             font=("Arial", 14, "bold"), bootstyle="primary").pack(pady=30)

    tb.Button(popup, text="OK", command=popup.destroy, bootstyle="success", padding=10).pack(pady=10)

# GUI Setup
root = tb.Window(themename="darkly")
root.title("HIDS - Host-Based Intrusion Detection System")
root.geometry(f"{int(root.winfo_screenwidth() * 0.8)}x{int(root.winfo_screenheight() * 0.8)}")

frame = tb.Frame(root, padding=20)
frame.pack(expand=True)

tb.Label(frame, text="Host-Based Intrusion Detection System", font=("Arial", 24, "bold")).pack(pady=20)

tb.Button(frame, text="▶ Start Detection", command=start_detection, bootstyle="success", padding=10).pack(pady=10)
tb.Button(frame, text="⏹ Stop Detection", command=stop_detection, bootstyle="danger", padding=10).pack(pady=10)
tb.Button(frame, text="📜 View Summary", command=view_summary, bootstyle="info", padding=10).pack(pady=10)
tb.Button(frame, text="✉ Send Summary", command=send_summary, bootstyle="primary", padding=10).pack(pady=10)

root.mainloop()
