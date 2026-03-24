import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import ttkbootstrap as tb
import psutil
import threading
import time
import datetime

# GUI window
root = tb.Window(themename="darkly")
root.title("HIDS - Host Intrusion Detection System")

screen_width = root.winfo_screenwidth()
screen_height = root.winfo_screenheight()
root.geometry(f"{int(screen_width * 0.8)}x{int(screen_height * 0.8)}")

# Global Variables
monitoring = False
suspicious_processes = []

# Suspicious lists
SUSPICIOUS_KEYWORDS = ["notepad", "malware", "trojan", "ids-log", "chrome"]
SUSPICIOUS_IPS = ["127.0.0.1", "192.168.1.100"]

# --- Utility functions ---
def get_timestamp():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def safe_gui_insert(widget, message):
    """Thread-safe way to insert logs into GUI"""
    root.after(0, lambda: (widget.insert(tk.END, message + "\n"),
                           widget.see(tk.END)))


# --- Logging functions ---
def log_process_message(message):
    with open("logs.txt", "a", encoding="utf-8") as log_file:
        log_file.write(f"[{get_timestamp()}] [PROCESS] {message}\n")
    safe_gui_insert(process_logs_display, message)


def log_network_message(message):
    with open("logs.txt", "a", encoding="utf-8") as log_file:
        log_file.write(f"[{get_timestamp()}] [NETWORK] {message}\n")
    safe_gui_insert(network_logs_display, message)


def clear_logs():
    with open("logs.txt", "w", encoding="utf-8") as log_file:
        log_file.write("========== HIDS LOG STARTED ==========\n")
    process_logs_display.delete(1.0, tk.END)
    network_logs_display.delete(1.0, tk.END)


# --- Monitoring functions ---
def monitor_processes():
    global suspicious_processes
    suspicious_processes.clear()

    while monitoring:
        log_process_message("\n---------- Process Monitoring ----------")
        for process in psutil.process_iter(attrs=['pid', 'name', 'username']):
            try:
                pid = process.info['pid']
                name = process.info['name']
                user = process.info['username']
                log_process_message(f"🔹 PID: {pid} | Name: {name} | User: {user}")

                if any(keyword in name.lower() for keyword in SUSPICIOUS_KEYWORDS):
                    alert_msg = f"⚠ ALERT: Suspicious Process Detected - {name} (PID: {pid})"
                    log_process_message(alert_msg)
                    if (pid, name) not in suspicious_processes:
                        suspicious_processes.append((pid, name))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        root.after(0, update_suspicious_processes)
        time.sleep(5)


def monitor_network():
    while monitoring:
        log_network_message("\n---------- Network Monitoring ----------")
        for conn in psutil.net_connections(kind="inet"):
            try:
                laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A"
                raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"
                status = conn.status
                log_network_message(f"🌐 Local: {laddr} -> Remote: {raddr} | Status: {status}")

                if conn.raddr and conn.raddr.ip in SUSPICIOUS_IPS:
                    alert_msg = f"⚠ ALERT: Suspicious Network Connection Detected to {conn.raddr.ip}"
                    log_network_message(alert_msg)
            except Exception:
                continue
        time.sleep(5)


# --- Control functions ---
def start_monitoring():
    global monitoring
    if not monitoring:
        monitoring = True
        clear_logs()
        threading.Thread(target=monitor_processes, daemon=True).start()
        threading.Thread(target=monitor_network, daemon=True).start()
        messagebox.showinfo("Monitoring Started", "🔍 HIDS Monitoring is now active!")


def stop_monitoring():
    global monitoring
    if monitoring:
        monitoring = False
        messagebox.showwarning("Monitoring Stopped", "⚠ HIDS Monitoring has been stopped!")


def update_suspicious_processes():
    process_list.delete(*process_list.get_children())
    for pid, name in suspicious_processes:
        process_list.insert("", "end", values=(pid, name))


def terminate_selected_process():
    selected_item = process_list.selection()
    if not selected_item:
        messagebox.showerror("Error", "Please select a process to terminate!")
        return

    process_info = process_list.item(selected_item, "values")
    pid = int(process_info[0])

    try:
        psutil.Process(pid).terminate()
        log_process_message(f"✅ Process {process_info[1]} (PID: {pid}) terminated successfully!")
        messagebox.showinfo("Process Terminated", f"✅ Process {process_info[1]} (PID: {pid}) was terminated.")
        suspicious_processes.remove((pid, process_info[1]))
        update_suspicious_processes()
    except psutil.NoSuchProcess:
        log_process_message(f"⚠ Process already exited: {process_info[1]} (PID: {pid})")
    except Exception as e:
        messagebox.showerror("Error", f"Could not terminate process: {e}")


# --- GUI Layout ---
frame_top = ttk.Frame(root, padding=20)
frame_top.pack(fill="x")

btn_start = ttk.Button(frame_top, text="🟢 Start Monitoring", command=start_monitoring, style="success.TButton")
btn_start.pack(side="left", padx=10)

btn_stop = ttk.Button(frame_top, text="🔴 Stop Monitoring", command=stop_monitoring, style="danger.TButton")
btn_stop.pack(side="left", padx=10)

frame_process_logs = ttk.LabelFrame(root, text="📜 Process Monitoring Logs", padding=10)
frame_process_logs.pack(fill="both", expand=True, padx=20, pady=5)

process_logs_display = scrolledtext.ScrolledText(frame_process_logs, wrap=tk.WORD, height=10)
process_logs_display.pack(padx=10, pady=5, fill="both", expand=True)

frame_network_logs = ttk.LabelFrame(root, text="🌐 Network Monitoring Logs", padding=10)
frame_network_logs.pack(fill="both", expand=True, padx=20, pady=5)

network_logs_display = scrolledtext.ScrolledText(frame_network_logs, wrap=tk.WORD, height=10)
network_logs_display.pack(padx=10, pady=5, fill="both", expand=True)

frame_processes = ttk.LabelFrame(root, text="⚠ Suspicious Processes", padding=10)
frame_processes.pack(fill="both", expand=True, padx=20, pady=10)

process_list = ttk.Treeview(frame_processes, columns=("PID", "Process Name"), show="headings", height=10)
process_list.heading("PID", text="PID")
process_list.heading("Process Name", text="Process Name")
process_list.column("PID", width=100)
process_list.column("Process Name", width=250)
process_list.pack(padx=10, pady=5, fill="both", expand=True)

btn_terminate = ttk.Button(frame_processes, text="❌ Terminate Selected Process", command=terminate_selected_process, style="danger.TButton")
btn_terminate.pack(pady=10)

# Run the GUI
root.mainloop()
