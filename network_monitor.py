import psutil
import time

# List of suspicious IPs 
SUSPICIOUS_IPS = ["127.0.0.1", "192.168.1.5"]  # replace with actual IPs


def monitor_network():
    while True:
        # Open log file in UTF-8 encoding (avoids Unicode errors)
        with open("logs.txt", "a", encoding="utf-8") as log_file:
            log_file.write("\n--- Network Connections Log ---\n")

            for conn in psutil.net_connections(kind='inet'):
                try:
                    laddr = f"{conn.laddr.ip}:{conn.laddr.port}"
                except Exception:
                    laddr = "N/A"

                try:
                    raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"
                except Exception:
                    raddr = "N/A"

                log_file.write(f"Local: {laddr} -> Remote: {raddr} (Status: {conn.status})\n")

                # Check if the remote address is suspicious
                if conn.raddr and conn.raddr.ip in SUSPICIOUS_IPS:
                    log_file.write(f"[ALERT] Suspicious connection detected to {conn.raddr.ip}\n")
                    print(f"[WARNING] Suspicious connection to {conn.raddr.ip} detected!")

                    # Kill the process that owns this connection
                    if conn.pid:
                        try:
                            proc = psutil.Process(conn.pid)
                            proc.terminate()
                            log_file.write(f"[ACTION] Terminated process {conn.pid}\n")
                            print(f"[ACTION] Process {conn.pid} terminated.")
                        except Exception as e:
                            log_file.write(f"[ERROR] Could not terminate process {conn.pid}: {e}\n")
                            print(f"[ERROR] Could not terminate process {conn.pid}: {e}")

        time.sleep(10)  # Check every 10 seconds


if __name__ == "__main__":
    monitor_network()
