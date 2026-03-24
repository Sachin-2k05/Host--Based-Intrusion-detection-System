import psutil
import time

# List of known malicious processes 
BLACKLISTED_PROCESSES = ["malware.exe", "trojan.exe", "Notepad.txt" , "ids_log.txt" , "chrome.exe"]

def monitor_processes():
    while True:
        with open("logs.txt", "a") as log_file:
            log_file.write("\n--- Process Log ---\n")
            
            for proc in psutil.process_iter(attrs=['pid', 'name', 'username']):
                process_name = proc.info['name'].lower()
                
                # Log all processes
                log_file.write(f"PID: {proc.info['pid']}, Name: {proc.info['name']}, User: {proc.info['username']}\n")
                
                # Check if the process is in the blacklist
                if process_name in BLACKLISTED_PROCESSES:
                    log_file.write(f"⚠ ALERT: Suspicious Process Detected - {process_name} (PID: {proc.info['pid']})\n")
                    print(f"⚠ WARNING: {process_name} is running!")
                    
                    # Optionally, kill the process (Uncomment below if needed)
                    # psutil.Process(proc.info['pid']).terminate()
        
        time.sleep(10)  # Check every 10 seconds

if __name__ == "__main__":
    monitor_processes()
