import time

LOG_FILE = "logs/hids_log.txt"
monitoring = False

def log_activity(activity):
    with open(LOG_FILE, "a") as file:
        file.write(f"{time.ctime()} - {activity}\n")

def start_monitoring():
    global monitoring
    monitoring = True
    log_activity("Monitoring Started")

def stop_monitoring():
    global monitoring
    monitoring = False
    log_activity("Monitoring Stopped")
