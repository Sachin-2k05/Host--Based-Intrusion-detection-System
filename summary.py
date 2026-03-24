import os

LOG_FILE = "logs/hids_log.txt"

def read_logs():
    if not os.path.exists(LOG_FILE):
        return "No logs available. Start detection to generate logs."

    with open(LOG_FILE, "r") as file:
        return file.read()
