import smtplib
import json
import crypto_utils

CONFIG_FILE = "config.json"
LOG_FILE = "logs/hids_log.txt"

def load_config():
    with open(CONFIG_FILE, "r") as file:
        return json.load(file)

def send_email():
    config = load_config()
    
    with open(LOG_FILE, "r") as log_file:
        log_data = log_file.read()

    encrypted_log = crypto_utils.encrypt_data(log_data)

    subject = "HIDS Summary Report"
    message = f"Subject: {subject}\n\n{encrypted_log}"

    try:
        server = smtplib.SMTP(config["smtp_server"], config["smtp_port"])
        server.starttls()
        server.login(config["email"], config["password"])
        server.sendmail(config["email"], config["recipient"], message)
        server.quit()
    except Exception as e:
        print(f"Error sending email: {e}")
