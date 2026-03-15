import random
import datetime

OUTPUT_FILE = "generated_security_logs.log"

IPS = [
    "192.168.1.10",
    "192.168.1.15",
    "10.0.0.2",
    "172.16.0.8",
]

ATTACK_IP = "185.220.101.5"

USERS = ["root", "admin", "chetan", "guest"]

ENDPOINTS = [
    "/",
    "/home",
    "/products",
    "/about",
]

ADMIN_ENDPOINTS = [
    "/admin",
    "/login",
    "/wp-admin",
    "/phpmyadmin",
    "/config",
]

def random_timestamp():
    now = datetime.datetime.now()
    delta = datetime.timedelta(seconds=random.randint(0, 3600))
    return (now - delta).strftime("%b %d %H:%M:%S")


def generate_normal_ssh():
    ip = random.choice(IPS)
    user = random.choice(USERS)
    port = random.randint(2000, 65000)

    return f"{random_timestamp()} server sshd[{random.randint(1000,9999)}]: Accepted password for {user} from {ip} port {port} ssh2"


def generate_failed_ssh(ip):
    port = random.randint(2000, 65000)
    return f"{random_timestamp()} server sshd[{random.randint(1000,9999)}]: Failed password for root from {ip} port {port} ssh2"


def generate_normal_web():
    ip = random.choice(IPS)
    endpoint = random.choice(ENDPOINTS)

    return f'{ip} - - [{datetime.datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {endpoint} HTTP/1.1" 200 {random.randint(200,1500)}'


def generate_scan(ip):
    endpoint = random.choice(ADMIN_ENDPOINTS)
    status = random.choice([401,403,404])

    return f'{ip} - - [{datetime.datetime.now().strftime("%d/%b/%Y:%H:%M:%S +0000")}] "GET {endpoint} HTTP/1.1" {status} {random.randint(200,1500)}'


def generate_logs():

    logs = []

    # normal activity
    for _ in range(30):
        logs.append(generate_normal_ssh())
        logs.append(generate_normal_web())

    # brute force attack
    for _ in range(12):
        logs.append(generate_failed_ssh(ATTACK_IP))

    # endpoint scanning
    for _ in range(10):
        logs.append(generate_scan(ATTACK_IP))

    random.shuffle(logs)

    return logs


def main():
    logs = generate_logs()

    with open(OUTPUT_FILE, "w") as f:
        for log in logs:
            f.write(log + "\n")

    print(f"Generated {len(logs)} logs in {OUTPUT_FILE}")


if __name__ == "__main__":
    main()
