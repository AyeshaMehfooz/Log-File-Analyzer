import re
from collections import Counter

def analyze_log(file_path):
    print(f"[*] Starting analysis on: {file_path}")
    
    # Regex pattern to find failed SSH login attempts and capture the IP address
    # Example line: "Failed password for root from 192.168.1.55 port 22 ssh2"
    pattern = r"Failed password for .* from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"
    
    failed_ips = []
    
    try:
        with open(file_path, 'r') as file:
            for line in file:
                match = re.search(pattern, line)
                if match:
                    ip = match.group(1)
                    failed_ips.append(ip)
    except FileNotFoundError:
        print("[!] Error: Log file not found.")
        return

    if not failed_ips:
        print("[+] No failed login attempts found. System looks secure.")
        return

    # Count how many times each IP failed
    ip_counts = Counter(failed_ips)
    
    print(f"\n[!] Found {len(failed_ips)} total failed login attempts.")
    print("[*] Top attacking IP addresses:")
    print("-" * 40)
    
    for ip, count in ip_counts.most_common(5):
        # If an IP failed more than 3 times, flag it as a potential brute-force
        if count >= 3:
            print(f"[ALERT] {ip} -> {count} failed attempts (Potential Brute Force!)")
        else:
            print(f"        {ip} -> {count} failed attempts")

if __name__ == "__main__":
    # We will create a sample log file to test this
    analyze_log("sample_auth.log")
