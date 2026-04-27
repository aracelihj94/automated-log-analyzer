import re
from collections import Counter

# Threshold for suspicious failed login attempts
FAILED_LOGIN_THRESHOLD = 3

def analyze_log(file_path):
    failed_login_ips = []
    all_ips = []
    error_count = 0

    # Regex pattern to find IPv4 addresses
    ip_pattern = r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"

    try:
        with open(file_path, "r") as file:
            for line in file:
                # Find all IP addresses in each line
                found_ips = re.findall(ip_pattern, line)
                all_ips.extend(found_ips)

                # Check for failed login attempts
                if "failed login" in line.lower() or "authentication failed" in line.lower():
                    failed_login_ips.extend(found_ips)

                # Check for error messages
                if "error" in line.lower():
                    error_count += 1

        # Count occurrences
        failed_login_counter = Counter(failed_login_ips)
        all_ip_counter = Counter(all_ips)

        print("\n--- Suspicious Activity Report ---")
        print(f"Total error messages found: {error_count}\n")

        print("IPs with repeated failed login attempts:")
        suspicious_found = False

        for ip, count in failed_login_counter.items():
            if count >= FAILED_LOGIN_THRESHOLD:
                print(f"- {ip}: {count} failed login attempts")
                suspicious_found = True

        if not suspicious_found:
            print("No suspicious failed login activity detected.")

        print("\nTop repeated IP addresses:")
        for ip, count in all_ip_counter.most_common(5):
            print(f"- {ip}: {count} occurrences")

    except FileNotFoundError:
        print("Error: Log file not found.")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

# Example usage
log_file = "sample_log.txt"
analyze_log(log_file)