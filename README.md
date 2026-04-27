# Automated Log Analyzer

This project is a Python-based tool that analyzes log files to detect suspicious activity such as failed login attempts, repeated IP addresses, and error messages.

## Project Purpose

The purpose of this project is to automate the process of analyzing log files to detect suspicious activity. This reduces the need for manual log review and helps identify potential security threats more efficiently.

## Features
- Detects failed login attempts
- Counts repeated IP addresses
- Flags error messages
- Generates a summary report

## How to Run
1. Make sure Python is installed
2. Make sure sample_log.txt is in the same folder as the script.
3. Run: python log_analyzer.py

### Example Output
--- Suspicious Activity Report ---
Total error messages found: 1

IPs with repeated failed login attempts:
- 192.168.1.10: 3 failed login attempts
- 172.16.0.3: 3 failed login attempts

Top repeated IP addresses:
- 192.168.1.10: 3 occurrences
- 172.16.0.3: 3 occurrences
- 192.168.1.20: 1 occurrences
- 10.0.0.5: 1 occurrences
