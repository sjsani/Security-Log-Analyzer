# Demo

https://github.com/user-attachments/assets/0a88c74a-6370-47e6-a17c-45876b306b1d

# Security Log Analyzer

#### Analyzes security logs (security_logs.csv) and generates a risk report per user. Classifies users by role and calculates risk based on failed logins, after-hours access, unauthorized file access, and sensitive actions.

## Features

Supports roles: employee, admin, finance, contractor, service, unauthorized.

Calculates risk percentage per user using risk achieved / possible risk.

Categorizes users as HIGH RISK, SUSPICIOUS, or NORMAL.

Works with logs containing detailed actions and timestamps.

Outputs: risk_report.csv.

## Usage
python main.py


#### Input: security_logs.csv

#### Output: risk_report.csv
