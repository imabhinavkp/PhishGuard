# PhishGuard — Phishing URL Detector

PhishGuard is a beginner-friendly cybersecurity web application built with Python and Flask that inspects website links for common phishing patterns—without ever opening or visiting the submitted URL.

*Live Demo:* [https://imabhinavkp.pythonanywhere.com](https://imabhinavkp.pythonanywhere.com)
## Preview

<img width="380" alt="phishguard_full_page" src="https://github.com/user-attachments/assets/6ddc15c6-377d-424e-8526-e7fa26c0b16c" />

## Features

- *10-Rule Heuristic Engine:* Analyzes URLs for common phishing indicators and calculates a weighted risk score (*Low, **Medium, or **High Risk*).
- *Visual Risk Meter & URL Breakdown:* Displays a color-coded risk bar alongside the extracted protocol, domain, path, and URL length.
- *Input Validation:* Safely catches invalid or malformed strings before scanning.
- *One-Click Sample Links:* Lets visitors immediately test Safe, Suspicious, and Phishing examples.
- *Session-Based Recent Scans:* Tracks the last 5 scanned URLs per visitor with a one-click Clear button.
- *How It Works Page:* Dedicated /how-it-works route explaining every detection rule and scoring threshold.
- *Automated Unit Tests:* Includes a unittest suite verifying all detection rules and edge cases.

## Detection Rules

| # | Check | Points |
| :-: | :--- | :-: |
| 1 | Missing https:// (unencrypted connection) | +2 |
| 2 | Unusually long URL (over 75 characters) | +1 |
| 3 | Contains @ symbol (URL obfuscation) | +3 |
| 4 | Uses a raw IP address instead of a domain name | +3 |
| 5 | Excessive hyphens in the domain (3 or more) | +1 |
| 6 | Suspicious phishing keywords (login, verify, bank, etc.) | +1 |
| 7 | Too many subdomains (3 or more dots in domain) | +2 |
| 8 | Known URL shorteners (bit.ly, tinyurl.com, etc.) | +2 |
| 9 | High-risk domain endings (.xyz, .top, .tk, .click, etc.) | +2 |
| 10 | Possible brand impersonation on an unofficial domain | +3 |

## Tech Stack

- *Backend:* Python, Flask, urllib.parse
- *Frontend:* HTML5, CSS3, Jinja2 templates
- *Testing:* Python unittest
- *Deployment:* PythonAnywhere

## Project Structure

```text
PhishGuard/
├── flask_app.py          # Flask routes and session history logic
├── detector.py           # URL validation and 10-rule phishing detection engine
├── test_detector.py      # Automated unit test suite
├── requirements.txt      # Python dependencies
├── templates/
│   ├── index.html        # Main scanner interface
│   └── how_it_works.html # Detection rules documentation page
└── static/
    └── style.css         # Dark-themed responsive styling
```


## Run Locally

```bash
pip install -r requirements.txt
flask --app flask_app run
```


## Run Tests

```bash
python3 test_detector.py
```


## Disclaimer

PhishGuard is an educational rule-based project designed to highlight common suspicious URL patterns. It should not replace full browser security tools or antivirus software.

Built by **Abhinav K P** | Licensed under the [MIT License](LICENSE).
