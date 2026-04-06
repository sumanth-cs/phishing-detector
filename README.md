# Phishing Website Detection System

A PHP web application that analyzes URLs and returns a phishing risk score. No login required: paste a URL, click **Check Website**, and get a result: **SAFE**, **SUSPICIOUS**, or **HIGH RISK**.

---

## Features

- **No login system** – use immediately
- **URL analysis** – paste any URL and get a risk score (0–100)
- **Result levels** – SAFE (0–35), SUSPICIOUS (36–70), HIGH RISK (71–100)
- **Detection checks:**
  - URL length (long URLs often used in phishing)
  - HTTPS presence (no HTTPS = higher risk)
  - IP address in URL (direct IP is suspicious)
  - Suspicious keywords (login, verify, bank, secure, etc.)
  - Special characters (hyphens, `@` in URL)
  - Subdomain count (many subdomains can be deceptive)
  - Domain age heuristic (short/random-looking domains)
  - Blacklist (file + optional MySQL table)

---

## Tech Stack

- **PHP** (backend, analyzer)
- **MySQL** (optional: scan history, DB blacklist)
- **HTML / CSS / Bootstrap 5 / JavaScript** (frontend)

---

## Folder Structure

```
phishing-detector/
├── index.php              # Home page – URL input form
├── check.php              # Processes check and shows result
├── analyzer.php           # Risk scoring and detection logic
├── config/
│   ├── database.php       # DB configuration
│   └── init.sql           # Database setup script
├── includes/
│   ├── header.php
│   └── footer.php
├── assets/
│   ├── css/
│   │   └── style.css
│   └── js/
│       └── script.js
├── data/
│   └── blacklist.txt      # One domain per line (optional)
└── README.md
```

---

## How to Run on XAMPP

### 1. Install XAMPP

- Download and install [XAMPP](https://www.apachefriends.org/) (Apache + MySQL + PHP).
- Start **Apache** and **MySQL** from the XAMPP Control Panel.

### 2. Place the project

- Copy the entire `phishing-detector` folder into your XAMPP web root:
  - **Windows:** `C:\xampp\htdocs\phishing-detector`
  - **macOS:** `/Applications/XAMPP/htdocs/phishing-detector`
  - **Linux:** `/opt/lampp/htdocs/phishing-detector`

### 3. (Optional) Set up the database

- Open **phpMyAdmin:** `http://localhost/phpmyadmin`
- Create a database (or skip; the app works without DB).
- Import or run the SQL in `config/init.sql` to create tables:
  - `scan_history` – store scan results
  - `url_blacklist` – optional DB blacklist
- If you skip this, the app still runs; only file-based blacklist and no history.

### 4. Configure database (if using MySQL)

Edit `config/database.php` and set:

- `DB_HOST` – usually `localhost`
- `DB_NAME` – e.g. `phishing_detector`
- `DB_USER` – e.g. `root`
- `DB_PASS` – default XAMPP is often empty `''`

### 5. Open the app in the browser

- **If project is in `htdocs/phishing-detector`:**
  - `http://localhost/phishing-detector/`
  - or `http://localhost/phishing-detector/index.php`
- **If you put the project directly in `htdocs`:**
  - `http://localhost/`

### 6. Use the app

1. Paste a URL (e.g. `https://google.com` or `http://evil-phishing-site.com`) in the input.
2. Click **Check Website**.
3. View the result (SAFE / SUSPICIOUS / HIGH RISK) and the list of detection checks.

---

## Blacklist

- **File:** `data/blacklist.txt` – one domain or host per line. Lines starting with `#` are ignored.
- **Database:** table `url_blacklist`, column `domain`. Add domains via phpMyAdmin or your own admin script.

---

## Notes

- **Educational use.** This is a heuristic-based checker; it can have false positives and false negatives. Always verify important URLs through official sources.
- **Domain age** is simulated (e.g. short domain name, lots of numbers); real WHOIS would require an external API.
- The app does not fetch the URL content; it only analyzes the URL string and optional blacklist.
