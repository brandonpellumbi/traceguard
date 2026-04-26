SUSPICIOUS_PATH_KEYWORDS = [
  "/.env",
  "/wp-admin",
  "/wp-login",
  "/phpmyadmin",
  "/admin",
  "/config",
  "/backup",
  "/.git",
  "/server-status"
]

SCANNER_USER_AGENTS = [
  "sqlmap",
  "nikto",
  "masscan",
  "nmap",
  "acunetix",
  "dirbuster",
  "gobuster",
  "curl/"
]

LOGIN_PATH_KEYWORDS = [
  "/login",
  "/signin",
  "/wp-login",
  "/admin"
]

RISK_WEIGHTS = {
  "brute_force": 32,
  "path_probe": 22,
  "scanner_agent": 28,
  "error_burst": 20,
  "suspicious_method": 18
}
