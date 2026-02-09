import requests

banner = r"""
██████╗ ███████╗███╗   ██╗████████╗███████╗███████╗████████╗
██╔══██╗██╔════╝████╗  ██║╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝
██████╔╝█████╗  ██╔██╗ ██║   ██║   █████╗  ███████╗   ██║   
██╔═══╝ ██╔══╝  ██║╚██╗██║   ██║   ██╔══╝  ╚════██║   ██║   
██║     ███████╗██║ ╚████║   ██║   ███████╗███████║   ██║   
╚═╝     ╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝   ╚═╝   
"""
print(banner)


# ANSI colors
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"

target = input("enter target url: ").strip()


HEADERS = {"User-Agent": 
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " # User-Agent כדי לקבל תגובה אמיתית מהשרת
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"}

sensitive_paths = [
    # Admin and dashboards
    "/admin",
    "/admin/",
    "/admin/login",
    "/administrator",
    "/dashboard",
    "/login",
    "/wp-admin",

    # Configuration and env files
    "/.env",
    "/.env.backup",
    "/config.php",
    "/config.json",
    "/settings.py",
    "/web.config",
    "/robots.txt",

    # Backups and archives
    "/backup.zip",
    "/backup.tar.gz",
    "/site.zip",
    "/www.zip",
    "/db.sql",
    "/dump.sql",

    # Logs and debug
    "/debug",
    "/debug.log",
    "/error.log",
    "/logs",
    "/log.txt",

    # Uploads adn private
    "/uploads",
    "/uploads/",
    "/private",
    "/private/",
    "/files",

    # Dev and test
    "/test",
    "/test/",
    "/dev",
    "/dev/",
    "/staging",
    "/old",

    # API and internal
    "/api",
    "/api/v1",
    "/api/internal",
    "/internal",

    "/info",
    "/tools",
    "/user",
    "/docs",
    "/img",
    "/main",
    "/home",
    "/index",
    "/content",
    "/projects",
    "/0",
    "/software",
    "/downloads",

]

security_headers = [
    "Content-Security-Policy", # מונע תקיפת XSS
    "X-Frame-Options", # מונע התקפה clickjacking
    "X-Content-Type-Options",
    "Strict-Transport-Security", # מחייב HTTPS
    "Referrer-Policy"
]


error_codes = [400, 401, 403, 404, 405, 406, 408, 409, 410, 411, 412, 413, 414,
               415, 417, 418, 421, 422, 423, 424, 426, 428, 429, 431, 451, 500,
               501, 502, 503, 504, 505]


def get_404_signature(url):
    """Get the status code and content length of a fake 404 response"""
    try:
        r = requests.get(url.rstrip("/") + "/nonexistent-path-12345", timeout=5, allow_redirects=True) # עוקב אחרי הredirects שלא יתן לי סתם קוד 200 וגם לנסות אותו בכוונה עם path לא אמיתי
        return r.status_code, len(r.text) # תציג את האורך של הHTML
    except requests.RequestException:
        return 404, 0


def check_headers(url):
    print("\n[+] Checking security headers")

    try:
        r = requests.get(url, headers=HEADERS, timeout=5) # אתה מבקש להיראות כמו דפדפן אמיתי כדי שהשרת לא יחסום אותך
    except requests.RequestException:
        print(f"{RED}[!] Failed to connect to target{RESET}")
        return
    
    
    if r.status_code >= 400:
        print(f"{YELLOW}[!] Got HTTP {r.status_code} "f"(possible WAF / Cloudflare) skipping header check{RESET}") # קיבלנו קוד שגיאה שיתכן שיש WAF או cloudflare ומדלגים על header 
        return

    for header in security_headers:
        if header in r.headers:
            print(f"{GREEN}[✓] {header} present{RESET}")
        else:
            print(f"{RED}[!] Missing header: {header}{RESET}")

def check_paths(url):
    print("\n[$] Checking sensitive paths")

    not_found_status, not_found_length = get_404_signature(url)

    for path in sensitive_paths:
        full_url = url.rstrip("/") + path

        try:
            r = requests.get(full_url, timeout=5, allow_redirects=True)

            # אם זה נראה כמו 404 מזויף
            if r.status_code == not_found_status and abs(len(r.text) - not_found_length) < 50:
                print(f"{GREEN}[✓] Not found: {full_url}{RESET}")
            
            # נגיש באמת
            elif r.status_code < 400:
                print(f"{RED}[!] Accessible: {full_url} (HTTP {r.status_code}){RESET}")

            else:
                print(f"{GREEN}[✓] Restricted: {full_url} (HTTP {r.status_code}){RESET}")  

        except requests.RequestException:
            pass


def main():
    print(f"\nTarget: {target}")
    check_headers(target)
    check_paths(target)

if __name__ == "__main__": # קוד שירוץ רק כשמריצים את הקובץ ישירות
    main()
