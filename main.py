import sys
import socket
import requests
import dns.resolver
import json
import shodan
import os
from dotenv import load_dotenv
from datetime import datetime
from colorama import Fore, Style, init

init(autoreset=True)
load_dotenv() 

class GhostTrace:
    def __init__(self, target):
        self.target = target
        self.ip = None
        self.api_key = os.getenv("SHODAN_API_KEY") 
        self.data = {
            "target": target,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "ip_address": None,
            "geo_location": {},
            "server_headers": {},
            "dns_records": {},
            "shodan_intel": {}
        }

    def banner(self):
        print(Fore.GREEN + Style.BRIGHT + """
   _____ _               _   _______                 
  / ____| |             | | |__   __|                
 | |  __| |__   ___  ___| |_   | |_ __ __ _  ___ ___ 
 | | |_ | '_ \ / _ \/ __| __|  | | '__/ _` |/ __/ _ \\
 | |__| | | | | (_) \__ \ |_   | | | | (_| | (_|  __/
  \_____|_| |_|\___/|___/\__|  |_|_|  \__,_|\___\___|
        """)
        print(Fore.RED + f"[*] TARGET ACQUIRED: {self.target}")
        print(Fore.GREEN + "--------------------------------------------------\n")

    def get_ip(self):
        try:
            self.ip = socket.gethostbyname(self.target)
            self.data["ip_address"] = self.ip
            print(Fore.CYAN + f"[+] IP ADDRESS LOCKED: {self.ip}")
        except socket.gaierror:
            print(Fore.RED + "[-] ERROR: Could not resolve domain.")
            self.save_log()
            sys.exit()

    def get_geoip(self):
        try:
            response = requests.get(f"http://ip-api.com/json/{self.ip}", timeout=10).json()
            if response['status'] == 'success':
                print(Fore.CYAN + f"[+] SERVER LOCATION: {response.get('country')} - {response.get('city')}")
                self.data["geo_location"] = {
                    "country": response.get('country'),
                    "city": response.get('city'),
                    "isp": response.get('isp'),
                    "lat": response.get('lat'),
                    "lon": response.get('lon')
                }
        except Exception:
            pass

    def get_http_headers(self):
        print(Fore.YELLOW + "\n[*] SCANNING HTTP HEADERS...")
        try:
            response = requests.get(f"http://{self.target}", timeout=5)
            server = response.headers.get('Server', 'Unknown')
            powered = response.headers.get('X-Powered-By', 'Hidden')
            print(Fore.WHITE + f"    > Server Tech: {server}")
            self.data["server_headers"] = {
                "server": server,
                "x_powered_by": powered,
                "status_code": response.status_code
            }
        except:
            print(Fore.RED + "    > Connection failed.")

    def get_dns_records(self):
        print(Fore.YELLOW + "\n[*] EXTRACTING DNS RECORDS...")
        record_types = ['MX', 'NS', 'TXT']
        for record in record_types:
            try:
                answers = dns.resolver.resolve(self.target, record)
                records_list = [rdata.to_text() for rdata in answers]
                for r in records_list:
                    print(Fore.WHITE + f"    > {record}: {r}")
                self.data["dns_records"][record] = records_list
            except:
                continue

    def get_shodan_info(self):
        print(Fore.YELLOW + "\n[*] INITIATING SHODAN DEEP SCAN...")
        
        if not self.api_key:
            print(Fore.RED + "    > [!] API Key not found in .env file. Skipping module.")
            return

        try:
            api = shodan.Shodan(self.api_key)
            host = api.host(self.ip)

            print(Fore.MAGENTA + f"    > Organization: {host.get('org', 'n/a')}")
            print(Fore.MAGENTA + f"    > OS: {host.get('os', 'n/a')}")
            
            ports = host.get('ports', [])
            print(Fore.MAGENTA + f"    > Open Ports: {ports}")

            vulns = host.get('vulns', [])
            if vulns:
                print(Fore.RED + f"    > VULNERABILITIES DETECTED: {len(vulns)}")
                for vuln in vulns[:3]:
                    print(Fore.RED + f"      - {vuln}")
            else:
                print(Fore.GREEN + "    > No CVEs explicitly listed in public index.")

            self.data["shodan_intel"] = {
                "org": host.get('org'),
                "os": host.get('os'),
                "ports": ports,
                "vulns": vulns,
                "last_update": host.get('last_update')
            }

        except shodan.APIError as e:
            print(Fore.RED + f"    > Shodan Error: {e}")
        except Exception as e:
            print(Fore.RED + f"    > Generic Error: {e}")

    def save_log(self):
        timestamp_clean = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"log_{self.target}_{timestamp_clean}.json"
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(self.data, f, indent=4, ensure_ascii=False)
            print(Fore.GREEN + f"\n[!] DATA DUMP SUCCESSFUL: {filename}")
        except IOError:
            print(Fore.RED + "\n[-] FAILED TO WRITE LOG.")

    def run(self):
        self.banner()
        self.get_ip()
        self.get_geoip()
        self.get_http_headers()
        self.get_dns_records()
        self.get_shodan_info()
        self.save_log()

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(Fore.RED + "USAGE: python main.py <domain>")
    else:
        target_domain = sys.argv[1].replace("https://", "").replace("http://", "").replace("/", "")
        bot = GhostTrace(target_domain)
        bot.run()