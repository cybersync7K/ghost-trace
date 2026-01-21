<div align="center">
<pre>
  ________  ___  ___  ________  ________  _________   
 |\   ____\|\  \|\  \|\   __  \|\   ____\|\___   ___\ 
 \ \  \___|\ \  \\\  \ \  \|\  \ \  \___|\|___ \  \_| 
  \ \  \  __\ \   __  \ \  \\\  \ \_____  \   \ \  \  
   \ \  \|\  \ \  \ \  \ \  \\\  \|____|\  \   \ \  \ 
    \ \_______\ \__\ \__\ \_______\____\_\  \   \ \__\
     \|_______|\|__|\|__|\|_______|\_________\   \|__|
                                  \|_________|        
</pre>
<p><code>>> SYSTEM_STATUS: ONLINE</code> <br> <code>>> STANDORT: UNBEKANNT [UNKNOWN]</code></p>
</div>

---

### >_ das_manifest.txt

> **"The network never forgets. Das Netzwerk vergisst nie."**

**Ghost Trace** is not just a tool; it is an observer. In a world of noise, it extracts the signal. It pierces the veil of anonymity that servers try to maintain, revealing the infrastructure hiding in plain sight.

*Wir sehen, was verborgen bleiben soll.* (We see what should remain hidden.)

This artifact automates the reconnaissance phase, aggregating disparate data points into a cohesive tactical picture. It is the first step of the **Kill Chain**.

---

### >_ werkzeuge (Capabilities)

The script executes the following protocols sequentially:

| PROTOCOL | ID | STATUS | BESCHREIBUNG (Description) |
| :--- | :--- | :--- | :--- |
| **Geo-Triangulation** | `0x01` | `ACTIVE` | Pinpoints physical coordinates. *Standortbestimmung.* |
| **Header Analysis** | `0x02` | `ACTIVE` | Server fingerprinting & leakage detection. |
| **DNS Extraction** | `0x03` | `ACTIVE` | Maps the digital perimeter. *Infrastruktur-Karte.* |
| **Shodan Uplink** | `0x04` | `DEEP` | **[CRITICAL]** Vulnerability correlation & port scanning. |

---

### >_ ausführung (Execution)

Do not run this unless you are prepared to see the truth.

```bash
# 1. Install dependencies / Abhängigkeiten installieren
pip install -r requirements.txt

# 2. Configure environment / Umgebung konfigurieren
# (Create .env file with SHODAN_API_KEY)
echo "SHODAN_API_KEY=your_key" > .env

# 3. Initiate the trace / Die Spur verfolgen
python main.py <TARGET_DOMAIN>