#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
GATEWAY//WG v4  -  il PC diventa il router della rete WireGuard

I TV hanno internet NORMALE (dal Wi-Fi del PC) e in piu' raggiungono il
server Jellyfin dentro il tunnel WireGuard.

Come funziona:
  - La condivisione connessione di Windows (ICS) da' ai TV internet e DHCP,
    usando come sorgente la connessione Internet del PC (il Wi-Fi).
  - Le porte di Jellyfin (di solito 8096 e 8920) vengono inoltrate dal PC
    verso il server nel tunnel. Sul TV si scrive l'indirizzo del PC

Due modi, si sceglie dal programma:

  MODO A  REPEATER VIA CAVO
      [Ethernet PC] --cavo--> [repeater in modalita' AP] ))) TV
      Nome e password del Wi-Fi si mettono UNA volta sulla pagina del repeater.
      Il programma rifiuta di partire se non confermi di averlo fatto.

  MODO B  HOTSPOT DEL PC  (sperimentale)
      Il PC crea un suo hotspot Wi-Fi con nome e password che scegli qui
      (password obbligatoria), a 5 GHz o 2.4 GHz con un interruttore.

Solo libreria standard di Python: non serve installare nulla.
Si avvia con doppio clic (chiede da solo i permessi di amministratore).
DISATTIVA rimette tutto come prima.

NOVITA' v4: spegnimento programmato del PC a un'ora scelta (formato 24h o 12h
con AM/PM). Usa il comando di Windows "shutdown", quindi vale anche se chiudi
il programma; se il programma e' aperto, 90 secondi prima ferma il gateway.
"""

import sys
import os
import re
import json
import ctypes
import subprocess
import threading
import queue
import shutil
import ipaddress
import datetime
import base64
import random
import time
import webbrowser
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

APP_NAME = "GATEWAY//WG"
APP_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))
CFG_PATH = os.path.join(APP_DIR, "gateway_wg_config.json")
LOG_PATH = os.path.join(APP_DIR, "gateway_wg.log")
NO_WIN = 0x08000000 if os.name == "nt" else 0
REPEATER_IP = "192.168.11.1"      # indirizzo di default scritto sul repeater
REPEATER_PC_IP = "192.168.11.2"   # IP temporaneo del PC per entrare nel repeater
FW_RULE = "GATEWAY-WG Jellyfin"   # nome della regola firewall creata dal programma

# ---------- palette cyberpunk ----------
BG = "#07070d"
PANEL = "#0f0f1a"
YELLOW = "#fcee0a"
CYAN = "#00f0ff"
MAGENTA = "#ff2a6d"
GREEN = "#39ff88"
GREY = "#5b5b73"
TEXT = "#d7d7e8"
FONT = ("Consolas", 10)
FONT_B = ("Consolas", 10, "bold")
FONT_S = ("Consolas", 9)


# =====================================================================
#  Utilita' di sistema
# =====================================================================
def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin():
    script = os.path.abspath(sys.argv[0])
    extra = " ".join('"%s"' % a for a in sys.argv[1:])
    params = ('"%s" %s' % (script, extra)).strip()
    try:
        r = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, APP_DIR, 1)
        return r > 32
    except Exception:
        return False


def run(cmd, timeout=60, enc="oem"):
    """Esegue un comando senza finestra. Ritorna (codice, output)."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL, creationflags=NO_WIN,
                           timeout=timeout)
        try:
            out = p.stdout.decode(enc, errors="replace")
        except LookupError:
            out = p.stdout.decode("cp850", errors="replace")
        return p.returncode, out.strip()
    except subprocess.TimeoutExpired:
        return 124, "Timeout comando"
    except FileNotFoundError:
        return 127, "Comando non trovato: %s" % cmd[0]
    except Exception as e:
        return 1, "Errore: %s" % e


def ps(script, timeout=120):
    """Esegue uno script PowerShell (via EncodedCommand, niente problemi di apici)."""
    wrapped = (
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
        "$ProgressPreference='SilentlyContinue';"
        "try {\n" + script + "\n} catch { Write-Output ('ERR: ' + $_.Exception.Message); exit 1 }"
    )
    enc = base64.b64encode(wrapped.encode("utf-16-le")).decode("ascii")
    return run(["powershell.exe", "-NoProfile", "-NonInteractive",
                "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
               timeout=timeout, enc="utf-8")


def q(s):
    """Quota una stringa per PowerShell."""
    return "'" + str(s).replace("'", "''") + "'"


def find_wireguard():
    cands = []
    for env in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        base = os.environ.get(env)
        if base:
            cands.append(os.path.join(base, "WireGuard", "wireguard.exe"))
    w = shutil.which("wireguard")
    if w:
        cands.append(w)
    for c in cands:
        if os.path.isfile(c):
            return c
    return None


def get_adapters():
    code, out = ps("Get-NetAdapter | Select-Object Name,InterfaceDescription,Status "
                   "| ConvertTo-Json -Compress")
    if code != 0 or not out:
        return None, out
    try:
        data = json.loads(out)
    except Exception:
        return None, out
    if isinstance(data, dict):
        data = [data]
    return data, ""


def load_cfg():
    try:
        with open(CFG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_cfg(cfg):
    try:
        with open(CFG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2, ensure_ascii=False)
    except Exception:
        pass


def scan_open_repeaters():
    """Cerca reti Wi-Fi APERTE che si chiamano 'Repeater-...' (nome di fabbrica)."""
    code, out = run(["netsh", "wlan", "show", "networks", "mode=bssid"], timeout=25)
    if code != 0:
        return None
    found = []
    cur = None
    for line in out.splitlines():
        m = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            cur = m.group(1).strip()
            continue
        if cur is not None and ":" in line:
            k, v = line.split(":", 1)
            k = k.strip().lower()
            v = v.strip().lower()
            if k in ("authentication", "autenticazione") and v in ("open", "aperta", "aperto"):
                if cur.lower().startswith("repeater") and cur not in found:
                    found.append(cur)
    return found


# =====================================================================
#  Script PowerShell
# =====================================================================
ICS_COMMON = r"""
regsvr32 /s hnetcfg.dll | Out-Null
$m = New-Object -ComObject HNetCfg.HNetShare
function Get-Cfg($name) {
    foreach ($c in $m.EnumEveryConnection) {
        $p = $m.NetConnectionProps.Invoke($c)
        if ($p.Name -eq $name) { return $m.INetSharingConfigurationForINetConnection.Invoke($c) }
    }
    throw ("Connessione non trovata: " + $name)
}
function Disable-All() {
    foreach ($c in $m.EnumEveryConnection) {
        try {
            $cfg = $m.INetSharingConfigurationForINetConnection.Invoke($c)
            if ($cfg.SharingEnabled) { $cfg.DisableSharing() }
        } catch {}
    }
}
"""


def ics_enable_script(public_name, private_name):
    return ICS_COMMON + """
Disable-All
Start-Sleep -Milliseconds 800
$pub = Get-Cfg %s
$priv = Get-Cfg %s
$pub.EnableSharing(0)
$priv.EnableSharing(1)
Write-Output 'OK'
""" % (q(public_name), q(private_name))


def ics_disable_script():
    return ICS_COMMON + """
Disable-All
Write-Output 'OK'
"""


def ics_status_script():
    return ICS_COMMON + """
foreach ($c in $m.EnumEveryConnection) {
    try {
        $p = $m.NetConnectionProps.Invoke($c)
        $cfg = $m.INetSharingConfigurationForINetConnection.Invoke($c)
        if ($cfg.SharingEnabled) { Write-Output ('SHARE|' + $p.Name + '|' + $cfg.SharingConnectionType) }
    } catch {}
}
"""


def prepare_repeater_script(adapter):
    return ICS_COMMON + """
Disable-All
$a = %s
Set-NetIPInterface -InterfaceAlias $a -Dhcp Disabled -ErrorAction SilentlyContinue
Get-NetIPAddress -InterfaceAlias $a -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -eq 'Manual' } | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
New-NetIPAddress -InterfaceAlias $a -IPAddress %s -PrefixLength 24 | Out-Null
Write-Output 'OK'
""" % (q(adapter), q(REPEATER_PC_IP))


def restore_dhcp_script(adapter):
    return """
$a = %s
Set-NetIPInterface -InterfaceAlias $a -Dhcp Enabled -ErrorAction SilentlyContinue
Get-NetIPAddress -InterfaceAlias $a -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.PrefixOrigin -eq 'Manual' } | Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
Set-DnsClientServerAddress -InterfaceAlias $a -ResetServerAddresses -ErrorAction SilentlyContinue
Write-Output 'OK'
""" % q(adapter)


HOTSPOT_PRE = r"""
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
function Await($op, $type) { $t = $asTaskGeneric.MakeGenericMethod($type); $n = $t.Invoke($null, @($op)); $n.Wait(-1) | Out-Null; $n.Result }
$asTaskAction = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncAction' })[0]
function AwaitAction($a) { $n = $asTaskAction.Invoke($null, @($a)); $n.Wait(-1) | Out-Null }
$NI = [Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]
$cp = $null
foreach ($p in $NI::GetConnectionProfiles()) {
    if ($p.IsWlanConnectionProfile -and $p.GetNetworkConnectivityLevel() -eq 'InternetAccess') { $cp = $p; break }
}
if ($null -eq $cp) { $cp = $NI::GetInternetConnectionProfile() }
if ($null -eq $cp) { throw 'Nessuna connessione Internet attiva sul PC (il Wi-Fi deve essere collegato).' }
$TM = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
$tm = $TM::CreateFromConnectionProfile($cp)
$ResT = [Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
"""


def hotspot_start_script(ssid, password, band):
    code = 2 if band == "5" else 1
    strict = "$true" if band == "5" else "$false"
    return HOTSPOT_PRE + """
if ($tm.TetheringOperationalState -eq 'On') {
    $r0 = Await ($tm.StopTetheringAsync()) $ResT
    Start-Sleep -Seconds 2
}
$cfg = $tm.GetCurrentAccessPointConfiguration()
$cfg.Ssid = %s
$cfg.Passphrase = %s
$hasBand = $null -ne ($cfg | Get-Member -Name Band -ErrorAction SilentlyContinue)
if ($hasBand) {
    $BandT = [Windows.Networking.NetworkOperators.TetheringWiFiBand,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]
    $want = [System.Enum]::ToObject($BandT, %d)
    $supported = $true
    if ($null -ne ($cfg | Get-Member -Name IsBandSupported -ErrorAction SilentlyContinue)) { $supported = $cfg.IsBandSupported($want) }
    if (-not $supported) {
        if (%s) { throw 'La scheda Wi-Fi non supporta questa banda per l''hotspot.' }
    } else {
        $cfg.Band = $want
    }
} elseif (%s) {
    throw 'Questa versione di Windows non permette di scegliere la banda dell''hotspot.'
}
AwaitAction ($tm.ConfigureAccessPointAsync($cfg))
$r = Await ($tm.StartTetheringAsync()) $ResT
if ($r.Status -ne 'Success') { throw ('Avvio hotspot fallito: ' + $r.Status + ' ' + $r.AdditionalErrorMessage) }
Write-Output 'OK'
""" % (q(ssid), q(password), code, strict, strict)

def hotspot_stop_script():
    return HOTSPOT_PRE + """
if ($tm.TetheringOperationalState -eq 'On') {
    $r = Await ($tm.StopTetheringAsync()) $ResT
}
Write-Output 'OK'
"""


# =====================================================================
#  Widget custom
# =====================================================================
class NeonButton(tk.Label):
    def __init__(self, master, text, command, color=CYAN, **kw):
        super().__init__(master, text=text, fg=color, bg=PANEL, font=FONT_B,
                         padx=14, pady=7, cursor="hand2",
                         highlightthickness=1, highlightbackground=color,
                         highlightcolor=color, **kw)
        self.color = color
        self.command = command
        self.enabled = True
        self.selected = False
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)
        self.bind("<Button-1>", self._click)

    def _enter(self, _e):
        if self.enabled:
            self.config(bg=self.color, fg=BG)

    def _leave(self, _e):
        self._paint()

    def _paint(self):
        if self.selected:
            self.config(bg=self.color, fg=BG)
        else:
            self.config(bg=PANEL, fg=self.color if self.enabled else GREY)

    def _click(self, _e):
        if self.enabled and self.command:
            self.command()

    def set_enabled(self, v):
        self.enabled = v
        self.config(highlightbackground=self.color if v else GREY,
                    cursor="hand2" if v else "arrow")
        self._paint()

    def set_selected(self, v):
        self.selected = v
        self._paint()


# =====================================================================
#  Applicazione
# =====================================================================
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME + "  //  WireGuard Gateway v4")
        self.configure(bg=BG)
        h = max(800, min(1040, self.winfo_screenheight() - 80))
        self.geometry("1240x%d" % h)
        self.minsize(1100, 780)
        self.q = queue.Queue()
        self.cfg = load_cfg()
        self.mode = self.cfg.get("mode", "A")
        self.band = self.cfg.get("band", "5")
        self.tfmt = self.cfg.get("sd_fmt", "24")
        if self.tfmt not in ("12", "24"):
            self.tfmt = "24"
        self.ampm = "AM"
        self._sd_loading = False
        self.sd_target = None
        self._sd_pre = False
        sa = self.cfg.get("shutdown_at")
        if isinstance(sa, (int, float)) and sa > time.time():
            self.sd_target = float(sa)
        else:
            self.cfg.pop("shutdown_at", None)
            self.cfg.pop("shutdown_at_text", None)
        self.busy = False
        self.active = False
        self.wg_path = None
        self.adapters = []
        self.name_map = {}
        self._led_phase = 0
        self._cursor_on = True

        self._style()
        self._build()
        self._apply_mode()
        self._apply_band()
        self._apply_tfmt()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(1000, self._tick_shutdown)
        self.after(80, self._pump)
        self.after(150, self._animate)
        self.after(400, lambda: threading.Thread(target=self._boot, daemon=True).start())

    # ---------- stile ----------
    def _style(self):
        st = ttk.Style(self)
        try:
            st.theme_use("clam")
        except Exception:
            pass
        st.configure("TCombobox", fieldbackground=PANEL, background=PANEL,
                     foreground=CYAN, arrowcolor=YELLOW, bordercolor=CYAN,
                     lightcolor=PANEL, darkcolor=PANEL, selectbackground=PANEL,
                     selectforeground=CYAN, padding=5)
        st.map("TCombobox", fieldbackground=[("readonly", PANEL), ("!disabled", PANEL)],
               foreground=[("readonly", CYAN), ("!disabled", CYAN)],
               selectbackground=[("readonly", PANEL)], selectforeground=[("readonly", CYAN)])
        self.option_add("*TCombobox*Listbox.background", PANEL)
        self.option_add("*TCombobox*Listbox.foreground", CYAN)
        self.option_add("*TCombobox*Listbox.selectBackground", YELLOW)
        self.option_add("*TCombobox*Listbox.selectForeground", BG)
        self.option_add("*TCombobox*Listbox.font", FONT)

    # ---------- interfaccia ----------
    def _entry(self, parent, var, show=None):
        e = tk.Entry(parent, textvariable=var, bg=BG, fg=CYAN, insertbackground=YELLOW,
                     relief="flat", font=FONT, highlightthickness=1,
                     highlightbackground=GREY, highlightcolor=CYAN, show=show or "")
        return e

    def _check(self, parent, text, var, wrap=700):
        return tk.Checkbutton(parent, text=text, variable=var, bg=PANEL, fg=TEXT,
                              selectcolor=BG, activebackground=PANEL,
                              activeforeground=CYAN, font=FONT_S, anchor="w",
                              highlightthickness=0, bd=0, wraplength=wrap, justify="left")

    def _build(self):
        # titolo con effetto glitch
        self.cv = tk.Canvas(self, width=860, height=84, bg=BG, highlightthickness=0)
        self.cv.pack(fill="x", padx=18, pady=(14, 0))
        self.t_mag = self.cv.create_text(22, 36, text=APP_NAME, anchor="w",
                                         fill=MAGENTA, font=("Consolas", 30, "bold"))
        self.t_cya = self.cv.create_text(22, 36, text=APP_NAME, anchor="w",
                                         fill=CYAN, font=("Consolas", 30, "bold"))
        self.t_yel = self.cv.create_text(22, 36, text=APP_NAME, anchor="w",
                                         fill=YELLOW, font=("Consolas", 30, "bold"))
        self.cv.create_text(24, 70, anchor="w", fill=GREY, font=FONT_S,
                            text="NEURAL BRIDGE  //  WIREGUARD  >>  LAN  //  v4.0")
        self.led = self.cv.create_oval(784, 20, 804, 40, fill=GREY, outline=CYAN)
        self.led_txt = self.cv.create_text(794, 56, text="OFFLINE", fill=GREY, font=FONT_S)
        self.cv.create_line(18, 82, 806, 82, fill=YELLOW, width=2)

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=18, pady=(4, 0))

        # --- selettore modalita' ---
        tk.Label(body, text="[00]  MODALITA'", bg=BG, fg=YELLOW, font=FONT_B).pack(anchor="w")
        mrow = tk.Frame(body, bg=BG)
        mrow.pack(fill="x", pady=(2, 8))
        self.b_mode_a = NeonButton(mrow, "A · REPEATER VIA CAVO", lambda: self._set_mode("A"), color=CYAN)
        self.b_mode_a.pack(side="left")
        self.b_mode_b = NeonButton(mrow, "B · HOTSPOT DEL PC (sperimentale)",
                                   lambda: self._set_mode("B"), color=MAGENTA)
        self.b_mode_b.pack(side="left", padx=8)

        # --- sezione 01: sorgente (tunnel) ---
        p1 = self._panel(body, "[01]  SORGENTE  //  TUNNEL WIREGUARD")
        tk.Label(p1, text="Adattatore del tunnel (nome del tunnel WireGuard)",
                 bg=PANEL, fg=TEXT, font=FONT_S).pack(anchor="w")
        self.cb_tun = ttk.Combobox(p1, font=FONT)
        self.cb_tun.pack(fill="x", pady=(2, 6))
        tk.Label(p1, text="File .conf (facoltativo, per avviare il tunnel da qui)",
                 bg=PANEL, fg=TEXT, font=FONT_S).pack(anchor="w")
        row2 = tk.Frame(p1, bg=PANEL)
        row2.pack(fill="x", pady=(2, 6))
        self.var_conf = tk.StringVar(value=self.cfg.get("conf", ""))
        self._entry(row2, self.var_conf).pack(side="left", fill="x", expand=True, ipady=3)
        NeonButton(row2, "SFOGLIA", self._browse, color=YELLOW).pack(side="left", padx=(8, 0))
        row3 = tk.Frame(p1, bg=PANEL)
        row3.pack(fill="x")
        row3.columnconfigure(0, weight=1, uniform="j")
        row3.columnconfigure(1, weight=1, uniform="j")
        tk.Label(row3, text="IP del server Jellyfin (dentro il tunnel)",
                 bg=PANEL, fg=TEXT, font=FONT_S).grid(row=0, column=0, sticky="w")
        tk.Label(row3, text="Porte Jellyfin (separate da virgola)",
                 bg=PANEL, fg=TEXT, font=FONT_S).grid(row=0, column=1, sticky="w", padx=(8, 0))
        self.var_ip = tk.StringVar(value=self.cfg.get("test_ip", ""))
        self._entry(row3, self.var_ip).grid(row=1, column=0, sticky="ew", ipady=3)
        self.var_ports = tk.StringVar(value=self.cfg.get("ports", "8096,8920"))
        self._entry(row3, self.var_ports).grid(row=1, column=1, sticky="ew", ipady=3, padx=(8, 0))
        tk.Label(p1, text="Connessione Internet da dare ai TV (di solito il Wi-Fi del PC)",
                 bg=PANEL, fg=TEXT, font=FONT_S).pack(anchor="w", pady=(6, 0))
        self.cb_net = ttk.Combobox(p1, font=FONT, state="readonly")
        self.cb_net.pack(fill="x", pady=(2, 0))

        # --- sezione 02: uscita (dipende dal modo) ---
        self.holder = tk.Frame(body, bg=BG)
        self.holder.pack(fill="x")

        pa = self._panel(self.holder, "[02-A]  USCITA  //  CAVO VERSO IL REPEATER")
        self.pan_a = pa.master
        tk.Label(pa, text="Adattatore Ethernet collegato al repeater",
                 bg=PANEL, fg=TEXT, font=FONT_S).pack(anchor="w")
        self.cb_out = ttk.Combobox(pa, font=FONT, state="readonly")
        self.cb_out.pack(fill="x", pady=(2, 6))
        rr = tk.Frame(pa, bg=PANEL)
        rr.pack(fill="x", pady=(0, 6))
        NeonButton(rr, "PREPARA REPEATER (apre la sua pagina)", self.on_prepare_repeater,
                   color=YELLOW).pack(side="left")
        self.var_confirm = tk.BooleanVar(value=False)
        self._check(pa, "Ho impostato nome e PASSWORD del Wi-Fi sul repeater "
                        "(obbligatorio: senza non parto)", self.var_confirm).pack(anchor="w")

        pb = self._panel(self.holder, "[02-B]  USCITA  //  HOTSPOT WI-FI DEL PC")
        self.pan_b = pb.master
        tk.Label(pb, text="Nome della rete Wi-Fi (SSID)", bg=PANEL, fg=TEXT,
                 font=FONT_S).pack(anchor="w")
        self.var_ssid = tk.StringVar(value=self.cfg.get("ssid", "GATEWAY-WG"))
        self._entry(pb, self.var_ssid).pack(fill="x", pady=(2, 6), ipady=3)
        tk.Label(pb, text="Password (obbligatoria, da 8 a 63 caratteri)", bg=PANEL,
                 fg=TEXT, font=FONT_S).pack(anchor="w")
        self.var_pw = tk.StringVar(value=self.cfg.get("hotspot_pw", ""))
        self.ent_pw = self._entry(pb, self.var_pw, show="●")
        self.ent_pw.pack(fill="x", pady=(2, 4), ipady=3)
        self.var_show = tk.BooleanVar(value=False)
        chk = self._check(pb, "Mostra password", self.var_show)
        chk.config(command=lambda: self.ent_pw.config(show="" if self.var_show.get() else "●"))
        chk.pack(anchor="w")
        brow = tk.Frame(pb, bg=PANEL)
        brow.pack(fill="x", pady=(4, 0))
        tk.Label(brow, text="Banda", bg=PANEL, fg=TEXT, font=FONT_S).pack(side="left", padx=(0, 8))
        self.b_band5 = NeonButton(brow, "5 GHz", lambda: self._set_band("5"), color=CYAN)
        self.b_band5.pack(side="left")
        self.b_band24 = NeonButton(brow, "2.4 GHz", lambda: self._set_band("2.4"), color=CYAN)
        self.b_band24.pack(side="left", padx=8)

        # --- pulsanti ---
        bar = tk.Frame(body, bg=BG)
        bar.pack(fill="x", pady=6)
        self.b_on = NeonButton(bar, "▶ ATTIVA GATEWAY", self.on_enable, color=GREEN)
        self.b_on.pack(side="left")
        self.b_off = NeonButton(bar, "■ DISATTIVA", self.on_disable, color=MAGENTA)
        self.b_off.pack(side="left", padx=8)
        self.b_test = NeonButton(bar, "TEST LINK", self.on_test, color=CYAN)
        self.b_test.pack(side="left")
        NeonButton(bar, "AGGIORNA", self.on_refresh, color=YELLOW).pack(side="right")
        NeonButton(bar, "GUIDA", self.show_guide, color=YELLOW).pack(side="right", padx=8)

        # --- riga in basso: spegnimento a sinistra, console nello spazio vuoto a destra ---
        lower = tk.Frame(body, bg=BG)
        lower.pack(fill="both", expand=True)
        left_col = tk.Frame(lower, bg=BG)
        left_col.pack(side="left", fill="y", padx=(0, 10))
        right_col = tk.Frame(lower, bg=BG)
        right_col.pack(side="left", fill="both", expand=True)
        p4 = self._panel(left_col, "[03]  SPEGNIMENTO  //  PROGRAMMA L'ORARIO DEL PC")
        h24 = self._clamp(self.cfg.get("sd_h24", 23), 0, 23, 23)
        mm0 = self._clamp(self.cfg.get("sd_min", 30), 0, 59, 30)
        if self.tfmt == "12":
            self.ampm = "AM" if h24 < 12 else "PM"
            hh0 = h24 % 12 or 12
        else:
            hh0 = h24
        self.var_hh = tk.StringVar(value="%02d" % hh0)
        self.var_mm = tk.StringVar(value="%02d" % mm0)
        trow = tk.Frame(p4, bg=PANEL)
        trow.pack(fill="x")
        tk.Label(trow, text="Spegni alle", bg=PANEL, fg=TEXT, font=FONT_S).pack(side="left", padx=(0, 8))
        self.sp_h = self._spin(trow, self.var_hh, 0, 23)
        self.sp_h.pack(side="left")
        tk.Label(trow, text=":", bg=PANEL, fg=YELLOW, font=("Consolas", 16, "bold")).pack(side="left", padx=4)
        self.sp_m = self._spin(trow, self.var_mm, 0, 59)
        self.sp_m.pack(side="left")
        self.b_f24 = NeonButton(trow, "24h", lambda: self._set_tfmt("24"), color=CYAN)
        self.b_f24.pack(side="left", padx=(14, 0))
        self.b_f12 = NeonButton(trow, "12h", lambda: self._set_tfmt("12"), color=CYAN)
        self.b_f12.pack(side="left", padx=6)
        self.ampm_frame = tk.Frame(trow, bg=PANEL)
        self.b_am = NeonButton(self.ampm_frame, "AM", lambda: self._set_ampm("AM"), color=YELLOW)
        self.b_am.pack(side="left")
        self.b_pm = NeonButton(self.ampm_frame, "PM", lambda: self._set_ampm("PM"), color=YELLOW)
        self.b_pm.pack(side="left", padx=6)
        self.var_sd_stop = tk.BooleanVar(value=bool(self.cfg.get("sd_stop", True)))
        self._check(p4, "Prima dello spegnimento ferma il gateway e rimetti tutto a posto "
                        "(serve il programma aperto)", self.var_sd_stop).pack(anchor="w", pady=(6, 0))
        self.var_sd_force = tk.BooleanVar(value=bool(self.cfg.get("sd_force", False)))
        self._check(p4, "Forza la chiusura dei programmi aperti (puo' far perdere lavoro non "
                        "salvato)", self.var_sd_force).pack(anchor="w")
        srow = tk.Frame(p4, bg=PANEL)
        srow.pack(fill="x", pady=(6, 0))
        NeonButton(srow, "⏻ PROGRAMMA SPEGNIMENTO", self.on_sd_schedule, color=GREEN).pack(side="left")
        NeonButton(srow, "ANNULLA", self.on_sd_cancel, color=MAGENTA).pack(side="left", padx=8)
        self.sd_label = tk.Label(srow, text="", bg=PANEL, fg=GREY, font=FONT_S, anchor="w")
        self.sd_label.pack(side="left", padx=8)
        # l'orario e le opzioni vengono appuntati nel json appena li cambi
        for v in (self.var_hh, self.var_mm, self.var_sd_stop, self.var_sd_force):
            v.trace_add("write", self._sd_save)

        # --- console ---
        p3 = self._panel(right_col, "[04]  CONSOLE  //  LOG DI SISTEMA", expand=True)
        wrap = tk.Frame(p3, bg=BG)
        wrap.pack(fill="both", expand=True)
        self.txt = tk.Text(wrap, bg=BG, fg=TEXT, font=FONT_S, relief="flat", height=9, width=10,
                           wrap="word", state="disabled", highlightthickness=0,
                           insertbackground=YELLOW)
        sb = tk.Scrollbar(wrap, command=self.txt.yview, bg=PANEL, troughcolor=BG,
                          activebackground=CYAN, relief="flat", bd=0)
        self.txt.config(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self.txt.pack(side="left", fill="both", expand=True)
        for tag, col in (("ok", GREEN), ("err", MAGENTA), ("warn", YELLOW),
                         ("info", CYAN), ("dim", GREY)):
            self.txt.tag_config(tag, foreground=col)

        self.footer = tk.Label(self, text="", bg=BG, fg=GREY, font=FONT_S, anchor="w")
        self.footer.pack(fill="x", padx=20, pady=(0, 4))

    def _panel(self, parent, title, expand=False):
        outer = tk.Frame(parent, bg=BG)
        outer.pack(fill="both" if expand else "x", expand=expand, pady=(0, 5))
        tk.Label(outer, text=title, bg=BG, fg=YELLOW, font=FONT_B).pack(anchor="w")
        inner = tk.Frame(outer, bg=PANEL, highlightthickness=1,
                         highlightbackground=CYAN, padx=12, pady=6)
        inner.pack(fill="both" if expand else "x", expand=expand)
        return inner

    # ---------- modalita' ----------
    def _set_mode(self, m):
        if self.busy or m == self.mode:
            return
        self.mode = m
        self.cfg["mode"] = m
        save_cfg(self.cfg)
        self._apply_mode()
        self.log("Modalita' %s selezionata." % m, "dim")

    def _apply_mode(self):
        self.b_mode_a.set_selected(self.mode == "A")
        self.b_mode_b.set_selected(self.mode == "B")
        self.pan_a.pack_forget()
        self.pan_b.pack_forget()
        if self.mode == "A":
            self.pan_a.pack(fill="x", pady=(0, 8))
        else:
            self.pan_b.pack(fill="x", pady=(0, 8))

    def _set_band(self, b):
        if self.busy:
            return
        self.band = b
        self._apply_band()

    def _apply_band(self):
        self.b_band5.set_selected(self.band == "5")
        self.b_band24.set_selected(self.band != "5")

    # ---------- spegnimento programmato ----------
    @staticmethod
    def _clamp(v, lo, hi, default):
        try:
            v = int(v)
        except (TypeError, ValueError):
            return default
        return v if lo <= v <= hi else default

    def _spin(self, parent, var, lo, hi):
        return tk.Spinbox(parent, textvariable=var, from_=lo, to=hi, width=3, wrap=True,
                          format="%02.0f", font=("Consolas", 16, "bold"), bg=BG, fg=CYAN,
                          insertbackground=YELLOW, buttonbackground=PANEL, relief="flat",
                          justify="center", highlightthickness=1,
                          highlightbackground=GREY, highlightcolor=CYAN)

    def _sd_save(self, *_):
        """Appunta nel json l'orario scelto e le opzioni, appena cambiano."""
        if self._sd_loading:
            return
        try:
            hh = int(self.var_hh.get())
            mm = int(self.var_mm.get())
        except ValueError:
            return
        if self.tfmt == "24":
            if not 0 <= hh <= 23:
                return
            h24 = hh
        else:
            if not 1 <= hh <= 12:
                return
            h24 = hh % 12 + (12 if self.ampm == "PM" else 0)
        if not 0 <= mm <= 59:
            return
        self.cfg.update({"sd_fmt": self.tfmt, "sd_h24": h24, "sd_min": mm,
                         "sd_time": "%02d:%02d" % (h24, mm),
                         "sd_stop": bool(self.var_sd_stop.get()),
                         "sd_force": bool(self.var_sd_force.get())})
        save_cfg(self.cfg)

    def _apply_tfmt(self):
        self.b_f24.set_selected(self.tfmt == "24")
        self.b_f12.set_selected(self.tfmt == "12")
        if self.tfmt == "12":
            self.sp_h.config(from_=1, to=12)
            self.ampm_frame.pack(side="left", padx=(14, 0))
            self.b_am.set_selected(self.ampm == "AM")
            self.b_pm.set_selected(self.ampm == "PM")
        else:
            self.sp_h.config(from_=0, to=23)
            self.ampm_frame.pack_forget()

    def _set_tfmt(self, f):
        if f == self.tfmt:
            return
        self._sd_loading = True
        try:
            hh = int(self.var_hh.get())
        except ValueError:
            hh = 0
        if f == "12":
            if not 0 <= hh <= 23:
                hh = 0
            self.ampm = "AM" if hh < 12 else "PM"
            self.var_hh.set("%02d" % (hh % 12 or 12))
        else:
            if not 1 <= hh <= 12:
                hh = 12
            self.var_hh.set("%02d" % (hh % 12 + (12 if self.ampm == "PM" else 0)))
        self.tfmt = f
        self._apply_tfmt()
        self._sd_loading = False
        self._sd_save()

    def _set_ampm(self, v):
        self.ampm = v
        self._apply_tfmt()
        self._sd_save()

    def _fmt_clock(self, dt):
        if self.tfmt == "12":
            return "%d:%02d %s" % (dt.hour % 12 or 12, dt.minute, "AM" if dt.hour < 12 else "PM")
        return "%02d:%02d" % (dt.hour, dt.minute)

    def _sd_clear(self):
        self.sd_target = None
        self._sd_pre = False
        self.cfg.pop("shutdown_at", None)
        self.cfg.pop("shutdown_at_text", None)
        save_cfg(self.cfg)

    def on_sd_schedule(self):
        try:
            hh = int(self.var_hh.get())
            mm = int(self.var_mm.get())
        except ValueError:
            messagebox.showwarning(APP_NAME, "Scrivi ore e minuti come numeri.")
            return
        if self.tfmt == "24":
            if not 0 <= hh <= 23:
                messagebox.showwarning(APP_NAME, "In formato 24h le ore vanno da 0 a 23.")
                return
            h24 = hh
        else:
            if not 1 <= hh <= 12:
                messagebox.showwarning(APP_NAME, "In formato 12h le ore vanno da 1 a 12.")
                return
            h24 = hh % 12 + (12 if self.ampm == "PM" else 0)
        if not 0 <= mm <= 59:
            messagebox.showwarning(APP_NAME, "I minuti vanno da 0 a 59.")
            return
        now = datetime.datetime.now()
        target = now.replace(hour=h24, minute=mm, second=0, microsecond=0)
        if target <= now + datetime.timedelta(seconds=30):
            target += datetime.timedelta(days=1)
        secs = int((target - now).total_seconds())
        run(["shutdown", "/a"], timeout=15)  # annulla un eventuale spegnimento precedente
        cmd = ["shutdown", "/s", "/t", str(secs), "/c", "GATEWAY//WG: spegnimento programmato"]
        if self.var_sd_force.get():
            cmd.append("/f")
        code, o = run(cmd, timeout=15)
        if code != 0:
            self.log("Programmazione fallita: %s" % o, "err")
            return
        self.sd_target = target.timestamp()
        self._sd_pre = False
        self.cfg.update({"shutdown_at": self.sd_target,
                         "shutdown_at_text": target.strftime("%Y-%m-%d %H:%M"),
                         "sd_fmt": self.tfmt, "sd_h24": h24, "sd_min": mm,
                         "sd_time": "%02d:%02d" % (h24, mm),
                         "sd_stop": bool(self.var_sd_stop.get()),
                         "sd_force": bool(self.var_sd_force.get())})
        save_cfg(self.cfg)
        when = "domani" if target.date() != now.date() else "oggi"
        hrs, rem = divmod(secs, 3600)
        self.log("Spegnimento programmato %s alle %s (tra %d h %d min)."
                 % (when, self._fmt_clock(target), hrs, rem // 60), "ok")
        if self.var_sd_stop.get():
            self.log("Tieni il programma aperto: 90 secondi prima fermo il gateway.", "dim")

    def on_sd_cancel(self):
        code, o = run(["shutdown", "/a"], timeout=15)
        had = self.sd_target is not None
        self._sd_clear()
        if code == 0:
            self.log("Spegnimento annullato.", "ok")
        elif had:
            self.log("Programmazione cancellata (Windows non aveva piu' uno spegnimento in corso).", "warn")
        else:
            self.log("Nessuno spegnimento programmato.", "dim")

    def _tick_shutdown(self):
        try:
            t = self.sd_target
            if not t:
                self.sd_label.config(text="Nessuno spegnimento programmato.", fg=GREY)
            else:
                rem = int(t - time.time())
                if rem > 0:
                    dt = datetime.datetime.fromtimestamp(t)
                    h, r = divmod(rem, 3600)
                    m, s = divmod(r, 60)
                    self.sd_label.config(
                        text="Spegnimento alle %s  ·  mancano %02d:%02d:%02d" % (self._fmt_clock(dt), h, m, s),
                        fg=MAGENTA if rem <= 90 else YELLOW)
                    if rem <= 90 and not self._sd_pre and not self.busy:
                        self._sd_pre = True
                        if self.var_sd_stop.get() and self.active:
                            self.log("Spegnimento fra meno di 90 secondi: fermo il gateway ...", "warn")
                            self._set_busy(True)
                            threading.Thread(target=self._disable, daemon=True).start()
                else:
                    self.sd_label.config(text="SPEGNIMENTO IN CORSO ...", fg=MAGENTA)
                    if rem < -300:
                        self._sd_clear()
        except Exception:
            pass
        self.after(1000, self._tick_shutdown)

    def _on_close(self):
        if (self.sd_target and self.sd_target > time.time() and self.active
                and self.var_sd_stop.get()):
            if not messagebox.askyesno(
                    APP_NAME, "C'e' uno spegnimento programmato e il gateway e' attivo.\n\n"
                              "Se chiudi il programma, prima dello spegnimento il gateway NON "
                              "verra' fermato (inoltro porte e condivisione restano attivi al "
                              "prossimo avvio: apri il programma e premi DISATTIVA).\n\n"
                              "Chiudere comunque?"):
                return
        self.destroy()

    # ---------- coda messaggi / log ----------
    def log(self, text, tag="info"):
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write("%s  %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), text))
        except Exception:
            pass
        self.q.put(("log", text, tag))

    def call_ui(self, fn):
        self.q.put(("call", fn))

    def _pump(self):
        try:
            while True:
                item = self.q.get_nowait()
                if item[0] == "log":
                    self.txt.config(state="normal")
                    self.txt.insert("end", "> " + item[1] + "\n", item[2])
                    self.txt.see("end")
                    self.txt.config(state="disabled")
                elif item[0] == "call":
                    try:
                        item[1]()
                    except Exception as e:
                        self.txt.config(state="normal")
                        self.txt.insert("end", "> errore UI: %s\n" % e, "err")
                        self.txt.config(state="disabled")
        except queue.Empty:
            pass
        self.after(80, self._pump)

    # ---------- animazioni ----------
    def _animate(self):
        if random.random() < 0.12:
            dx = random.choice((-4, -3, 3, 4))
            self.cv.coords(self.t_mag, 22 + dx, 36 + random.choice((-1, 0, 1)))
            self.cv.coords(self.t_cya, 22 - dx, 36)
        else:
            self.cv.coords(self.t_mag, 24, 37)
            self.cv.coords(self.t_cya, 20, 35)
        self._led_phase = (self._led_phase + 1) % 8
        if self.active:
            self.cv.itemconfig(self.led, fill=GREEN if self._led_phase < 5 else "#1b7a45")
            self.cv.itemconfig(self.led_txt, text="ONLINE", fill=GREEN)
        else:
            self.cv.itemconfig(self.led, fill=GREY)
            self.cv.itemconfig(self.led_txt, text="OFFLINE", fill=GREY)
        if self._led_phase % 4 == 0:
            self._cursor_on = not self._cursor_on
        self.footer.config(text="root@gateway:~$ " + ("█" if self._cursor_on else " "))
        self.after(120, self._animate)

    # ---------- avvio / controlli ----------
    def _boot(self):
        self.log("BOOT SEQUENCE ...", "dim")
        self.log("Permessi amministratore: OK" if is_admin() else "Permessi amministratore: MANCANTI",
                 "ok" if is_admin() else "err")
        code, out = ps("$PSVersionTable.PSVersion.ToString()")
        if code == 0:
            self.log("PowerShell %s: OK" % out.strip(), "ok")
        else:
            self.log("PowerShell non disponibile: %s" % out, "err")
        self.wg_path = find_wireguard()
        if self.wg_path:
            self.log("WireGuard trovato: %s" % self.wg_path, "ok")
        else:
            self.log("WireGuard NON trovato.", "warn")
            self.call_ui(self._ask_install_wg)
        self._load_adapters()
        self._check_status()

    def _ask_install_wg(self):
        if messagebox.askyesno(APP_NAME, "WireGuard non e' installato.\n\n"
                               "Vuoi che lo installi io (tramite winget)?"):
            threading.Thread(target=self._install_wg, daemon=True).start()

    def _install_wg(self):
        self.log("Installo WireGuard con winget (puo' richiedere un minuto)...", "warn")
        code, out = run(["winget", "install", "-e", "--id", "WireGuard.WireGuard", "--silent",
                         "--accept-package-agreements", "--accept-source-agreements"],
                        timeout=900)
        self.wg_path = find_wireguard()
        if self.wg_path:
            self.log("WireGuard installato: OK", "ok")
        else:
            self.log("Installazione automatica non riuscita (%s). Apro la pagina di download." % out[-200:], "err")
            webbrowser.open("https://www.wireguard.com/install/")

    def _load_adapters(self):
        data, err = get_adapters()
        if data is None:
            self.log("Impossibile leggere gli adattatori: %s" % err, "err")
            return
        self.adapters = data
        self.call_ui(self._fill_combos)

    def _fill_combos(self):
        names_out = []
        names_tun = []
        self.name_map = {}
        for a in self.adapters:
            nm = a.get("Name", "")
            disp = "%s   [%s]  %s" % (nm, a.get("Status", "?"), a.get("InterfaceDescription", ""))
            self.name_map[disp] = nm
            names_out.append(disp)
            names_tun.append(nm)
        self.cb_out["values"] = names_out
        self.cb_tun["values"] = names_tun
        self.cb_net["values"] = names_out

        saved_tun = self.cfg.get("tunnel", "")
        if not self.cb_tun.get():
            if saved_tun:
                self.cb_tun.set(saved_tun)
            else:
                for a in self.adapters:
                    if "wireguard" in (a.get("InterfaceDescription", "") + a.get("Name", "")).lower():
                        self.cb_tun.set(a.get("Name", ""))
                        break
        saved_out = self.cfg.get("out", "")
        chosen = None
        for disp, nm in self.name_map.items():
            if saved_out and nm == saved_out:
                chosen = disp
                break
        if not chosen:
            for disp, nm in self.name_map.items():
                desc = disp.lower()
                if "realtek" in desc or "gbe" in desc or "ethernet" in nm.lower():
                    if "virtualbox" not in desc and "wan miniport" not in desc:
                        chosen = disp
                        break
        if chosen:
            self.cb_out.set(chosen)

        # connessione Internet: quella salvata, altrimenti il Wi-Fi collegato
        saved_net = self.cfg.get("net", "")
        net = next((d for d, nm in self.name_map.items() if saved_net and nm == saved_net), None)
        if not net:
            for a in self.adapters:
                nm = a.get("Name", "")
                desc = (nm + " " + a.get("InterfaceDescription", "")).lower()
                if (str(a.get("Status")) == "Up" and "virtual" not in desc
                        and any(k in desc for k in ("wi-fi", "wifi", "wlan", "wireless"))):
                    net = next(d for d, n in self.name_map.items() if n == nm)
                    break
        if net:
            self.cb_net.set(net)
        self.log("Trovati %d adattatori di rete." % len(self.adapters), "info")

    def _check_status(self):
        code, out = ps(ics_status_script())
        shares = [l for l in out.splitlines() if l.startswith("SHARE|")]
        self.active = bool(shares) and code == 0
        if self.active:
            self.log("Condivisione gia' attiva: " + ", ".join(
                "%s (%s)" % (s.split("|")[1], "pubblica" if s.split("|")[2] == "0" else "privata")
                for s in shares), "ok")

    # ---------- azioni UI ----------
    def _browse(self):
        p = filedialog.askopenfilename(title="Scegli il file .conf di WireGuard",
                                       filetypes=[("WireGuard conf", "*.conf"), ("Tutti", "*.*")])
        if p:
            self.var_conf.set(p)
            stem = os.path.splitext(os.path.basename(p))[0]
            self.cb_tun.set(stem)

    def on_refresh(self):
        threading.Thread(target=lambda: (self._load_adapters(), self._check_status()),
                         daemon=True).start()

    def _set_busy(self, v):
        self.busy = v
        for b in (self.b_on, self.b_off, self.b_test):
            b.set_enabled(not v)

    def _out_name(self):
        return self.name_map.get(self.cb_out.get(), "")

    def on_prepare_repeater(self):
        if self.busy:
            return
        out = self._out_name()
        if not out:
            messagebox.showwarning(APP_NAME, "Scegli prima l'adattatore Ethernet collegato al repeater.")
            return
        self._set_busy(True)
        threading.Thread(target=self._prepare_repeater, args=(out,), daemon=True).start()

    def _prepare_repeater(self, out):
        try:
            self.log("Preparo il PC per entrare nel repeater (IP %s su %s) ..." % (REPEATER_PC_IP, out), "info")
            self._teardown_proxy()
            save_cfg(self.cfg)
            code, o = ps(prepare_repeater_script(out))
            if code != 0 or "OK" not in o:
                self.log("Preparazione fallita: %s" % o, "err")
                return
            self.cfg["out_modified"] = out
            save_cfg(self.cfg)
            self.active = False
            time.sleep(3)
            self.log("Apro http://%s nel browser. Imposta li' nome e password del Wi-Fi "
                     "e la modalita' access point (vedi GUIDA)." % REPEATER_IP, "ok")
            webbrowser.open("http://%s" % REPEATER_IP)
        except Exception as e:
            self.log("Errore imprevisto: %s" % e, "err")
        finally:
            self.call_ui(lambda: self._set_busy(False))

    def on_enable(self):
        if self.busy:
            return
        tun = self.cb_tun.get().strip()
        conf = self.var_conf.get().strip()
        net = self.name_map.get(self.cb_net.get(), "")
        if not tun:
            messagebox.showwarning(APP_NAME, "Indica il nome del tunnel WireGuard.")
            return
        if not net:
            messagebox.showwarning(APP_NAME, "Scegli la connessione Internet da dare ai TV "
                                             "(di solito il Wi-Fi del PC).")
            return
        if net == tun:
            messagebox.showwarning(APP_NAME, "Il tunnel e la connessione Internet non possono "
                                             "essere lo stesso adattatore.")
            return
        srv = self.var_ip.get().strip()
        try:
            ipaddress.IPv4Address(srv)
        except Exception:
            messagebox.showwarning(APP_NAME, "Scrivi l'IP del server Jellyfin (per esempio "
                                             "10.0.0.10) nel campo [01].")
            return
        ports = []
        for part in self.var_ports.get().replace(" ", "").split(","):
            if not part:
                continue
            if not part.isdigit() or not (1 <= int(part) <= 65535):
                messagebox.showwarning(APP_NAME, "Le porte devono essere numeri da 1 a 65535, "
                                                 "separati da virgola (es. 8096,8920).")
                return
            if int(part) not in ports:
                ports.append(int(part))
        if not ports:
            messagebox.showwarning(APP_NAME, "Indica almeno una porta Jellyfin (di solito 8096).")
            return
        opts = {"mode": self.mode, "tun": tun, "conf": conf, "net": net, "srv": srv, "ports": ports}
        if self.mode == "A":
            out = self._out_name()
            if not out:
                messagebox.showwarning(APP_NAME, "Scegli l'adattatore Ethernet collegato al repeater.")
                return
            if out in (tun, net):
                messagebox.showwarning(APP_NAME, "L'uscita deve essere diversa da tunnel e connessione Internet.")
                return
            if not self.var_confirm.get():
                messagebox.showwarning(
                    APP_NAME, "Prima metti nome e PASSWORD al Wi-Fi del repeater "
                              "(pulsante PREPARA REPEATER), poi spunta la conferma.\n\n"
                              "Una rete senza password darebbe a chiunque accesso al tuo tunnel.")
                return
            opts["out"] = out
        else:
            ssid = self.var_ssid.get().strip()
            pw = self.var_pw.get()
            if not ssid or len(ssid.encode("utf-8")) > 32:
                messagebox.showwarning(APP_NAME, "Il nome della rete deve essere di 1-32 caratteri.")
                return
            if len(pw) < 8 or len(pw) > 63:
                messagebox.showwarning(APP_NAME, "La password e' obbligatoria: da 8 a 63 caratteri.")
                return
            opts["ssid"] = ssid
            opts["pw"] = pw
            opts["band"] = self.band
        self.cfg.update({"tunnel": tun, "conf": conf, "test_ip": srv, "net": net,
                         "ports": ",".join(str(p) for p in ports), "mode": self.mode})
        if self.mode == "A":
            self.cfg["out"] = opts["out"]
        else:
            self.cfg["ssid"] = opts["ssid"]
            self.cfg["hotspot_pw"] = opts["pw"]
            self.cfg["band"] = self.band
        save_cfg(self.cfg)
        self._set_busy(True)
        threading.Thread(target=self._enable, args=(opts,), daemon=True).start()

    def on_disable(self):
        if self.busy:
            return
        self._set_busy(True)
        threading.Thread(target=self._disable, daemon=True).start()

    def on_test(self):
        if self.busy:
            return
        ip = self.var_ip.get().strip()
        if not ip:
            messagebox.showinfo(APP_NAME, "Scrivi l'IP del server Jellyfin nel campo [01].")
            return
        self.cfg["test_ip"] = ip
        save_cfg(self.cfg)
        self._set_busy(True)
        threading.Thread(target=self._test, args=(ip,), daemon=True).start()

    # ---------- logica ----------
    def _find_adapter(self, name):
        data, _ = get_adapters()
        if not data:
            return None
        for a in data:
            if a.get("Name") == name:
                return a
        return None

    def _ensure_tunnel(self, tun, conf):
        """Ritorna il nome del tunnel attivo, oppure None."""
        a = self._find_adapter(tun)
        if a and str(a.get("Status")) == "Up":
            self.log("Tunnel '%s' gia' attivo: OK" % tun, "ok")
            return tun
        if conf and os.path.isfile(conf):
            if not self.wg_path:
                self.wg_path = find_wireguard()
            if not self.wg_path:
                self.log("WireGuard non installato: impossibile avviare il tunnel.", "err")
                return None
            stem = os.path.splitext(os.path.basename(conf))[0]
            self.log("Avvio il tunnel '%s' ..." % stem, "info")
            code, o = run([self.wg_path, "/installtunnelservice", conf], timeout=60)
            if code != 0:
                self.log("Avvio tunnel fallito: %s" % o, "err")
                return None
            self.cfg["tunnel_by_us"] = stem
            save_cfg(self.cfg)
            for _ in range(25):
                time.sleep(1)
                a = self._find_adapter(stem)
                if a and str(a.get("Status")) == "Up":
                    if stem != tun:
                        self.call_ui(lambda s=stem: self.cb_tun.set(s))
                    self.log("Tunnel attivo: OK", "ok")
                    return stem
            self.log("Il tunnel non risulta attivo dopo 25 secondi.", "err")
            return None
        self.log("Il tunnel '%s' non e' attivo. Attivalo dalla app WireGuard "
                 "oppure scegli il file .conf e riprova." % tun, "err")
        return None

    def _find_hotspot_adapter(self):
        data, _ = get_adapters()
        if not data:
            return None
        cands = []
        for a in data:
            desc = str(a.get("InterfaceDescription", "")).lower()
            if "wi-fi direct virtual" in desc and str(a.get("Status")) == "Up":
                cands.append(a.get("Name"))
        if not cands:
            for a in data:
                if "*" in str(a.get("Name", "")) and str(a.get("Status")) == "Up":
                    cands.append(a.get("Name"))
        return sorted(cands)[-1] if cands else None

    def _tunnel_has_default_route(self, tun):
        script = ("$n = 0; foreach ($d in '0.0.0.0/0','0.0.0.0/1','128.0.0.0/1') { "
                  "$n += @(Get-NetRoute -InterfaceAlias %s -DestinationPrefix $d "
                  "-ErrorAction SilentlyContinue).Count }; Write-Output $n" % q(tun))
        code, o = ps(script)
        try:
            return int(o.strip().splitlines()[-1]) > 0
        except Exception:
            return False

    def _private_ip(self, priv):
        """IP del PC sulla rete dei TV. Aspetta quello della condivisione (192.168.137.x)."""
        script = ("(Get-NetIPAddress -InterfaceAlias %s -AddressFamily IPv4 "
                  "-ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' "
                  "-and $_.IPAddress -ne %s }).IPAddress" % (q(priv), q(REPEATER_PC_IP)))
        other = None
        for _ in range(15):
            code, o = ps(script)
            if code == 0:
                for line in o.splitlines():
                    ip = line.strip()
                    if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip):
                        if ip.startswith("192.168.137."):
                            return ip
                        other = ip
            time.sleep(1)
        return other

    def _setup_proxy(self, listen_ip, ports, target):
        """Inoltra le porte di Jellyfin dal PC verso il server dentro il tunnel."""
        ps("Set-Service iphlpsvc -StartupType Automatic -ErrorAction SilentlyContinue; "
           "Start-Service iphlpsvc -ErrorAction SilentlyContinue; Write-Output 'OK'")
        self._teardown_proxy()
        done = []
        for p in ports:
            run(["netsh", "interface", "portproxy", "delete", "v4tov4",
                 "listenaddress=" + listen_ip, "listenport=%d" % p])
            code, o = run(["netsh", "interface", "portproxy", "add", "v4tov4",
                           "listenaddress=" + listen_ip, "listenport=%d" % p,
                           "connectaddress=" + target, "connectport=%d" % p])
            if code == 0:
                done.append(p)
            else:
                self.log("Inoltro porta %d fallito: %s" % (p, o), "err")
        if not done:
            return False
        self.cfg["proxy"] = {"addr": listen_ip, "ports": done}
        save_cfg(self.cfg)
        plist = ",".join(str(p) for p in done)
        code, o = ps("Remove-NetFirewallRule -DisplayName %s -ErrorAction SilentlyContinue; "
                     "New-NetFirewallRule -DisplayName %s -Direction Inbound -Action Allow "
                     "-Protocol TCP -LocalPort %s -LocalAddress %s -Profile Any | Out-Null; "
                     "Write-Output 'OK'" % (q(FW_RULE), q(FW_RULE), plist, q(listen_ip)))
        if code != 0 or "OK" not in o:
            self.log("Regola firewall non creata: %s" % o, "warn")
        return True

    def _teardown_proxy(self):
        pr = self.cfg.get("proxy")
        if pr:
            for p in pr.get("ports", []):
                run(["netsh", "interface", "portproxy", "delete", "v4tov4",
                     "listenaddress=" + str(pr.get("addr", "")), "listenport=%d" % p])
            self.log("Inoltro porte Jellyfin rimosso.", "ok")
        ps("Remove-NetFirewallRule -DisplayName %s -ErrorAction SilentlyContinue; "
           "Write-Output 'OK'" % q(FW_RULE))
        self.cfg.pop("proxy", None)

    def _enable(self, o):
        mode = o["mode"]
        hotspot_started = False
        try:
            self.log("== ATTIVAZIONE (modo %s) ==" % mode, "dim")
            tun = self._ensure_tunnel(o["tun"], o["conf"])
            if not tun:
                return
            net = o["net"]
            if not self._find_adapter(net):
                self.log("Connessione Internet '%s' non trovata." % net, "err")
                return
            if self._tunnel_has_default_route(tun):
                self.log("ATTENZIONE: il tunnel instrada TUTTO il traffico (0.0.0.0/0), quindi i "
                         "TV non avrebbero internet normale. In WireGuard metti in AllowedIPs "
                         "solo la rete aziendale.", "warn")

            if mode == "A":
                out = o["out"]
                b = self._find_adapter(out)
                if not b:
                    self.log("Adattatore di uscita '%s' non trovato." % out, "err")
                    return
                self.log("Controllo che non ci siano reti 'Repeater-' senza password ...", "info")
                openr = scan_open_repeaters()
                if openr is None:
                    self.log("Scansione Wi-Fi non disponibile: mi fido della tua conferma.", "warn")
                elif openr:
                    self.log("STOP: vedo una rete APERTA (%s). Metti la password sul repeater "
                             "e rifai." % ", ".join(openr), "err")
                    return
                else:
                    self.log("Nessuna rete aperta 'Repeater-' rilevata: OK", "ok")
                self.cfg["out_modified"] = out
                save_cfg(self.cfg)
                priv = out
            else:
                band_txt = "5 GHz" if o["band"] == "5" else "2.4 GHz"
                self.log("Avvio l'hotspot '%s' (WPA2, password, %s) ..." % (o["ssid"], band_txt), "info")
                if o["band"] == "5":
                    self.log("Nota: con 5 GHz il Wi-Fi del PC deve essere collegato a una rete a "
                             "5 GHz, altrimenti Windows non riesce a usare quella banda.", "warn")
                code, r = ps(hotspot_start_script(o["ssid"], o["pw"], o["band"]), timeout=150)
                if code != 0 or "OK" not in r:
                    self.log("Hotspot non partito: %s" % r, "err")
                    self.log("Serve il Wi-Fi del PC collegato a Internet. Prova l'altra banda "
                             "oppure il modo A.", "warn")
                    return
                hotspot_started = True
                self.cfg["hotspot_by_us"] = True
                save_cfg(self.cfg)
                self.log("Hotspot acceso. Cerco la sua scheda virtuale ...", "info")
                priv = None
                for _ in range(15):
                    time.sleep(1)
                    priv = self._find_hotspot_adapter()
                    if priv:
                        break
                if not priv:
                    self.log("Scheda virtuale dell'hotspot non trovata.", "err")
                    ps(hotspot_stop_script())
                    self.cfg.pop("hotspot_by_us", None)
                    save_cfg(self.cfg)
                    return
                self.log("Scheda hotspot: %s" % priv, "ok")

            # --- condivisione Internet verso i TV ---
            need_ics = True
            if mode == "B":
                time.sleep(3)
                code, st = ps(ics_status_script())
                if code == 0 and any(l.startswith("SHARE|%s|1" % priv) for l in st.splitlines()):
                    self.log("Windows ha gia' condiviso Internet sull'hotspot: OK", "ok")
                    need_ics = False
            if need_ics:
                self.log("Attivo la condivisione Internet: %s  >>  %s" % (net, priv), "info")
                code, r = ps(ics_enable_script(net, priv))
                if code != 0 or "OK" not in r:
                    self.log("Condivisione fallita: %s" % r, "err")
                    self.log("Suggerimento: chiudi altre condivisioni attive e riprova.", "warn")
                    if hotspot_started:
                        ps(hotspot_stop_script())
                        self.cfg.pop("hotspot_by_us", None)
                        save_cfg(self.cfg)
                    return

            ip = self._private_ip(priv)
            if not ip:
                self.log("Non trovo l'indirizzo IP del PC su '%s'." % priv, "err")
                return
            self.log("Il PC e' il gateway su %s  (IP %s)" % (priv, ip), "ok")
            self.active = True

            ok = self._setup_proxy(ip, o["ports"], o["srv"])
            self.log("GATEWAY ATTIVO. I TV hanno internet normale dal Wi-Fi del PC.", "ok")
            if ok:
                port = 8096 if 8096 in o["ports"] else o["ports"][0]
                self.log("JELLYFIN SUL TV: come server scrivi  http://%s:%d  "
                         "(non l'IP del server aziendale)." % (ip, port), "ok")
            else:
                self.log("Internet funziona, ma l'inoltro verso Jellyfin NON e' attivo.", "err")
        except Exception as e:
            self.log("Errore imprevisto: %s" % e, "err")
        finally:
            self.call_ui(lambda: self._set_busy(False))

    def _disable(self):
        try:
            self.log("== DISATTIVAZIONE ==", "dim")
            self._teardown_proxy()
            code, o = ps(ics_disable_script())
            if code == 0:
                self.log("Condivisione disattivata: OK", "ok")
            else:
                self.log("Problema nella disattivazione: %s" % o, "err")
            if self.cfg.get("hotspot_by_us"):
                code, o = ps(hotspot_stop_script(), timeout=150)
                self.log("Hotspot spento." if code == 0 else "Stop hotspot: %s" % o,
                         "ok" if code == 0 else "warn")
                self.cfg.pop("hotspot_by_us", None)
            out = self.cfg.get("out_modified")
            if out:
                code, o = ps(restore_dhcp_script(out))
                self.log("Porta '%s' rimessa in automatico (DHCP)." % out if code == 0
                         else "Ripristino porta: %s" % o, "ok" if code == 0 else "warn")
                self.cfg.pop("out_modified", None)
            stem = self.cfg.get("tunnel_by_us")
            if stem:
                if not self.wg_path:
                    self.wg_path = find_wireguard()
                if self.wg_path:
                    c, o2 = run([self.wg_path, "/uninstalltunnelservice", stem], timeout=60)
                    self.log("Tunnel '%s' fermato." % stem if c == 0 else "Stop tunnel: %s" % o2,
                             "ok" if c == 0 else "warn")
                self.cfg.pop("tunnel_by_us", None)
            save_cfg(self.cfg)
            self.active = False
        except Exception as e:
            self.log("Errore imprevisto: %s" % e, "err")
        finally:
            self.call_ui(lambda: self._set_busy(False))

    def _test(self, ip):
        try:
            self.log("PING %s attraverso il tunnel ..." % ip, "info")
            code, o = run(["ping", "-n", "3", "-w", "2000", ip], timeout=30)
            if code == 0 and "TTL" in o.upper():
                self.log("Server raggiungibile: OK", "ok")
            else:
                self.log("Nessuna risposta. (Alcuni server bloccano il ping: prova anche ad "
                         "aprire Jellyfin dal TV.)", "warn")
        finally:
            self.call_ui(lambda: self._set_busy(False))

    def show_guide(self):
        win = tk.Toplevel(self)
        win.title("Guida")
        win.configure(bg=BG)
        win.geometry("700x700")
        t = tk.Text(win, bg=PANEL, fg=TEXT, font=FONT, wrap="word", relief="flat",
                    padx=14, pady=12, highlightthickness=1, highlightbackground=CYAN)
        t.pack(fill="both", expand=True, padx=14, pady=14)
        t.tag_config("h", foreground=YELLOW, font=FONT_B)
        t.insert("end", "COME FUNZIONA\n\n", "h")
        t.insert("end",
                 "I TV prendono internet normale dal Wi-Fi del PC. Il server Jellyfin "
                 "dentro il tunnel WireGuard lo raggiungono passando dal PC: sul TV, in "
                 "Jellyfin, come indirizzo del server scrivi quello del PC che il programma "
                 "ti mostra nel log (di solito http://192.168.137.1:8096), NON l'IP del "
                 "server aziendale.\n\n"
                 "In WireGuard il tunnel deve instradare solo la rete aziendale (AllowedIPs "
                 "senza 0.0.0.0/0), altrimenti i TV restano senza internet.\n\n")
        t.insert("end", "MODO A - REPEATER VIA CAVO\n\n", "h")
        t.insert("end",
                 "Serve un repeater con una porta Ethernet, da usare come access point.\n\n"
                 "1. Collega il cavo dalla porta Ethernet del PC a quella del repeater.\n"
                 "2. Scegli la porta Ethernet (Realtek) come uscita e premi PREPARA REPEATER: "
                 "il PC si da' un IP temporaneo e apre la pagina del repeater (%s).\n"
                 "3. Nella pagina del repeater: imposta nome e PASSWORD del Wi-Fi e, se c'e', "
                 "la modalita' 'AP' / 'Access Point' (non 'Repeater'). La banda 5 GHz si "
                 "sceglie li', se il repeater la supporta. I nomi dei menu cambiano da modello "
                 "a modello.\n"
                 "4. Spunta la conferma e premi ATTIVA GATEWAY.\n\n"
                 "Se il repeater non ha una porta Ethernet, il modo A non si puo' usare: "
                 "prova il modo B.\n\n" % REPEATER_IP)
        t.insert("end", "MODO B - HOTSPOT DEL PC (sperimentale)\n\n", "h")
        t.insert("end",
                 "Il PC crea una rete Wi-Fi sua, con il nome e la password che scrivi qui "
                 "(password obbligatoria). Con l'interruttore scegli 5 GHz o 2.4 GHz. Con "
                 "una sola scheda Wi-Fi, Windows di solito costringe l'hotspot a usare la "
                 "stessa banda della rete a cui il PC e' collegato: per avere 5 GHz collega "
                 "prima il PC a un Wi-Fi a 5 GHz.\n\n"
                 "Se Windows rifiuta qualcosa, il log lo dice: in quel caso usa il modo A.\n\n")
        t.insert("end", "SPEGNIMENTO PROGRAMMATO\n\n", "h")
        t.insert("end",
                 "Scegli l'ora con il formato che preferisci: 24h (es. 23:30) oppure 12h "
                 "con AM/PM (es. 11:30 PM). Se l'ora e' gia' passata, il PC si spegne "
                 "domani alla stessa ora.\n\n"
                 "Lo spegnimento e' affidato a Windows: parte anche se chiudi il programma. "
                 "Se il programma e' aperto, 90 secondi prima ferma il gateway e rimette a "
                 "posto porte e condivisione. ANNULLA cancella lo spegnimento.\n\n"
                 "Senza 'Forza la chiusura', un programma con lavoro non salvato puo' "
                 "bloccare lo spegnimento.\n\n")
        t.insert("end", "NOTE\n\n", "h")
        t.insert("end",
                 "Se la rete aziendale usa indirizzi 192.168.137.x, dimmelo: si sovrappone "
                 "alla rete che Windows crea per i TV.\n\n"
                 "DISATTIVA ferma tutto e rimette le porte come prima.\n")
        t.config(state="disabled")

# =====================================================================
#  Avvio
# =====================================================================
def main():
    if os.name != "nt":
        print("Questo programma funziona solo su Windows.")
        return
    if not is_admin():
        if relaunch_as_admin():
            return
        r = tk.Tk()
        r.withdraw()
        messagebox.showerror(APP_NAME, "Servono i permessi di amministratore.")
        return
    try:
        App().mainloop()
    except Exception as e:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write("CRASH: %s\n" % e)
        except Exception:
            pass
        r = tk.Tk()
        r.withdraw()
        messagebox.showerror(APP_NAME, "Errore: %s" % e)


if __name__ == "__main__":
    main()
