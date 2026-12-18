"""SSCE desktop demonstration. Tkinter UI; secrets are never shown after load."""
from __future__ import annotations
import json
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path

from encryption import encrypt_file, decrypt_file, EnvelopeError
from key_derivation import ALLOWED_INTERVALS, ClockGuard, period_id, ClockDriftError
from provisioning import generate_secret, encode_secret, decode_secret, load_secret, save_secret

CONFIG = Path.home() / ".ssce" / "config.json"
SECRET_FILE = Path.home() / ".ssce" / "device.secret"

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("SSCE | Offline File Protection Research Prototype")
        self.geometry("780x570")
        self.minsize(680, 500)
        self.guard = ClockGuard()
        self.secret = None
        self.interval = 300
        self.grace = 10
        self.history = []
        self._load_config()
        self._build()
        self._tick()

    def _build(self):
        root = ttk.Frame(self, padding=18); root.pack(fill="both", expand=True)
        ttk.Label(root, text="SSCE", font=("Segoe UI", 25, "bold")).pack(anchor="w")
        ttk.Label(root, text="Synchronized Self-Changing Encryption · Offline research prototype").pack(anchor="w", pady=(0, 14))
        status = ttk.LabelFrame(root, text="Local status", padding=10); status.pack(fill="x")
        self.period_label = ttk.Label(status, text="Current period: —"); self.period_label.grid(row=0,column=0,sticky="w",padx=8)
        self.next_label = ttk.Label(status, text="Next rotation: —"); self.next_label.grid(row=0,column=1,sticky="w",padx=8)
        ttk.Label(status, text="Rotation interval:").grid(row=1,column=0,sticky="w",padx=8,pady=8)
        self.interval_box = ttk.Combobox(status, state="readonly", values=["1 minute","5 minutes","1 hour","24 hours"], width=18)
        self.interval_box.current({60:0,300:1,3600:2,86400:3}[self.interval]); self.interval_box.grid(row=1,column=1,sticky="w")
        self.interval_box.bind("<<ComboboxSelected>>", self._set_interval)
        self.sync_label = ttk.Label(status, text="Synchronization: local clock not yet checked"); self.sync_label.grid(row=2,column=0,columnspan=2,sticky="w",padx=8)
        actions = ttk.LabelFrame(root, text="File actions", padding=10); actions.pack(fill="x",pady=12)
        ttk.Button(actions,text="Encrypt File",command=self.encrypt).grid(row=0,column=0,padx=5,pady=5,sticky="ew")
        ttk.Button(actions,text="Decrypt File",command=self.decrypt).grid(row=0,column=1,padx=5,pady=5,sticky="ew")
        ttk.Button(actions,text="Generate Initial Secret",command=self.generate).grid(row=1,column=0,padx=5,pady=5,sticky="ew")
        ttk.Button(actions,text="Provision Second Device",command=self.provision).grid(row=1,column=1,padx=5,pady=5,sticky="ew")
        ttk.Button(actions,text="Verify Device Synchronization",command=self.verify).grid(row=2,column=0,padx=5,pady=5,sticky="ew")
        ttk.Button(actions,text="Reset Configuration",command=self.reset).grid(row=2,column=1,padx=5,pady=5,sticky="ew")
        for c in range(2): actions.columnconfigure(c,weight=1)
        history = ttk.LabelFrame(root,text="Local encryption history (paths and periods only)",padding=8); history.pack(fill="both",expand=True)
        self.log = tk.Listbox(history,height=7); self.log.pack(fill="both",expand=True)
        footer = ttk.Label(root,text="Security status: AES-256-GCM · HKDF-SHA-256 · ML-KEM unavailable · no server connection",wraplength=730)
        footer.pack(anchor="w",pady=(10,0))
        for item in self.history[-100:]: self.log.insert("end",item)

    def _load_config(self):
        try:
            c=json.loads(CONFIG.read_text(encoding="utf-8")); self.interval=c.get("interval",300); self.grace=c.get("grace",10); self.history=c.get("history",[])
            if self.interval not in ALLOWED_INTERVALS: self.interval=300
        except (OSError,ValueError,TypeError): pass
        try: self.secret=load_secret(SECRET_FILE)
        except (OSError,ValueError): self.secret=None

    def _save(self):
        CONFIG.parent.mkdir(parents=True,exist_ok=True)
        CONFIG.write_text(json.dumps({"interval":self.interval,"grace":self.grace,"history":self.history[-100:]},indent=2),encoding="utf-8")

    def _set_interval(self,_=None):
        self.interval=[60,300,3600,86400][self.interval_box.current()]; self._save()

    def _tick(self):
        now=int(time.time())
        try:
            self.guard.check()
            p=period_id(now,self.interval)
            self.period_label.config(text=f"Current period: {p}")
            self.next_label.config(text=f"Next rotation: {self.interval-now%self.interval} seconds")
            self.sync_label.config(text=f"Synchronization: local clock stable · UTC epoch · grace ±{self.grace}s")
        except ClockDriftError:
            self.sync_label.config(text="Synchronization: CLOCK CHANGE DETECTED · verify system time")
        self.after(1000,self._tick)

    def _record(self,action,path,p):
        self.history.append(f"{time.strftime('%Y-%m-%d %H:%M:%S')} | {action} | period {p} | {path}")
        self.history=self.history[-100:]; self.log.insert("end",self.history[-1]); self.log.yview_moveto(1); self._save()

    def _need_secret(self):
        if self.secret is None: messagebox.showerror("Secret required","Generate or provision an initial secret first."); return False
        return True

    def generate(self):
        if SECRET_FILE.exists():
            messagebox.showerror("Existing secret","A secret file already exists. Reset it explicitly before generating a replacement."); return
        s=generate_secret()
        try: save_secret(SECRET_FILE,s)
        except OSError as e: messagebox.showerror("Storage error",str(e)); return
        self.secret=s
        code=encode_secret(s)
        messagebox.showinfo("Offline provisioning code",f"Transfer this code over a protected offline process. Do not send it through chat or email.\n\n{code}\n\nConfirmation fingerprint: {__import__('key_derivation').fingerprint(s)}\n\nStore a separate recovery copy securely.")

    def provision(self):
        code=tk.simpledialog.askstring("Provision second device","Enter the 52-character Base32 code transferred securely:",show="•")
        if not code:return
        try:
            s=decode_secret(code)
            if SECRET_FILE.exists(): raise FileExistsError("A secret already exists; reset explicitly first.")
            save_secret(SECRET_FILE,s); self.secret=s
            messagebox.showinfo("Provisioned",f"Secret saved locally. Confirmation fingerprint: {__import__('key_derivation').fingerprint(s)}. Compare with the first device.")
        except Exception as e: messagebox.showerror("Provisioning failed",str(e))

    def verify(self):
        if self._need_secret(): messagebox.showinfo("Device confirmation",f"Compare this code on both devices:\n\n{__import__('key_derivation').fingerprint(self.secret)}\n\nA matching code confirms matching material with high probability.")

    def encrypt(self):
        if not self._need_secret():return
        src=filedialog.askopenfilename(title="Choose file to encrypt")
        if not src:return
        dst=filedialog.asksaveasfilename(title="Save SSCE envelope",initialfile=Path(src).name+".ssce")
        if not dst:return
        try:
            p=period_id(int(time.time()),self.interval); encrypt_file(src,dst,self.secret,p); self._record("Encrypted",dst,p); messagebox.showinfo("Encrypted","Authenticated SSCE envelope created.")
        except Exception as e: messagebox.showerror("Encryption failed",str(e))

    def decrypt(self):
        if not self._need_secret():return
        src=filedialog.askopenfilename(title="Choose SSCE envelope",filetypes=[("SSCE files","*.ssce"),("All files","*.*")])
        if not src:return
        dst=filedialog.asksaveasfilename(title="Save decrypted file")
        if not dst:return
        try:
            decrypt_file(src,dst,self.secret); self._record("Decrypted",src,0); messagebox.showinfo("Decrypted","Authentication succeeded and plaintext was written.")
        except (EnvelopeError,OSError) as e: messagebox.showerror("Decryption failed",str(e))

    def reset(self):
        if not messagebox.askyesno("Reset configuration","Delete local secret and configuration? This makes old envelopes undecryptable unless a recovery copy exists."):return
        try:
            if SECRET_FILE.exists():SECRET_FILE.unlink()
            if CONFIG.exists():CONFIG.unlink()
            self.secret=None; self.interval=300; self.grace=10; self.history=[]; self.log.delete(0,"end"); self.interval_box.current(1); self._save()
        except OSError as e:messagebox.showerror("Reset failed",str(e))

if __name__ == "__main__":
    import tkinter.simpledialog
    App().mainloop()
