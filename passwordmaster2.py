#!/usr/bin/env python3
"""
Enhanced Password Manager (GUI-focused, single-file)
Features:
 - Modernized Tkinter UI with search, detail pane, password strength, show/hide, generate
 - Master password protection with scrypt-derived key + Fernet encryption
 - SQLite local DB storing encrypted blobs
 - Copy-to-clipboard with auto-clear
 - Export/import (encrypted DB copy)
 - Simple theming (light/dark toggle) and auto-lock on inactivity

Dependencies: cryptography, pyperclip
Install: pip install cryptography pyperclip

Packaging to executable (Windows example):
1) pip install pyinstaller
2) pyinstaller --noconfirm --onefile --windowed --add-data "{DB_DIR};SimplePM" passwordmaster_gui.py
   - Adjust --add-data path separators for your OS (use ; on Windows, : on macOS/Linux)

Security notes: See docstrings in code. Don't store master password anywhere. Clipboard may be logged by some systems.
"""

import os
import sys
import sqlite3
import json
import base64
import getpass
import secrets
import time
import threading
from pathlib import Path
from typing import Optional

# Crypto
try:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.backends import default_backend
    from cryptography.fernet import Fernet, InvalidToken
except Exception:
    print("Missing 'cryptography'. Install via: pip install cryptography")
    raise SystemExit(1)

# Clipboard
try:
    import pyperclip
    CLIP_AVAILABLE = True
except Exception:
    CLIP_AVAILABLE = False

# GUI
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog

# -------------------- Configuration --------------------
APP_NAME = "SecurePM"
DB_DIR = os.path.join(os.getenv('LOCALAPPDATA') or os.path.expanduser('~/.local/share'), 'SecurePM')
DB_FILE = os.path.join(DB_DIR, 'pmgr.db')
SALT_KEY = 'salt'
VERIFY_KEY = 'verify'

# KDF params
SCRYPT_N = 2 ** 14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_LEN = 32
SALT_SIZE = 16

# Clipboard clear seconds
CLIP_CLEAR_SEC = 15
# Auto-lock seconds
INACTIVITY_SECONDS = 300

# -------------------- Helpers --------------------

def ensure_app_dir():
    Path(DB_DIR).mkdir(parents=True, exist_ok=True)


def connect_db():
    ensure_app_dir()
    conn = sqlite3.connect(DB_FILE)
    conn.execute('PRAGMA foreign_keys = ON')
    return conn


def create_schema(conn: sqlite3.Connection):
    cur = conn.cursor()
    cur.execute('''CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v BLOB)''')
    cur.execute('''CREATE TABLE IF NOT EXISTS entries (id INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL, created INTEGER NOT NULL)''')
    conn.commit()


def set_meta(conn: sqlite3.Connection, k: str, v: bytes):
    cur = conn.cursor()
    cur.execute('INSERT OR REPLACE INTO meta (k,v) VALUES (?,?)', (k, v))
    conn.commit()


def get_meta(conn: sqlite3.Connection, k: str) -> Optional[bytes]:
    cur = conn.cursor()
    cur.execute('SELECT v FROM meta WHERE k=?', (k,))
    row = cur.fetchone()
    return row[0] if row else None

# -------------------- Crypto --------------------

def derive_key(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=SCRYPT_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, backend=default_backend())
    key = kdf.derive(password.encode('utf-8'))
    return base64.urlsafe_b64encode(key)


def generate_salt() -> bytes:
    return secrets.token_bytes(SALT_SIZE)

# -------------------- Entry encryption --------------------

def encrypt_entry(key: bytes, payload: dict) -> bytes:
    f = Fernet(key)
    blob = json.dumps(payload, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    return f.encrypt(blob)


def decrypt_entry(key: bytes, blob: bytes) -> Optional[dict]:
    f = Fernet(key)
    try:
        dec = f.decrypt(blob)
        return json.loads(dec.decode('utf-8'))
    except InvalidToken:
        return None

# -------------------- Utilities --------------------

def estimate_strength(pw: str) -> str:
    # very simple estimator: length + variety
    score = 0
    if len(pw) >= 8:
        score += 1
    if any(c.islower() for c in pw):
        score += 1
    if any(c.isupper() for c in pw):
        score += 1
    if any(c.isdigit() for c in pw):
        score += 1
    if any(c in '!@#$%^&*()-_=+[]{};:,.<>?/' for c in pw):
        score += 1
    if score <= 2:
        return 'Weak'
    if score == 3:
        return 'Fair'
    if score == 4:
        return 'Good'
    return 'Strong'


def generate_password(length: int = 20) -> str:
    alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_+='
    return ''.join(secrets.choice(alphabet) for _ in range(length))

# -------------------- App UI --------------------
class SecurePMApp:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_NAME)
        self.root.geometry('900x600')
        self.key = None
        self.salt = None
        self.last_action = time.time()
        self.dark = False

        # style
        self.style = ttk.Style()
        try:
            self.style.theme_use('clam')
        except Exception:
            pass

        # frames
        self._build_login()
        # auto-lock checker
        self._start_inactivity_timer()

    # ---------------- login / account ----------------
    def _build_login(self):
        for w in self.root.winfo_children():
            w.destroy()
        frame = ttk.Frame(self.root, padding=20)
        frame.pack(expand=True)
        ttk.Label(frame, text='SecurePM', font=('Segoe UI', 22, 'bold')).pack(pady=(0,10))
        ttk.Label(frame, text='Master Password', font=('Segoe UI', 11)).pack()
        self.master_entry = ttk.Entry(frame, show='*', width=40)
        self.master_entry.pack(pady=8)
        btn_frame = ttk.Frame(frame)
        btn_frame.pack(pady=6)
        ttk.Button(btn_frame, text='Login', command=self.login).grid(row=0, column=0, padx=6)
        ttk.Button(btn_frame, text='Create Account', command=self.create_account).grid(row=0, column=1, padx=6)
        ttk.Button(btn_frame, text='Quit', command=self.root.quit).grid(row=0, column=2, padx=6)

    def create_account(self):
        conn = connect_db()
        create_schema(conn)
        if get_meta(conn, SALT_KEY):
            if not messagebox.askyesno('Confirm', 'An account already exists. Overwrite?'):
                return
        while True:
            pwd = simpledialog.askstring('Create Master Password', 'Enter a new master password', show='*')
            if not pwd:
                return
            if len(pwd) < 8:
                messagebox.showerror('Error', 'Choose at least 8 characters')
                continue
            confirm = simpledialog.askstring('Confirm', 'Repeat master password', show='*')
            if pwd != confirm:
                messagebox.showerror('Error', 'Passwords do not match')
                continue
            break
        salt = generate_salt()
        key = derive_key(pwd, salt)
        f = Fernet(key)
        token = f.encrypt(b'verify')
        set_meta(conn, SALT_KEY, salt)
        set_meta(conn, VERIFY_KEY, token)
        conn.close()
        messagebox.showinfo('Success', 'Account created. Remember your master password!')

    def login(self):
        pwd = self.master_entry.get()
        if not pwd:
            messagebox.showerror('Error', 'Enter master password')
            return
        conn = connect_db()
        salt = get_meta(conn, SALT_KEY)
        token = get_meta(conn, VERIFY_KEY)
        if not salt or not token:
            conn.close()
            messagebox.showerror('Error', 'No account found. Create one first.')
            return
        try:
            key = derive_key(pwd, salt)
            f = Fernet(key)
            dec = f.decrypt(token)
            if dec != b'verify':
                raise Exception('verify failed')
            # success
            conn.close()
            self.key = key
            self.salt = salt
            self._build_main_ui()
        except Exception:
            conn.close()
            messagebox.showerror('Error', 'Incorrect master password')

    # ---------------- main UI ----------------
    def _build_main_ui(self):
        for w in self.root.winfo_children():
            w.destroy()
        top = ttk.Frame(self.root)
        top.pack(fill='x', padx=8, pady=6)
        ttk.Label(top, text='SecurePM', font=('Segoe UI', 16, 'bold')).pack(side='left')
        ttk.Button(top, text='Lock', command=self.lock).pack(side='right')
        ttk.Button(top, text='Export', command=self.export_db).pack(side='right', padx=6)
        ttk.Button(top, text='Import', command=self.import_db).pack(side='right', padx=6)
        ttk.Button(top, text='Theme', command=self.toggle_theme).pack(side='right', padx=6)

        mid = ttk.Frame(self.root)
        mid.pack(fill='both', expand=True, padx=8, pady=8)

        # left: search + list
        left = ttk.Frame(mid)
        left.pack(side='left', fill='both', expand=True)
        search_frame = ttk.Frame(left)
        search_frame.pack(fill='x', pady=(0,8))
        ttk.Label(search_frame, text='Search:').pack(side='left')
        self.search_var = tk.StringVar()
        self.search_var.trace_add('write', lambda *_: self.load_entries())
        search_entry = ttk.Entry(search_frame, textvariable=self.search_var)
        search_entry.pack(side='left', fill='x', expand=True, padx=6)
        ttk.Button(search_frame, text='Add', command=self.add_entry).pack(side='right')

        cols = ('Label', 'Username', 'Created')
        self.tree = ttk.Treeview(left, columns=cols, show='headings', selectmode='browse')
        for c in cols:
            self.tree.heading(c, text=c)
            self.tree.column(c, anchor='w')
        self.tree.pack(fill='both', expand=True)
        self.tree.bind('<<TreeviewSelect>>', lambda e: self.show_details())

        # right: details
        right = ttk.Frame(mid, width=320)
        right.pack(side='right', fill='y')
        ttk.Label(right, text='Details', font=('Segoe UI', 12, 'bold')).pack(anchor='w')
        self.detail_label = ttk.Label(right, text='Label:')
        self.detail_label.pack(anchor='w', pady=(6,0))
        self.detail_user = ttk.Label(right, text='Username:')
        self.detail_user.pack(anchor='w')
        self.detail_url = ttk.Label(right, text='URL:')
        self.detail_url.pack(anchor='w')
        self.detail_notes = ttk.Label(right, text='Notes:')
        self.detail_notes.pack(anchor='w')

        pw_frame = ttk.Frame(right)
        pw_frame.pack(fill='x', pady=8)
        ttk.Label(pw_frame, text='Password:').pack(side='left')
        self.show_pw_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(pw_frame, text='Show', variable=self.show_pw_var, command=self.toggle_show).pack(side='right')
        self.pw_value = ttk.Label(right, text='')
        self.pw_value.pack(anchor='w')

        btns = ttk.Frame(right)
        btns.pack(pady=8)
        ttk.Button(btns, text='Copy', command=self.copy_password).grid(row=0, column=0, padx=4)
        ttk.Button(btns, text='Edit', command=self.edit_entry).grid(row=0, column=1, padx=4)
        ttk.Button(btns, text='Delete', command=self.delete_entry).grid(row=0, column=2, padx=4)
        ttk.Button(btns, text='Generate', command=self.generate_password_ui).grid(row=0, column=3, padx=4)

        self.status = ttk.Label(self.root, text='Ready', anchor='w')
        self.status.pack(fill='x', side='bottom')

        self.load_entries()

    def toggle_theme(self):
        self.dark = not self.dark
        if self.dark:
            self.style.configure('.', background='#2b2b2b', foreground='#ffffff')
            self.style.configure('Treeview', background='#1e1e1e', fieldbackground='#1e1e1e')
            self.root.configure(bg='#2b2b2b')
        else:
            self.style.configure('.', background='#f0f0f0', foreground='#000000')
            self.style.configure('Treeview', background='#ffffff', fieldbackground='#ffffff')
            self.root.configure(bg='#f0f0f0')

    def _entry_count(self):
        conn = connect_db()
        cur = conn.cursor()
        cur.execute('SELECT COUNT(1) FROM entries')
        n = cur.fetchone()[0]
        conn.close()
        return n

    def load_entries(self):
        q = self.search_var.get().lower()
        self.tree.delete(*self.tree.get_children())
        conn = connect_db()
        cur = conn.cursor()
        cur.execute('SELECT id, blob, created FROM entries ORDER BY created DESC')
        rows = cur.fetchall()
        for rid, blob, created in rows:
            entry = decrypt_entry(self.key, blob)
            if not entry:
                continue
            if q:
                if q not in entry.get('label','').lower() and q not in entry.get('username','').lower():
                    continue
            ts = time.strftime('%Y-%m-%d', time.localtime(created))
            self.tree.insert('', 'end', iid=str(rid), values=(entry.get('label'), entry.get('username'), ts))
        conn.close()
        self.status.config(text=f'{self._entry_count()} entries')

    def show_details(self):
        sel = self.tree.focus()
        if not sel:
            return
        conn = connect_db()
        cur = conn.cursor()
        cur.execute('SELECT blob FROM entries WHERE id=?', (int(sel),))
        row = cur.fetchone()
        conn.close()
        if not row:
            return
        entry = decrypt_entry(self.key, row[0])
        if not entry:
            messagebox.showerror('Error', 'Failed to decrypt entry (wrong key?)')
            return
        self.current_entry_id = int(sel)
        self.current_entry = entry
        self.detail_label.config(text=f"Label: {entry.get('label','')}")
        self.detail_user.config(text=f"Username: {entry.get('username','')}")
        self.detail_url.config(text=f"URL: {entry.get('url','')}")
        self.detail_notes.config(text=f"Notes: {entry.get('notes','')}")
        if self.show_pw_var.get():
            self.pw_value.config(text=entry.get('password',''))
        else:
            masked = '*' * min(16, len(entry.get('password','')))
            self.pw_value.config(text=masked)

    def toggle_show(self):
        if hasattr(self, 'current_entry') and self.current_entry:
            if self.show_pw_var.get():
                self.pw_value.config(text=self.current_entry.get('password',''))
            else:
                masked = '*' * min(16, len(self.current_entry.get('password','')))
                self.pw_value.config(text=masked)

    def add_entry(self):
        dlg = EntryDialog(self.root, title='Add Entry')
        if not dlg.result:
            return
        payload = dlg.result
        blob = encrypt_entry(self.key, payload)
        conn = connect_db()
        cur = conn.cursor()
        cur.execute('INSERT INTO entries (blob, created) VALUES (?, ?)', (blob, int(time.time())))
        conn.commit()
        conn.close()
        self.load_entries()

    def edit_entry(self):
        sel = self.tree.focus()
        if not sel:
            messagebox.showerror('Error', 'Select entry to edit')
            return
        conn = connect_db()
        cur = conn.cursor()
        cur.execute('SELECT blob FROM entries WHERE id=?', (int(sel),))
        row = cur.fetchone()
        conn.close()
        entry = decrypt_entry(self.key, row[0])
        dlg = EntryDialog(self.root, title='Edit Entry', payload=entry)
        if not dlg.result:
            return
        blob = encrypt_entry(self.key, dlg.result)
        conn = connect_db()
        cur = conn.cursor()
        cur.execute('UPDATE entries SET blob=? WHERE id=?', (blob, int(sel)))
        conn.commit()
        conn.close()
        self.load_entries()

    def delete_entry(self):
        sel = self.tree.focus()
        if not sel:
            messagebox.showerror('Error', 'Select entry to delete')
            return
        if not messagebox.askyesno('Confirm', 'Delete this entry?'):
            return
        conn = connect_db()
        cur = conn.cursor()
        cur.execute('DELETE FROM entries WHERE id=?', (int(sel),))
        conn.commit()
        conn.close()
        self.load_entries()

    def copy_password(self):
        if not hasattr(self, 'current_entry') or not self.current_entry:
            messagebox.showerror('Error', 'Select an entry first')
            return
        pw = self.current_entry.get('password','')
        if not pw:
            messagebox.showerror('Error', 'No password present')
            return
        try:
            if CLIP_AVAILABLE:
                pyperclip.copy(pw)
            else:
                if sys.platform.startswith('win'):
                    p = os.popen('clip', 'w')
                    p.write(pw)
                    p.close()
                else:
                    # best-effort for linux/mac
                    p = os.popen('pbcopy' if sys.platform == 'darwin' else 'xclip -selection clipboard', 'w')
                    p.write(pw)
                    p.close()
            messagebox.showinfo('Copied', f'Password copied to clipboard — clears in {CLIP_CLEAR_SEC}s')
            threading.Thread(target=self._clear_clip_after, daemon=True).start()
        except Exception as e:
            messagebox.showerror('Error', f'Failed to copy: {e}')

    def _clear_clip_after(self):
        time.sleep(CLIP_CLEAR_SEC)
        try:
            if CLIP_AVAILABLE:
                pyperclip.copy('')
            else:
                if sys.platform.startswith('win'):
                    os.system('echo off | clip')
                else:
                    os.system('printf "" | xclip -selection clipboard')
        except Exception:
            pass

    def export_db(self):
        out = filedialog.asksaveasfilename(defaultextension='.db', title='Export encrypted DB')
        if not out:
            return
        try:
            import shutil
            shutil.copy2(DB_FILE, out)
            messagebox.showinfo('Export', 'Exported DB (encrypted)')
        except Exception as e:
            messagebox.showerror('Error', f'Export failed: {e}')

    def import_db(self):
        path = filedialog.askopenfilename(title='Import encrypted DB')
        if not path:
            return
        if not messagebox.askyesno('Confirm', 'This will replace your current DB. Continue?'):
            return
        try:
            import shutil
            backup = DB_FILE + '.bak'
            if os.path.exists(DB_FILE):
                shutil.copy2(DB_FILE, backup)
            shutil.copy2(path, DB_FILE)
            messagebox.showinfo('Import', 'Imported DB file. Please restart and login.')
            self.lock()
        except Exception as e:
            messagebox.showerror('Error', f'Import failed: {e}')

    def lock(self):
        self.key = None
        self.salt = None
        self._build_login()

    def _start_inactivity_timer(self):
        def loop():
            while True:
                time.sleep(1)
                if INACTIVITY_SECONDS and self.key and time.time() - self.last_action > INACTIVITY_SECONDS:
                    try:
                        self.root.after(0, lambda: (messagebox.showinfo('Auto-lock', 'Locked due to inactivity'), self.lock()))
                    except Exception:
                        pass
                # continue
        t = threading.Thread(target=loop, daemon=True)
        t.start()

# -------------------- Entry Dialog --------------------
class EntryDialog(simpledialog.Dialog):
    def __init__(self, parent, title=None, payload=None):
        self.payload = payload or {}
        super().__init__(parent, title=title)

    def body(self, master):
        ttk.Label(master, text='Label').grid(row=0, column=0, sticky='w')
        self.label_e = ttk.Entry(master, width=40)
        self.label_e.grid(row=0, column=1, padx=6, pady=4)
        ttk.Label(master, text='Username').grid(row=1, column=0, sticky='w')
        self.user_e = ttk.Entry(master, width=40)
        self.user_e.grid(row=1, column=1, padx=6, pady=4)
        ttk.Label(master, text='Password').grid(row=2, column=0, sticky='w')
        self.pw_e = ttk.Entry(master, width=40, show='*')
        self.pw_e.grid(row=2, column=1, padx=6, pady=4)
        ttk.Button(master, text='Generate', command=self._gen).grid(row=2, column=2, padx=4)
        self.str_label = ttk.Label(master, text='')
        self.str_label.grid(row=3, column=1, sticky='w')
        ttk.Label(master, text='URL').grid(row=4, column=0, sticky='w')
        self.url_e = ttk.Entry(master, width=40)
        self.url_e.grid(row=4, column=1, padx=6, pady=4)
        ttk.Label(master, text='Notes').grid(row=5, column=0, sticky='w')
        self.notes_e = ttk.Entry(master, width=40)
        self.notes_e.grid(row=5, column=1, padx=6, pady=4)

        # populate if edit
        if self.payload:
            self.label_e.insert(0, self.payload.get('label',''))
            self.user_e.insert(0, self.payload.get('username',''))
            self.pw_e.insert(0, self.payload.get('password',''))
            self.url_e.insert(0, self.payload.get('url',''))
            self.notes_e.insert(0, self.payload.get('notes',''))
            self.str_label.config(text=estimate_strength(self.payload.get('password','')))

        self.pw_e.bind('<KeyRelease>', lambda e: self.str_label.config(text=estimate_strength(self.pw_e.get())))
        return self.label_e

    def _gen(self):
        pw = generate_password()
        self.pw_e.delete(0, 'end')
        self.pw_e.insert(0, pw)
        self.str_label.config(text=estimate_strength(pw))

    def apply(self):
        self.result = {
            'label': self.label_e.get().strip(),
            'username': self.user_e.get().strip(),
            'password': self.pw_e.get(),
            'url': self.url_e.get().strip(),
            'notes': self.notes_e.get().strip()
        }

# -------------------- Main --------------------

def main():
    conn = connect_db()
    create_schema(conn)
    conn.close()
    root = tk.Tk()
    app = SecurePMApp(root)
    root.mainloop()

if __name__ == '__main__':
    main()
