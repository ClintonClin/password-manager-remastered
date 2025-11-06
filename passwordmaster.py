import os
import sqlite3
import pyperclip
import time
import threading
from cryptography.fernet import Fernet
import hashlib
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

# ==================== CONFIGURATION ====================
APP_NAME = "Simple Password Manager"
DB_PATH = os.path.join(os.getenv('LOCALAPPDATA') or os.path.expanduser('~/.local/share'), 'SimplePM')
DB_FILE = os.path.join(DB_PATH, 'pmgr.db')

# ==================== SECURITY UTILITIES ====================
def derive_key(master_password: str) -> bytes:
    digest = hashlib.sha256(master_password.encode()).digest()
    return base64.urlsafe_b64encode(digest)

def encrypt_data(data: str, fernet: Fernet) -> bytes:
    return fernet.encrypt(data.encode())

def decrypt_data(data: bytes, fernet: Fernet) -> str:
    return fernet.decrypt(data).decode()

# ==================== DATABASE HANDLING ====================
def init_db():
    if not os.path.exists(DB_PATH):
        os.makedirs(DB_PATH)
    conn = sqlite3.connect(DB_FILE)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS passwords (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        label TEXT,
        username TEXT,
        password BLOB,
        notes TEXT
    )''')
    conn.commit()
    conn.close()

# ==================== MAIN APPLICATION ====================
class PasswordManagerApp:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_NAME)
        self.root.geometry('700x500')
        self.master_password = None
        self.fernet = None
        init_db()
        self.login_screen()

    def login_screen(self):
        self.clear_window()
        tk.Label(self.root, text="Master Password", font=('Arial', 14)).pack(pady=20)
        self.password_entry = tk.Entry(self.root, show='*', width=40)
        self.password_entry.pack(pady=10)
        tk.Button(self.root, text="Login", command=self.login).pack(pady=5)
        tk.Button(self.root, text="Create Master Password", command=self.create_master_password).pack(pady=5)

    def create_master_password(self):
        pwd = simpledialog.askstring("Create Master Password", "Enter a new master password:", show='*')
        if not pwd:
            return
        confirm = simpledialog.askstring("Confirm Password", "Re-enter password:", show='*')
        if pwd != confirm:
            messagebox.showerror("Error", "Passwords do not match!")
            return
        self.master_password = pwd
        self.fernet = Fernet(derive_key(pwd))
        messagebox.showinfo("Success", "Master password set successfully. You can now login.")

    def login(self):
        pwd = self.password_entry.get()
        if not pwd:
            messagebox.showerror("Error", "Please enter your master password.")
            return
        self.master_password = pwd
        try:
            self.fernet = Fernet(derive_key(pwd))
            self.load_main_ui()
        except Exception as e:
            messagebox.showerror("Error", "Incorrect master password.")

    def load_main_ui(self):
        self.clear_window()
        tk.Label(self.root, text="Password Manager", font=('Arial', 18, 'bold')).pack(pady=10)

        # Buttons frame
        btn_frame = tk.Frame(self.root)
        btn_frame.pack(pady=10)
        tk.Button(btn_frame, text="Add", command=self.add_password).grid(row=0, column=0, padx=5)
        tk.Button(btn_frame, text="Edit", command=self.edit_password).grid(row=0, column=1, padx=5)
        tk.Button(btn_frame, text="Delete", command=self.delete_password).grid(row=0, column=2, padx=5)
        tk.Button(btn_frame, text="Copy Password", command=self.copy_password).grid(row=0, column=3, padx=5)

        # Password list
        self.tree = ttk.Treeview(self.root, columns=('Label', 'Username', 'Notes'), show='headings')
        self.tree.heading('Label', text='Label')
        self.tree.heading('Username', text='Username')
        self.tree.heading('Notes', text='Notes')
        self.tree.pack(expand=True, fill='both', padx=20, pady=10)
        self.load_passwords()

    def load_passwords(self):
        self.tree.delete(*self.tree.get_children())
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("SELECT id, label, username, notes FROM passwords")
        for row in c.fetchall():
            self.tree.insert('', 'end', iid=row[0], values=row[1:])
        conn.close()

    def add_password(self):
        top = tk.Toplevel(self.root)
        top.title("Add Password")
        tk.Label(top, text="Label").pack()
        label_entry = tk.Entry(top)
        label_entry.pack()
        tk.Label(top, text="Username").pack()
        user_entry = tk.Entry(top)
        user_entry.pack()
        tk.Label(top, text="Password").pack()
        pass_entry = tk.Entry(top, show='*')
        pass_entry.pack()
        tk.Label(top, text="Notes").pack()
        notes_entry = tk.Entry(top)
        notes_entry.pack()

        def save():
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            encrypted_pass = encrypt_data(pass_entry.get(), self.fernet)
            c.execute("INSERT INTO passwords (label, username, password, notes) VALUES (?, ?, ?, ?)",
                      (label_entry.get(), user_entry.get(), encrypted_pass, notes_entry.get()))
            conn.commit()
            conn.close()
            top.destroy()
            self.load_passwords()

        tk.Button(top, text="Save", command=save).pack(pady=10)

    def edit_password(self):
        selected = self.tree.focus()
        if not selected:
            messagebox.showerror("Error", "Select a record to edit.")
            return
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("SELECT label, username, password, notes FROM passwords WHERE id=?", (selected,))
        data = c.fetchone()
        conn.close()

        top = tk.Toplevel(self.root)
        top.title("Edit Password")
        tk.Label(top, text="Label").pack()
        label_entry = tk.Entry(top)
        label_entry.insert(0, data[0])
        label_entry.pack()
        tk.Label(top, text="Username").pack()
        user_entry = tk.Entry(top)
        user_entry.insert(0, data[1])
        user_entry.pack()
        tk.Label(top, text="Password").pack()
        pass_entry = tk.Entry(top, show='*')
        pass_entry.insert(0, decrypt_data(data[2], self.fernet))
        pass_entry.pack()
        tk.Label(top, text="Notes").pack()
        notes_entry = tk.Entry(top)
        notes_entry.insert(0, data[3])
        notes_entry.pack()

        def save():
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            encrypted_pass = encrypt_data(pass_entry.get(), self.fernet)
            c.execute("UPDATE passwords SET label=?, username=?, password=?, notes=? WHERE id=?",
                      (label_entry.get(), user_entry.get(), encrypted_pass, notes_entry.get(), selected))
            conn.commit()
            conn.close()
            top.destroy()
            self.load_passwords()

        tk.Button(top, text="Save", command=save).pack(pady=10)

    def delete_password(self):
        selected = self.tree.focus()
        if not selected:
            messagebox.showerror("Error", "Select a record to delete.")
            return
        if messagebox.askyesno("Confirm", "Are you sure you want to delete this entry?"):
            conn = sqlite3.connect(DB_FILE)
            c = conn.cursor()
            c.execute("DELETE FROM passwords WHERE id=?", (selected,))
            conn.commit()
            conn.close()
            self.load_passwords()

    def copy_password(self):
        selected = self.tree.focus()
        if not selected:
            messagebox.showerror("Error", "Select a record first.")
            return
        conn = sqlite3.connect(DB_FILE)
        c = conn.cursor()
        c.execute("SELECT password FROM passwords WHERE id=?", (selected,))
        enc_pw = c.fetchone()[0]
        conn.close()
        pw = decrypt_data(enc_pw, self.fernet)
        pyperclip.copy(pw)
        messagebox.showinfo("Copied", "Password copied to clipboard (will clear in 15s)")

        def clear_clip():
            time.sleep(15)
            pyperclip.copy("")
        threading.Thread(target=clear_clip, daemon=True).start()

    def clear_window(self):
        for widget in self.root.winfo_children():
            widget.destroy()

if __name__ == '__main__':
    import base64
    root = tk.Tk()
    app = PasswordManagerApp(root)
    root.mainloop()
