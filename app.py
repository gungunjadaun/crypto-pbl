"""
app.py - Tkinter GUI for the AES File Encryption Locker (PBA 2).

Three tabs:
  1. Lock File      - pick any file, enter a password, get an AES-256 encrypted .locked file
  2. Unlock File    - pick a .locked file, enter the same password, get the original back
  3. ECB vs CBC     - encrypt an image both ways and show the results side by side

Run:  python app.py
"""

import os
import time
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from PIL import Image, ImageTk

import crypto_core as cc

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLE_IMAGE = os.path.join(HERE, "sample_files", "hospital_logo.png")
PREVIEW_SIZE = (260, 260)


class LockerApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AES-256 File Encryption Locker - Hospital Patient Files")
        self.geometry("900x640")
        self.minsize(820, 520)

        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("Title.TLabel", font=("Segoe UI", 15, "bold"))
        style.configure("Big.TButton", font=("Segoe UI", 11, "bold"), padding=6)

        ttk.Label(self, text="AES-256 File Encryption Locker",
                  style="Title.TLabel").pack(pady=(12, 4))
        ttk.Label(self, text="Protects patient files (PDF, image, document...) "
                             "with a password  |  AES-256-GCM + PBKDF2").pack()

        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True, padx=12, pady=12)
        notebook.add(self._build_lock_tab(notebook), text="  Lock File  ")
        notebook.add(self._build_unlock_tab(notebook), text="  Unlock File  ")
        notebook.add(self._build_compare_tab(notebook), text="  ECB vs CBC  ")

        self._image_refs = []  # keep PhotoImage objects alive

    # ------------------------------------------------------------------ helpers
    def _file_row(self, parent, var, label, filetypes):
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=6)
        ttk.Label(row, text=label, width=14).pack(side="left")
        ttk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(row, text="Browse...",
                   command=lambda: self._browse(var, filetypes)).pack(side="left")

    def _browse(self, var, filetypes):
        path = filedialog.askopenfilename(filetypes=filetypes)
        if path:
            var.set(path)

    def _password_row(self, parent, var, label):
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=6)
        ttk.Label(row, text=label, width=14).pack(side="left")
        ttk.Entry(row, textvariable=var, show="*").pack(side="left", fill="x", expand=True, padx=6)

    def _log_box(self, parent):
        box = tk.Text(parent, height=9, font=("Consolas", 10), bg="#f6f8fa",
                      relief="flat", state="disabled")
        box.pack(fill="both", expand=True, pady=(10, 0))
        return box

    def _log(self, box, text):
        box.configure(state="normal")
        box.insert("end", text + "\n")
        box.see("end")
        box.configure(state="disabled")

    # ------------------------------------------------------------------ tab 1
    def _build_lock_tab(self, parent):
        tab = ttk.Frame(parent, padding=16)
        self.lock_path = tk.StringVar()
        self.lock_pw = tk.StringVar()
        self.lock_pw2 = tk.StringVar()
        self.lock_delete = tk.BooleanVar(value=False)

        self._file_row(tab, self.lock_path, "File to lock:", [("All files", "*.*")])
        self._password_row(tab, self.lock_pw, "Password:")
        self._password_row(tab, self.lock_pw2, "Confirm:")
        ttk.Checkbutton(tab, text="Delete the original file after locking",
                        variable=self.lock_delete).pack(anchor="w", pady=4)
        ttk.Button(tab, text="Lock File (AES-256)", style="Big.TButton",
                   command=self.do_lock).pack(anchor="w", pady=6)
        self.lock_log = self._log_box(tab)
        return tab

    def do_lock(self):
        path, pw = self.lock_path.get().strip(), self.lock_pw.get()
        if not os.path.isfile(path):
            return messagebox.showerror("Lock", "Please choose a file to lock.")
        if len(pw) < 4:
            return messagebox.showerror("Lock", "Password must be at least 4 characters.")
        if pw != self.lock_pw2.get():
            return messagebox.showerror("Lock", "Passwords do not match.")
        original_size = os.path.getsize(path)
        try:
            start = time.perf_counter()
            out = cc.lock_file(path, pw, delete_original=self.lock_delete.get())
            ms = (time.perf_counter() - start) * 1000
        except Exception as e:
            return messagebox.showerror("Lock", str(e))

        self._log(self.lock_log, f"[LOCKED] {os.path.basename(path)}")
        self._log(self.lock_log, f"   -> {out}")
        self._log(self.lock_log, f"   original size: {original_size} bytes, "
                                 f"locked size: {os.path.getsize(out)} bytes, time: {ms:.0f} ms")
        self._log(self.lock_log, "   AES-256-GCM, key from PBKDF2-SHA256 (200,000 iterations, random salt)\n")
        self.lock_pw.set(""); self.lock_pw2.set("")
        messagebox.showinfo("Lock", f"File locked successfully:\n{out}")

    # ------------------------------------------------------------------ tab 2
    def _build_unlock_tab(self, parent):
        tab = ttk.Frame(parent, padding=16)
        self.unlock_path = tk.StringVar()
        self.unlock_pw = tk.StringVar()

        self._file_row(tab, self.unlock_path, "Locked file:",
                       [("Locked files", "*.locked"), ("All files", "*.*")])
        self._password_row(tab, self.unlock_pw, "Password:")
        ttk.Button(tab, text="Unlock File", style="Big.TButton",
                   command=self.do_unlock).pack(anchor="w", pady=6)
        self.unlock_log = self._log_box(tab)
        return tab

    def do_unlock(self):
        path, pw = self.unlock_path.get().strip(), self.unlock_pw.get()
        if not os.path.isfile(path):
            return messagebox.showerror("Unlock", "Please choose a .locked file.")
        try:
            out = cc.unlock_file(path, pw)
        except cc.WrongPasswordError as e:
            self._log(self.unlock_log, f"[FAILED] {os.path.basename(path)} - {e}\n")
            return messagebox.showerror("Unlock", str(e))
        except Exception as e:
            return messagebox.showerror("Unlock", str(e))

        self._log(self.unlock_log, f"[UNLOCKED] {os.path.basename(path)}")
        self._log(self.unlock_log, f"   -> restored: {out} ({os.path.getsize(out)} bytes)")
        self._log(self.unlock_log, "   GCM tag verified: file is authentic and unchanged\n")
        self.unlock_pw.set("")
        messagebox.showinfo("Unlock", f"File unlocked successfully:\n{out}")

    # ------------------------------------------------------------------ tab 3
    def _build_compare_tab(self, parent):
        tab = ttk.Frame(parent, padding=16)
        self.img_path = tk.StringVar(value=SAMPLE_IMAGE if os.path.exists(SAMPLE_IMAGE) else "")

        self._file_row(tab, self.img_path, "Image:",
                       [("Images", "*.png *.jpg *.jpeg *.bmp *.gif"), ("All files", "*.*")])
        ttk.Button(tab, text="Encrypt image with ECB and CBC", style="Big.TButton",
                   command=self.do_compare).pack(anchor="w", pady=6)

        panels = ttk.Frame(tab)
        panels.pack(fill="both", expand=True, pady=8)
        self.panels = {}
        for col, name in enumerate(["Original", "AES-ECB", "AES-CBC"]):
            frame = ttk.Frame(panels)
            frame.grid(row=0, column=col, padx=8, sticky="n")
            panels.columnconfigure(col, weight=1)
            lbl = tk.Label(frame, bg="#e9ecef", width=PREVIEW_SIZE[0], height=PREVIEW_SIZE[1])
            lbl.pack()
            ttk.Label(frame, text=name, font=("Segoe UI", 11, "bold")).pack(pady=(4, 0))
            self.panels[name] = lbl
        self.compare_note = ttk.Label(tab, text="", foreground="#444")
        self.compare_note.pack(anchor="w")
        return tab

    def do_compare(self):
        path = self.img_path.get().strip()
        if not os.path.isfile(path):
            return messagebox.showerror("ECB vs CBC", "Please choose an image.")
        try:
            original = Image.open(path).convert("RGB")
            original.thumbnail((400, 400))           # keep it fast
            ecb, cbc = cc.encrypt_image_ecb_cbc(original)  # same random key for both
        except Exception as e:
            return messagebox.showerror("ECB vs CBC", str(e))

        self._image_refs.clear()
        for name, img in [("Original", original), ("AES-ECB", ecb), ("AES-CBC", cbc)]:
            preview = img.copy()
            preview.thumbnail(PREVIEW_SIZE, Image.NEAREST)
            photo = ImageTk.PhotoImage(preview)
            self._image_refs.append(photo)
            self.panels[name].configure(image=photo, width=preview.width, height=preview.height)

        # save the results next to the app so they can go in the report / PPT
        out_dir = os.path.join(HERE, "output")
        os.makedirs(out_dir, exist_ok=True)
        ecb.save(os.path.join(out_dir, "ecb_result.png"))
        cbc.save(os.path.join(out_dir, "cbc_result.png"))
        self.compare_note.configure(
            text="ECB: identical blocks -> identical ciphertext, so the shape still shows.   "
                 "CBC: blocks are chained with a random IV, so it looks like noise.   "
                 "(saved to output/)")


if __name__ == "__main__":
    LockerApp().mainloop()
