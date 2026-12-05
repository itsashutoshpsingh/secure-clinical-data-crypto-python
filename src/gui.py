"""
gui.py
======

Tkinter GUI for SCRCP. The CLI in cli.py is the lighter alternative; this
is the friendlier surface for clinicians and researchers who don't want
to live in a terminal.

Run with:
    python -m src.gui /path/to/scrcp.db

Why Tkinter (not PyQt or customtkinter): Tkinter ships with the standard
CPython distribution everywhere. PyQt and customtkinter look prettier
but require pip-installs that may fail on a locked-down VM.
I optimised for "anyone can run it on first try with zero setup".

Architectural note: the GUI is a thin shell over the same Platform
object the CLI uses. All cryptographic operations go through the same
audited APIs in src/records.py -- so the GUI can never accidentally
weaken the security posture by, say, forgetting to call require().
"""

from __future__ import annotations

import sys
import tkinter as tk
import tkinter.ttk as ttk
import tkinter.messagebox as messagebox
from datetime import datetime
from pathlib import Path

from . import crypto_suite
from .platform import Platform


# ---------------------------------------------------------------------------
# Theme -- one dict, applied via ttk.Style
# ---------------------------------------------------------------------------

THEME = {
    "bg":       "#0f172a",   # background
    "panel":    "#1e293b",   # cards
    "panel_hi": "#334155",   # hover / inactive button
    "fg":       "#e2e8f0",   # main text
    "fg_dim":   "#94a3b8",   # secondary text
    "primary":  "#60a5fa",   # blue accents / primary buttons
    "success":  "#22c55e",   # green tags
    "warn":     "#facc15",   # amber tags
    "danger":   "#ef4444",   # red tags
    "magenta":  "#c084fc",   # auditor accent
    "border":   "#475569",
}

# Each role gets a distinct accent colour for the role pill at the top.
# I picked these so they read as "different jobs" at a glance.
ROLE_COLOURS = {
    "researcher": "#22c55e",
    "clinician":  "#60a5fa",
    "auditor":    "#c084fc",
}


def style_app(root: tk.Tk) -> None:
    """Apply the dark theme to all the standard ttk widgets we use."""
    root.configure(bg=THEME["bg"])
    style = ttk.Style(root)
    # 'clam' lets us override colours; the default themes ignore most of these.
    style.theme_use("clam")

    style.configure(".",
                    background=THEME["bg"],
                    foreground=THEME["fg"],
                    fieldbackground=THEME["panel"],
                    bordercolor=THEME["border"],
                    lightcolor=THEME["border"],
                    darkcolor=THEME["border"],
                    troughcolor=THEME["panel"],
                    selectbackground=THEME["primary"],
                    selectforeground=THEME["bg"])

    # Labels
    style.configure("TLabel",       background=THEME["bg"], foreground=THEME["fg"])
    style.configure("Dim.TLabel",   foreground=THEME["fg_dim"])
    style.configure("Header.TLabel",foreground=THEME["primary"],
                    font=("TkDefaultFont", 14, "bold"))
    style.configure("Title.TLabel", foreground=THEME["fg"],
                    font=("TkDefaultFont", 18, "bold"))
    style.configure("Sub.TLabel",   foreground=THEME["fg_dim"],
                    font=("TkDefaultFont", 10))

    # Frames
    style.configure("TFrame",       background=THEME["bg"])
    style.configure("Panel.TFrame", background=THEME["panel"])

    # Buttons
    style.configure("TButton",
                    background=THEME["panel_hi"], foreground=THEME["fg"],
                    bordercolor=THEME["border"], relief="flat",
                    padding=(12, 6))
    style.map("TButton",
              background=[("active", THEME["primary"]),
                          ("pressed", THEME["primary"])],
              foreground=[("active", THEME["bg"])])
    style.configure("Primary.TButton",
                    background=THEME["primary"], foreground=THEME["bg"],
                    font=("TkDefaultFont", 10, "bold"), padding=(14, 8))
    style.map("Primary.TButton", background=[("active", "#3b82f6")])

    # Treeview (used for record / audit tables)
    style.configure("Treeview",
                    background=THEME["panel"], foreground=THEME["fg"],
                    fieldbackground=THEME["panel"],
                    bordercolor=THEME["border"], rowheight=22)
    style.configure("Treeview.Heading",
                    background=THEME["panel_hi"], foreground=THEME["fg"],
                    font=("TkDefaultFont", 9, "bold"), relief="flat")
    style.map("Treeview",
              background=[("selected", THEME["primary"])],
              foreground=[("selected", THEME["bg"])])

    # Inputs
    style.configure("TEntry",
                    fieldbackground=THEME["panel"], foreground=THEME["fg"],
                    bordercolor=THEME["border"], insertcolor=THEME["fg"],
                    padding=6)

    # Notebook tabs
    style.configure("TNotebook", background=THEME["bg"], borderwidth=0)
    style.configure("TNotebook.Tab",
                    background=THEME["panel"], foreground=THEME["fg_dim"],
                    padding=(14, 8), borderwidth=0)
    style.map("TNotebook.Tab",
              background=[("selected", THEME["panel_hi"])],
              foreground=[("selected", THEME["fg"])])

    # Labelframes (the "Upload..." card on the clinician screen)
    style.configure("TLabelframe",
                    background=THEME["bg"], foreground=THEME["fg_dim"],
                    bordercolor=THEME["border"])
    style.configure("TLabelframe.Label",
                    background=THEME["bg"], foreground=THEME["primary"],
                    font=("TkDefaultFont", 10, "bold"))


# ---------------------------------------------------------------------------
# StatusLog -- the little timestamped text log on each dashboard
# ---------------------------------------------------------------------------

class StatusLog(tk.Text):
    """Read-only text widget with ok/deny/fail/info methods.

    I want every cryptographic outcome to be visible AND to use the same
    colour scheme as the CLI tags, so the user gets a consistent message.
    """

    def __init__(self, master, **kw):
        super().__init__(master,
                         bg=THEME["panel"], fg=THEME["fg"],
                         insertbackground=THEME["fg"],
                         borderwidth=0, relief="flat",
                         wrap="word", state="disabled",
                         font=("TkFixedFont", 9), **kw)
        self.tag_configure("ok",   foreground=THEME["success"])
        self.tag_configure("warn", foreground=THEME["warn"])
        self.tag_configure("fail", foreground=THEME["danger"])
        self.tag_configure("info", foreground=THEME["primary"])
        self.tag_configure("dim",  foreground=THEME["fg_dim"])

    def _write(self, text: str, *tags: str) -> None:
        self.configure(state="normal")
        ts = datetime.now().strftime("%H:%M:%S")
        self.insert("end", f"[{ts}] ", ("dim",))
        self.insert("end", text + "\n", tags)
        self.see("end")
        self.configure(state="disabled")

    def ok(self, t):    self._write("[ OK ]   " + t, "ok")
    def deny(self, t):  self._write("[DENY]   " + t, "warn")
    def fail(self, t):  self._write("[FAIL]   " + t, "fail")
    def info(self, t):  self._write("[INFO]   " + t, "info")
    def detail(self, t):self._write("         " + t, "dim")


# ---------------------------------------------------------------------------
# Login screen
# ---------------------------------------------------------------------------

class LoginFrame(ttk.Frame):
    """The pre-auth screen. Username + password, nothing else."""

    def __init__(self, master, app: "App"):
        super().__init__(master)
        self.app = app
        self.user_var = tk.StringVar()
        self.pw_var   = tk.StringVar()

        # Centred card (so the form floats nicely on big windows).
        card = ttk.Frame(self, style="Panel.TFrame", padding=30)
        card.place(relx=0.5, rely=0.5, anchor="center")

        ttk.Label(card, text="SCRCP", style="Title.TLabel",
                  background=THEME["panel"]).grid(row=0, column=0, columnspan=2,
                                                  pady=(0, 4))
        ttk.Label(card,
                  text="Secure Clinical Research Collaboration Platform",
                  style="Sub.TLabel", background=THEME["panel"]
                  ).grid(row=1, column=0, columnspan=2, pady=(0, 18))

        # User + password rows
        ttk.Label(card, text="User ID", background=THEME["panel"]
                  ).grid(row=2, column=0, sticky="w", padx=(0, 12), pady=4)
        self.user_entry = ttk.Entry(card, textvariable=self.user_var, width=28)
        self.user_entry.grid(row=2, column=1, pady=4)
        self.user_entry.focus()

        ttk.Label(card, text="Password", background=THEME["panel"]
                  ).grid(row=3, column=0, sticky="w", padx=(0, 12), pady=4)
        self.pw_entry = ttk.Entry(card, textvariable=self.pw_var, show="*",
                                  width=28)
        self.pw_entry.grid(row=3, column=1, pady=4)

        # Status line for errors. Uniform message -- no enumeration leak.
        self.status_var = tk.StringVar(value="")
        ttk.Label(card, textvariable=self.status_var,
                  foreground=THEME["danger"], background=THEME["panel"]
                  ).grid(row=4, column=0, columnspan=2, pady=(8, 0))

        ttk.Button(card, text="Login", style="Primary.TButton",
                   command=self.attempt_login
                   ).grid(row=5, column=0, columnspan=2,
                          pady=(16, 0), sticky="ew")

        # Demo hint. Remove for a real deployment.
        ttk.Label(card,
                  text="Test accounts: alice / bob / carol  (passwords in README)",
                  style="Sub.TLabel", background=THEME["panel"]
                  ).grid(row=6, column=0, columnspan=2, pady=(20, 0))

        # Pressing Enter in either field submits.
        self.user_entry.bind("<Return>", lambda _: self.pw_entry.focus())
        self.pw_entry.bind("<Return>",   lambda _: self.attempt_login())

    def attempt_login(self) -> None:
        user = self.user_var.get().strip()
        pw   = self.pw_var.get()
        # Wipe the in-memory password var as soon as we've captured it.
        # (Tk does its own copies internally, but every little bit helps.)
        self.pw_var.set("")
        if not user or not pw:
            self.status_var.set("Please enter both fields.")
            return
        try:
            sess = self.app.platform.auth.login(user, pw)
        except PermissionError:
            self.status_var.set("Invalid credentials.")
            return
        self.status_var.set("")
        self.app.on_login_success(sess)


# ---------------------------------------------------------------------------
# TopBar (visible after login)
# ---------------------------------------------------------------------------

class TopBar(ttk.Frame):
    """Brand + role pill + logout button, across the top of every screen."""

    def __init__(self, master, app: "App", sess):
        super().__init__(master, style="Panel.TFrame", padding=(14, 8))

        ttk.Label(self, text="SCRCP", style="Header.TLabel",
                  background=THEME["panel"]).pack(side="left")
        ttk.Label(self, text="  *  ", style="Sub.TLabel",
                  background=THEME["panel"]).pack(side="left")

        # The role pill -- distinct colour per role so the user always
        # knows what privileges are active.
        pill = tk.Label(self,
                        text=f"  {sess.role.upper()} SESSION   ",
                        bg=ROLE_COLOURS.get(sess.role, THEME["primary"]),
                        fg=THEME["bg"],
                        font=("TkDefaultFont", 10, "bold"),
                        padx=8, pady=2)
        pill.pack(side="left", padx=(4, 8))

        ttk.Label(self, text=f"user: {sess.user_id}", style="Sub.TLabel",
                  background=THEME["panel"]).pack(side="left")

        ttk.Button(self, text="Logout", command=app.logout
                   ).pack(side="right")


# ---------------------------------------------------------------------------
# RecordsTable -- shared by all three role dashboards
# ---------------------------------------------------------------------------

class RecordsTable(ttk.Frame):
    """A scrollable Treeview of all records.

    on_select(record_id) is fired when the user clicks a row -- the
    parent dashboard remembers which row is selected for the next action.
    """

    def __init__(self, master, app: "App", on_select=None):
        super().__init__(master)
        self.app = app
        self.on_select = on_select

        cols = ("record_id", "type", "owner", "signer", "created_at")
        self.tv = ttk.Treeview(self, columns=cols, show="headings", height=8)
        for c, w in zip(cols, (210, 130, 90, 90, 160)):
            self.tv.heading(c, text=c.replace("_", " "))
            self.tv.column(c, width=w, anchor="w")
        self.tv.pack(fill="both", expand=True, side="left")
        sb = ttk.Scrollbar(self, orient="vertical", command=self.tv.yview)
        sb.pack(side="right", fill="y")
        self.tv.configure(yscrollcommand=sb.set)
        if on_select:
            self.tv.bind("<<TreeviewSelect>>", self._select)
        self.refresh()

    def _select(self, _ev) -> None:
        sel = self.tv.selection()
        if sel and self.on_select:
            self.on_select(self.tv.item(sel[0])["values"][0])

    def refresh(self) -> None:
        self.tv.delete(*self.tv.get_children())
        for r in self.app.platform.db.list_records():
            self.tv.insert("", "end", values=(
                r["record_id"], r["record_type"], r["owner_id"],
                r["signer_id"] or "-", r["created_at"]))


# ---------------------------------------------------------------------------
# Clinician dashboard
# ---------------------------------------------------------------------------

class ClinicianFrame(ttk.Frame):
    """Upload form on the left, records table + activity log on the right."""

    def __init__(self, master, app: "App", sess):
        super().__init__(master, padding=14)
        self.app = app
        self.sess = sess
        self.selected_record_id: str | None = None

        # 2-column grid that resizes nicely.
        self.columnconfigure(0, weight=1)
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        # --- Left column: upload form ---
        upload = ttk.Labelframe(self,
                                text="Upload encrypted patient dataset",
                                padding=14)
        upload.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        self.study_var  = tk.StringVar()
        self.recips_var = tk.StringVar()
        ttk.Label(upload, text="Study ID").grid(row=0, column=0,
                                                sticky="w", pady=4)
        ttk.Entry(upload, textvariable=self.study_var, width=32
                  ).grid(row=0, column=1, sticky="ew", pady=4)
        ttk.Label(upload, text="Recipients").grid(row=1, column=0,
                                                  sticky="w", pady=4)
        ttk.Entry(upload, textvariable=self.recips_var, width=32
                  ).grid(row=1, column=1, sticky="ew", pady=4)
        ttk.Label(upload, text="(comma-separated user IDs)",
                  style="Dim.TLabel").grid(row=2, column=1, sticky="w")

        ttk.Label(upload, text="Patient data").grid(row=3, column=0,
                                                    sticky="nw", pady=(10, 4))
        self.data_text = tk.Text(upload, height=8, width=40,
                                 bg=THEME["panel"], fg=THEME["fg"],
                                 insertbackground=THEME["fg"],
                                 borderwidth=1, relief="solid",
                                 highlightbackground=THEME["border"],
                                 wrap="word")
        self.data_text.grid(row=3, column=1, sticky="nsew", pady=(10, 4))
        upload.columnconfigure(1, weight=1)
        upload.rowconfigure(3, weight=1)

        ttk.Button(upload, text="Encrypt and Upload",
                   style="Primary.TButton", command=self.do_upload
                   ).grid(row=4, column=0, columnspan=2,
                          pady=(14, 0), sticky="ew")

        # --- Right column: records table + log ---
        right = ttk.Frame(self)
        right.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
        right.rowconfigure(1, weight=1)
        right.rowconfigure(3, weight=1)
        right.columnconfigure(0, weight=1)

        ttk.Label(right, text="All records", style="Header.TLabel"
                  ).grid(row=0, column=0, sticky="w")
        self.table = RecordsTable(right, app, on_select=self._select_record)
        self.table.grid(row=1, column=0, sticky="nsew", pady=(4, 8))

        btns = ttk.Frame(right)
        btns.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        ttk.Button(btns, text="Refresh", command=self.table.refresh
                   ).pack(side="left")
        ttk.Button(btns, text="Retrieve Selected (decrypt)",
                   style="Primary.TButton", command=self.do_retrieve
                   ).pack(side="left", padx=8)

        ttk.Label(right, text="Activity log", style="Header.TLabel"
                  ).grid(row=2, column=0, sticky="w", pady=(12, 0))
        self.log = StatusLog(right, height=10)
        self.log.grid(row=3, column=0, sticky="nsew", pady=(4, 0))

    def _select_record(self, rid: str) -> None:
        self.selected_record_id = rid

    def do_upload(self) -> None:
        study = self.study_var.get().strip()
        data  = self.data_text.get("1.0", "end-1c").encode("utf-8")
        recips = [r.strip() for r in self.recips_var.get().split(",")
                  if r.strip()]
        if not study or not data:
            messagebox.showwarning("Missing fields",
                                   "Study ID and patient data are required.")
            return
        try:
            rid = self.app.platform.records.upload_patient_data(
                self.sess, plaintext=data, recipients=recips, study_id=study)
        except Exception:
            self.log.fail("upload failed")
            return
        self.log.ok(f"uploaded {rid} (AES-256-GCM)")
        self.log.detail(f"DEK wrapped to "
                        f"{len(set(recips + [self.sess.user_id]))} "
                        "recipient(s), each in its own key suite")
        # Clear form so they can upload another easily.
        self.study_var.set("")
        self.recips_var.set("")
        self.data_text.delete("1.0", "end")
        self.table.refresh()

    def do_retrieve(self) -> None:
        if not self.selected_record_id:
            messagebox.showinfo("No selection",
                                "Click a record in the table first.")
            return
        try:
            pt = self.app.platform.records.decrypt_record(
                self.sess, self.selected_record_id)
        except PermissionError as e:
            self.log.deny(str(e))
            return
        except Exception:
            self.log.fail("cryptographic verification failed "
                          "(record may be tampered)")
            return
        self.log.ok(f"retrieved {self.selected_record_id}")
        self.log.detail(f"plaintext: "
                        f"{pt.decode('utf-8', errors='replace')[:120]}")


# ---------------------------------------------------------------------------
# Researcher dashboard (tabbed: decrypt + publish)
# ---------------------------------------------------------------------------

class ResearcherFrame(ttk.Frame):
    """Two tabs: 'Decrypt records' and 'Publish finding'."""

    def __init__(self, master, app: "App", sess):
        super().__init__(master, padding=14)
        self.app = app
        self.sess = sess
        self._dec_selected: str | None = None

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)
        nb.add(self._build_decrypt_tab(nb), text="  Decrypt records  ")
        nb.add(self._build_publish_tab(nb), text="  Publish finding  ")

    def _build_decrypt_tab(self, nb) -> ttk.Frame:
        f = ttk.Frame(nb, padding=14)
        f.columnconfigure(0, weight=1)
        f.rowconfigure(1, weight=1)
        f.rowconfigure(4, weight=1)

        ttk.Label(f, text="Records visible to me",
                  style="Header.TLabel").grid(row=0, column=0, sticky="w")
        self.dec_table = RecordsTable(f, self.app,
                                      on_select=self._on_dec_select)
        self.dec_table.grid(row=1, column=0, sticky="nsew", pady=(4, 8))

        btns = ttk.Frame(f)
        btns.grid(row=2, column=0, sticky="ew")
        ttk.Button(btns, text="Refresh", command=self.dec_table.refresh
                   ).pack(side="left")
        ttk.Button(btns, text="Decrypt selected",
                   style="Primary.TButton", command=self.do_decrypt
                   ).pack(side="left", padx=8)

        ttk.Label(f, text="Plaintext / log", style="Header.TLabel"
                  ).grid(row=3, column=0, sticky="w", pady=(12, 0))
        self.dec_log = StatusLog(f, height=12)
        self.dec_log.grid(row=4, column=0, sticky="nsew", pady=(4, 0))
        return f

    def _on_dec_select(self, rid: str) -> None:
        self._dec_selected = rid

    def do_decrypt(self) -> None:
        if not self._dec_selected:
            messagebox.showinfo("No selection",
                                "Click a record in the table first.")
            return
        try:
            pt = self.app.platform.records.decrypt_record(
                self.sess, self._dec_selected)
        except PermissionError as e:
            self.dec_log.deny(str(e))
            return
        except Exception:
            self.dec_log.fail("cryptographic verification failed")
            return
        self.dec_log.ok(f"decrypted {self._dec_selected}  ({len(pt)} bytes)")
        self.dec_log.detail("plaintext:")
        self.dec_log.detail("  " + pt.decode("utf-8", errors="replace"))

    def _build_publish_tab(self, nb) -> ttk.Frame:
        f = ttk.Frame(nb, padding=14)
        f.columnconfigure(1, weight=1)

        self.pub_study  = tk.StringVar()
        self.pub_title  = tk.StringVar()
        self.pub_recips = tk.StringVar()

        ttk.Label(f, text="Study ID").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=self.pub_study).grid(row=0, column=1,
                                                       sticky="ew", pady=4)
        ttk.Label(f, text="Finding title").grid(row=1, column=0, sticky="w",
                                                pady=4)
        ttk.Entry(f, textvariable=self.pub_title).grid(row=1, column=1,
                                                       sticky="ew", pady=4)
        ttk.Label(f, text="Recipients").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(f, textvariable=self.pub_recips).grid(row=2, column=1,
                                                        sticky="ew", pady=4)
        ttk.Label(f, text="(comma-separated)", style="Dim.TLabel"
                  ).grid(row=3, column=1, sticky="w")

        ttk.Label(f, text="Body").grid(row=4, column=0, sticky="nw",
                                       pady=(10, 4))
        self.pub_body = tk.Text(f, height=10,
                                bg=THEME["panel"], fg=THEME["fg"],
                                insertbackground=THEME["fg"],
                                borderwidth=1, relief="solid", wrap="word")
        self.pub_body.grid(row=4, column=1, sticky="nsew", pady=(10, 4))
        f.rowconfigure(4, weight=1)

        ttk.Button(f, text="Sign and Publish",
                   style="Primary.TButton", command=self.do_publish
                   ).grid(row=5, column=0, columnspan=2,
                          sticky="ew", pady=(14, 8))

        self.pub_log = StatusLog(f, height=8)
        self.pub_log.grid(row=6, column=0, columnspan=2, sticky="nsew")
        f.rowconfigure(6, weight=1)
        return f

    def do_publish(self) -> None:
        study  = self.pub_study.get().strip()
        title  = self.pub_title.get().strip()
        recips = [r.strip() for r in self.pub_recips.get().split(",")
                  if r.strip()]
        body   = self.pub_body.get("1.0", "end-1c").encode("utf-8")
        if not study or not title or not body:
            messagebox.showwarning("Missing fields",
                                   "Study, title and body are required.")
            return
        try:
            fid = self.app.platform.records.publish_finding(
                self.sess, plaintext=body, recipients=recips,
                study_id=study, finding_title=title)
        except Exception:
            self.pub_log.fail("publish failed")
            return
        self.pub_log.ok(f"published {fid}")
        self.pub_log.detail(
            f"signed {crypto_suite.for_key(self.sess.private_key).sign_label}")
        self.pub_study.set("")
        self.pub_title.set("")
        self.pub_recips.set("")
        self.pub_body.delete("1.0", "end")
        if hasattr(self, "dec_table"):
            self.dec_table.refresh()


# ---------------------------------------------------------------------------
# Auditor dashboard (tabbed: verify + audit log + users)
# ---------------------------------------------------------------------------

class AuditorFrame(ttk.Frame):
    def __init__(self, master, app: "App", sess):
        super().__init__(master, padding=14)
        self.app = app
        self.sess = sess
        self._ver_selected: str | None = None

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True)
        nb.add(self._build_verify_tab(nb), text="  Verify records  ")
        nb.add(self._build_log_tab(nb),    text="  Audit log  ")
        nb.add(self._build_users_tab(nb),  text="  Users  ")

    def _build_verify_tab(self, nb) -> ttk.Frame:
        f = ttk.Frame(nb, padding=14)
        f.columnconfigure(0, weight=1)
        f.rowconfigure(1, weight=1)
        f.rowconfigure(4, weight=1)

        ttk.Label(f, text="Records",
                  style="Header.TLabel").grid(row=0, column=0, sticky="w")
        self.ver_table = RecordsTable(f, self.app,
                                      on_select=self._on_ver_select)
        self.ver_table.grid(row=1, column=0, sticky="nsew", pady=(4, 8))

        btns = ttk.Frame(f)
        btns.grid(row=2, column=0, sticky="ew")
        ttk.Button(btns, text="Refresh",
                   command=self.ver_table.refresh).pack(side="left")
        ttk.Button(btns, text="Verify selected",
                   style="Primary.TButton",
                   command=self.do_verify).pack(side="left", padx=8)
        ttk.Button(btns, text="Verify audit chain",
                   command=self.do_verify_chain).pack(side="left", padx=8)

        ttk.Label(f, text="Result log", style="Header.TLabel"
                  ).grid(row=3, column=0, sticky="w", pady=(12, 0))
        self.ver_log = StatusLog(f, height=12)
        self.ver_log.grid(row=4, column=0, sticky="nsew", pady=(4, 0))
        return f

    def _on_ver_select(self, rid: str) -> None:
        self._ver_selected = rid

    def do_verify(self) -> None:
        if not self._ver_selected:
            messagebox.showinfo("No selection",
                                "Click a record in the table first.")
            return
        try:
            ok, msg = self.app.platform.records.verify_record(
                self.sess, self._ver_selected)
        except PermissionError as e:
            self.ver_log.deny(str(e))
            return
        (self.ver_log.ok if ok else self.ver_log.fail)(msg)

    def do_verify_chain(self) -> None:
        ok, msg = self.app.platform.audit.verify_chain()
        (self.ver_log.ok if ok else self.ver_log.fail)(msg)

    def _build_log_tab(self, nb) -> ttk.Frame:
        f = ttk.Frame(nb, padding=14)
        f.columnconfigure(0, weight=1)
        f.rowconfigure(1, weight=1)

        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, sticky="ew")
        ttk.Label(bar, text="Audit log (newest at bottom)",
                  style="Header.TLabel").pack(side="left")
        ttk.Button(bar, text="Refresh",
                   command=self._refresh_log).pack(side="right")

        cols = ("seq", "ts", "actor", "action", "outcome", "resource")
        self.log_tv = ttk.Treeview(f, columns=cols, show="headings", height=20)
        for c, w in zip(cols, (50, 160, 100, 200, 90, 220)):
            self.log_tv.heading(c, text=c)
            self.log_tv.column(c, width=w, anchor="w")
        self.log_tv.grid(row=1, column=0, sticky="nsew", pady=(8, 0))

        # Outcome column gets coloured by tag.
        self.log_tv.tag_configure("success", foreground=THEME["success"])
        self.log_tv.tag_configure("denied",  foreground=THEME["warn"])
        self.log_tv.tag_configure("failure", foreground=THEME["danger"])

        sb = ttk.Scrollbar(f, orient="vertical", command=self.log_tv.yview)
        sb.grid(row=1, column=1, sticky="ns", pady=(8, 0))
        self.log_tv.configure(yscrollcommand=sb.set)

        self._refresh_log()
        return f

    def _refresh_log(self) -> None:
        self.log_tv.delete(*self.log_tv.get_children())
        for e in self.app.platform.db.list_audit():
            self.log_tv.insert("", "end",
                               values=(e["seq"], e["ts"],
                                       e["actor_id"] or "-",
                                       e["action"], e["outcome"],
                                       e["resource"] or ""),
                               tags=(e["outcome"],))

    def _build_users_tab(self, nb) -> ttk.Frame:
        f = ttk.Frame(nb, padding=14)
        f.columnconfigure(0, weight=1)
        f.rowconfigure(1, weight=1)
        ttk.Label(f, text="Registered users",
                  style="Header.TLabel").grid(row=0, column=0, sticky="w")
        cols = ("user_id", "role", "created_at", "consent")
        tv = ttk.Treeview(f, columns=cols, show="headings", height=12)
        for c, w in zip(cols, (160, 130, 200, 100)):
            tv.heading(c, text=c)
            tv.column(c, width=w, anchor="w")
        tv.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        for u in self.app.platform.db.list_users():
            tv.insert("", "end",
                      values=(u["user_id"], u["role"], u["created_at"],
                              "yes" if u["consent_recorded"] else "no"))
        return f


# ---------------------------------------------------------------------------
# App shell
# ---------------------------------------------------------------------------

class App:
    """Top-level coordinator. Owns the Tk root and the Platform instance."""

    def __init__(self, db_path: str):
        self.platform = Platform.open(db_path)
        self.root = tk.Tk()
        self.root.title("SCRCP -- Secure Clinical Research Collaboration Platform")
        self.root.geometry("1200x780")
        self.root.minsize(900, 600)
        style_app(self.root)

        self.shell = ttk.Frame(self.root)
        self.shell.pack(fill="both", expand=True)

        # Bottom status bar -- shows db path and the algorithm summary.
        # I added this so users can "see"
        # the cryptographic posture; a permanent line at the bottom helps.
        self.status_bar = ttk.Frame(self.root, style="Panel.TFrame",
                                    padding=(10, 4))
        self.status_bar.pack(fill="x", side="bottom")
        ttk.Label(self.status_bar,
                  text=f"  database: {Path(db_path).resolve()}",
                  style="Sub.TLabel", background=THEME["panel"]
                  ).pack(side="left")
        ttk.Label(self.status_bar,
                  text="  AES-256-GCM  *  ML-KEM-768+X25519  *  ML-DSA-65+Ed25519  *  scrypt  *  HMAC-chain  ",
                  style="Sub.TLabel", background=THEME["panel"]
                  ).pack(side="right")

        self.session = None
        self.show_login()

    def _clear_shell(self) -> None:
        for c in self.shell.winfo_children():
            c.destroy()

    def show_login(self) -> None:
        self._clear_shell()
        LoginFrame(self.shell, self).pack(fill="both", expand=True)

    def on_login_success(self, sess) -> None:
        self.session = sess
        self._clear_shell()
        TopBar(self.shell, self, sess).pack(fill="x")
        if sess.role == "researcher":
            ResearcherFrame(self.shell, self, sess).pack(fill="both",
                                                         expand=True)
        elif sess.role == "clinician":
            ClinicianFrame(self.shell, self, sess).pack(fill="both",
                                                        expand=True)
        elif sess.role == "auditor":
            AuditorFrame(self.shell, self, sess).pack(fill="both",
                                                      expand=True)
        else:
            messagebox.showerror("Unknown role", f"Role: {sess.role}")
            self.logout()

    def logout(self) -> None:
        # Drop the session reference; Tk widgets get destroyed by show_login.
        self.session = None
        self.show_login()

    def run(self) -> None:
        self.root.mainloop()


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("Usage: python -m src.gui <db_path>")
        return 2
    App(argv[1]).run()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
