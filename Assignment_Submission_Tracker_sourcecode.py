import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import sqlite3
import hashlib
import hmac
import csv
import re
import os
import shutil
import sys
import subprocess
from datetime import datetime, timedelta

# Always use the database stored beside this Python file.
# Keep assignment_tracker.db in the same folder when sharing the project.
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DB_FILENAME = "assignment_tracker.db"
DB_NAME = os.path.join(SCRIPT_DIR, DB_FILENAME)

# Folders used for file storage (documentation: "Cloud/File Storage" module;
# local disk is the development option listed in the technology stack).
SUBMISSION_DIR = os.path.join(SCRIPT_DIR, "submitted_files")
RESOURCE_DIR = os.path.join(SCRIPT_DIR, "assignment_resources")
BACKUP_DIR = os.path.join(SCRIPT_DIR, "backups")

DEFAULT_FILE_TYPES = ".pdf,.docx,.txt"
REMINDER_DAYS = 2          # students are reminded this many days before a deadline
PBKDF2_ROUNDS = 100_000

# Status shown to users: Pending, Submitted, Late, Graded (see project PPT).
# A graded submission shows "Graded"; "Graded (Late)" keeps the late flag visible.
STATUS_SQL = (
    "CASE WHEN g.grade_id IS NOT NULL THEN "
    "CASE WHEN s.status='Late' THEN 'Graded (Late)' ELSE 'Graded' END "
    "ELSE COALESCE(s.status,'Pending') END"
)


def connect_db():
    return sqlite3.connect(DB_NAME)


# ----------------------------------------------------------------------------
# Passwords: salted PBKDF2 hashes ("Encrypted passwords" in the requirements).
# Older unsalted SHA-256 hashes still work and are upgraded on the next login.
# ----------------------------------------------------------------------------
def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return f"pbkdf2${PBKDF2_ROUNDS}${salt.hex()}${digest.hex()}"


def is_legacy_hash(stored):
    return not str(stored).startswith("pbkdf2$")


def verify_password(password, stored):
    stored = str(stored)
    if stored.startswith("pbkdf2$"):
        try:
            _, rounds, salt_hex, hash_hex = stored.split("$")
            digest = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(rounds)
            )
            return hmac.compare_digest(digest.hex(), hash_hex)
        except (ValueError, TypeError):
            return False
    legacy = hashlib.sha256(password.encode("utf-8")).hexdigest()
    return hmac.compare_digest(legacy, stored)


def column_exists(con, table, column):
    return any(row[1] == column for row in con.execute(f"PRAGMA table_info({table})"))


def initialize_database():
    with connect_db() as con:
        cur = con.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users(
                user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS courses(
                course_id INTEGER PRIMARY KEY AUTOINCREMENT,
                course_name TEXT NOT NULL,
                instructor_id INTEGER
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS assignments(
                assignment_id INTEGER PRIMARY KEY AUTOINCREMENT,
                course_id INTEGER,
                title TEXT NOT NULL,
                description TEXT,
                due_date TEXT NOT NULL,
                max_score REAL DEFAULT 100,
                allowed_file_types TEXT DEFAULT '.pdf,.docx,.txt',
                instructor_id INTEGER,
                resource_path TEXT
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS submissions(
                submission_id INTEGER PRIMARY KEY AUTOINCREMENT,
                assignment_id INTEGER,
                student_id INTEGER,
                file_path TEXT NOT NULL,
                submitted_at TEXT NOT NULL,
                status TEXT NOT NULL
            )
        """)
        # Version control: every upload / resubmission is kept here.
        cur.execute("""
            CREATE TABLE IF NOT EXISTS submission_versions(
                version_id INTEGER PRIMARY KEY AUTOINCREMENT,
                submission_id INTEGER NOT NULL,
                version_no INTEGER NOT NULL,
                file_path TEXT NOT NULL,
                submitted_at TEXT NOT NULL,
                status TEXT NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS grades(
                grade_id INTEGER PRIMARY KEY AUTOINCREMENT,
                submission_id INTEGER UNIQUE,
                score REAL,
                feedback TEXT,
                graded_by INTEGER,
                graded_at TEXT
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS notifications(
                notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                message TEXT NOT NULL,
                type TEXT,
                sent_at TEXT NOT NULL
            )
        """)

        # Upgrade databases created by older copies of this program.
        if not column_exists(con, "assignments", "resource_path"):
            cur.execute("ALTER TABLE assignments ADD COLUMN resource_path TEXT")
        cur.execute("""
            INSERT INTO submission_versions(submission_id,version_no,file_path,submitted_at,status)
            SELECT s.submission_id,1,s.file_path,s.submitted_at,s.status
            FROM submissions s
            WHERE NOT EXISTS (
                SELECT 1 FROM submission_versions v WHERE v.submission_id=s.submission_id
            )
        """)
        con.commit()


def create_demo_accounts():
    """Create demo accounts only when their email addresses do not exist.
    Existing accounts and their passwords are never overwritten.
    """
    demo_accounts = [
        ("Demo Student", "stud@gmail.com", "student123", "Student"),
        ("Demo Instructor", "teach@gmail.com", "teacher123", "Instructor"),
        ("Demo Admin", "vvitu@gmail.com", "admin123", "Admin"),
    ]
    with connect_db() as con:
        for name, email, password, role in demo_accounts:
            existing = con.execute(
                "SELECT user_id FROM users WHERE LOWER(email)=?",
                (email.lower(),)
            ).fetchone()
            if not existing:
                con.execute(
                    "INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)",
                    (name, email.lower(), hash_password(password), role)
                )


# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
def store_file(source, folder, prefix):
    """Copy a file into the project's storage folder with a unique name."""
    os.makedirs(folder, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    destination = os.path.join(folder, f"{prefix}_{stamp}_{os.path.basename(source)}")
    shutil.copy2(source, destination)
    return destination


def original_file_name(stored_path):
    """Strip the '<prefix>_<date>_<time>_<micro>_' part added by store_file."""
    name = os.path.basename(stored_path or "")
    match = re.search(r"_\d{8}_\d{6}_\d{6}_(.+)$", name)
    return match.group(1) if match else name


def normalize_extensions(text):
    """'pdf, .DOCX' -> '.pdf,.docx'"""
    extensions = []
    for part in text.split(","):
        part = part.strip().lower()
        if not part:
            continue
        if not part.startswith("."):
            part = "." + part
        if part not in extensions:
            extensions.append(part)
    return ",".join(extensions)


def open_with_system(path):
    if sys.platform.startswith("win"):
        os.startfile(os.path.normpath(path))
    elif sys.platform == "darwin":
        subprocess.Popen(["open", path])
    else:
        subprocess.Popen(["xdg-open", path])


def status_matches(status, wanted):
    if wanted == "All":
        return True
    if wanted == "Graded":
        return status.startswith("Graded")
    if wanted == "Late":
        return "Late" in status
    return status == wanted


class AssignmentTracker:
    # Widgets / variables that belong to one logged-in session.
    SESSION_ATTRIBUTES = (
        "assignment_tree", "submission_tree", "my_assignments_tree", "dashboard_tree",
        "users_tree", "courses_tree", "metrics_tree", "activity_tree", "notifications_tree",
        "student_summary", "student_search", "student_status_filter",
        "instructor_summary", "submission_search", "submission_status_filter",
    )

    def __init__(self, root):
        self.root = root
        self.root.title("Assignment Submission Tracker")
        self.root.geometry("1050x680")
        self.root.minsize(850, 560)
        self.root.configure(bg="#EEF3F7")
        self.current_user = None
        self.selected_file = None
        self.setup_style()
        self.show_login()

    def setup_style(self):
        # Clean classic theme: white background, navy text, subtle grey controls
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass

        navy = "#243447"
        ivory = "#EEF3F7"
        white = "#F8FAFC"
        gold = "#D9E3EC"
        text = "#263445"
        muted = "#687586"

        style.configure("TFrame", background=ivory)
        style.configure("Card.TFrame", background=white, relief="solid", borderwidth=1)
        style.configure("TLabel", background=ivory, foreground=text,
                        font=("Segoe UI", 10))
        style.configure("Title.TLabel", background=ivory, foreground=navy,
                        font=("Georgia", 21, "bold"))
        style.configure("Heading.TLabel", background=ivory, foreground=navy,
                        font=("Segoe UI", 13, "bold"))
        style.configure("Subheading.TLabel", background=ivory, foreground=muted,
                        font=("Segoe UI", 10))

        style.configure("TButton", font=("Segoe UI", 10), padding=(14, 8),
                        background="#EEF1F4", foreground=navy, borderwidth=0)
        style.map("TButton", background=[("active", "#E1E7ED"), ("pressed", gold)],
                  foreground=[("active", navy)])
        style.configure("Accent.TButton", font=("Segoe UI", 10, "bold"),
                        padding=(16, 9), background=navy, foreground=white)
        style.map("Accent.TButton", background=[("active", "#344B63"), ("pressed", gold)],
                  foreground=[("active", white)])
        style.configure("Danger.TButton", font=("Segoe UI", 10), padding=(14, 8),
                        background="#F3DCDC", foreground="#7A1F1F", borderwidth=0)
        style.map("Danger.TButton", background=[("active", "#EBC4C4")],
                  foreground=[("active", "#7A1F1F")])
        style.configure("Header.TFrame", background=navy)
        style.configure("Header.TLabel", background=navy, foreground=white,
                        font=("Georgia", 17, "bold"))
        style.configure("HeaderInfo.TLabel", background=navy, foreground="#FFFFFF",
                        font=("Segoe UI", 10, "bold"))
        style.configure("Header.TButton", font=("Segoe UI", 9, "bold"),
                        padding=(12, 7), background="#40556B", foreground=white)
        style.map("Header.TButton", background=[("active", gold)],
                  foreground=[("active", navy)])

        style.configure("TEntry", padding=(9, 7), fieldbackground=white,
                        foreground=text, font=("Segoe UI", 10))
        style.configure("TCombobox", padding=(8, 6), fieldbackground=white,
                        font=("Segoe UI", 10))
        style.configure("TLabelframe", background=white, foreground=navy,
                        bordercolor="#DCE2E8", relief="solid")
        style.configure("TLabelframe.Label", background=white, foreground=navy,
                        font=("Segoe UI", 11, "bold"))
        style.configure("TNotebook", background=white, borderwidth=0, tabmargins=(4, 6, 4, 0))
        style.configure("TNotebook.Tab", padding=(18, 10), font=("Segoe UI", 10, "bold"),
                        background="#EEF1F4", foreground=navy)
        style.map("TNotebook.Tab", background=[("selected", navy), ("active", "#E1E7ED")],
                  foreground=[("selected", white), ("active", navy)])
        style.configure("Treeview", rowheight=32, font=("Segoe UI", 10),
                        background=white, fieldbackground=white, foreground=text)
        style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"),
                        background=navy, foreground=white, padding=(8, 9))
        style.map("Treeview", background=[("selected", "#DCE6F0")],
                  foreground=[("selected", navy)])

    def clear(self):
        for widget in self.root.winfo_children():
            widget.destroy()
        # Forget widgets from the previous session so they are never reused
        # after being destroyed (e.g. logging out and in as another role).
        for name in self.SESSION_ATTRIBUTES:
            if hasattr(self, name):
                delattr(self, name)

    # ------------------------------------------------------------------
    # Small reusable UI helpers
    # ------------------------------------------------------------------
    def make_dialog(self, title, width, height):
        win = tk.Toplevel(self.root)
        win.title(title)
        win.geometry(f"{width}x{height}")
        win.transient(self.root)
        win.grab_set()
        win.configure(bg="#EEF3F7")
        card = ttk.Frame(win, padding=18, style="Card.TFrame")
        card.pack(fill="both", expand=True, padx=12, pady=12)
        return win, card

    def ask_choice(self, title, prompt, values, initial):
        result = {"value": None}
        win, card = self.make_dialog(title, 380, 190)
        ttk.Label(card, text=prompt, style="Heading.TLabel").pack(anchor="w", pady=(0, 10))
        combo = ttk.Combobox(card, values=values, state="readonly")
        combo.set(initial)
        combo.pack(fill="x")

        def save():
            result["value"] = combo.get()
            win.destroy()

        buttons = ttk.Frame(card)
        buttons.pack(fill="x", pady=(18, 0))
        ttk.Button(buttons, text="Save", command=save, style="Accent.TButton").pack(side="right")
        ttk.Button(buttons, text="Cancel", command=win.destroy).pack(side="right", padx=8)
        self.root.wait_window(win)
        return result["value"]

    def export_csv(self, default_name, headers, rows):
        path = filedialog.asksaveasfilename(
            title="Save report", defaultextension=".csv", initialfile=default_name,
            filetypes=[("CSV file", "*.csv"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.writer(handle)
                writer.writerow(headers)
                writer.writerows(rows)
            messagebox.showinfo("Report saved", f"Report saved to:\n{path}")
        except OSError as exc:
            messagebox.showerror("Report failed", f"Could not save the report:\n{exc}")

    def launch_file(self, path):
        """Open a stored file with the computer's default application."""
        if not path or not os.path.isfile(path):
            messagebox.showerror("File not found", f"This file is no longer available:\n{path}")
            return
        try:
            open_with_system(path)
        except Exception as exc:
            messagebox.showerror(
                "Cannot open file",
                "The file exists, but your computer could not open it. "
                "Check that an app for this file type (such as a PDF or "
                f"DOCX reader) is installed.\n\nFile: {path}\n\nDetails: {exc}"
            )

    # ------------------------------------------------------------------
    # Login / registration
    # ------------------------------------------------------------------
    def show_login(self):
        self.current_user = None
        self.clear()
        outer = ttk.Frame(self.root, padding=42, style="Card.TFrame")
        outer.pack(expand=True, padx=25, pady=25)
        ttk.Label(outer, text="ASSIGNMENT SUBMISSION TRACKER",
                  style="Title.TLabel").pack(pady=(5, 10))
        ttk.Label(outer, text="A simple place to submit and track your work",
                  style="Subheading.TLabel").pack(pady=(0, 24))

        form = ttk.Frame(outer)
        form.pack()
        ttk.Label(form, text="Email").grid(row=0, column=0, sticky="w", pady=8)
        email = ttk.Entry(form, width=35)
        email.grid(row=0, column=1, pady=8, padx=10)
        ttk.Label(form, text="Password").grid(row=1, column=0, sticky="w", pady=8)
        password = ttk.Entry(form, width=35, show="*")
        password.grid(row=1, column=1, pady=8, padx=10)

        def login():
            mail = email.get().strip().lower()
            pwd = password.get()
            if not mail or not pwd:
                messagebox.showwarning("Missing details", "Enter your email and password.")
                return
            with connect_db() as con:
                row = con.execute(
                    "SELECT user_id,name,email,role,password FROM users WHERE email=?",
                    (mail,)
                ).fetchone()
                if row and verify_password(pwd, row[4]):
                    if is_legacy_hash(row[4]):
                        # Upgrade an old unsalted hash to a salted one.
                        con.execute("UPDATE users SET password=? WHERE user_id=?",
                                    (hash_password(pwd), row[0]))
                else:
                    row = None
            if row:
                self.current_user = {
                    "id": row[0], "name": row[1], "email": row[2], "role": row[3]
                }
                self.show_dashboard()
            else:
                messagebox.showerror(
                    "Login failed",
                    "Email or password not found in the selected database.\n\n"
                    "If you registered in an older copy, check that the old "
                    "assignment_tracker.db file is in the same project folder."
                )

        password.bind("<Return>", lambda event: login())
        ttk.Button(outer, text="Login", command=login,
                   style="Accent.TButton").pack(fill="x", pady=(18, 8))
        ttk.Button(outer, text="Create New Account",
                   command=self.show_register).pack(fill="x")

        demo_box = ttk.LabelFrame(outer, text="Demo Login Details", padding=10)
        demo_box.pack(fill="x", pady=(16, 0))
        ttk.Label(
            demo_box,
            text=("Student: Stud@gmail.com  |  Password: student123\n"
                  "Instructor: Teach@gmail.com  |  Password: teacher123\n"
                  "Admin: vvitu@gmail.com  |  Password: admin123"),
            justify="left",
            style="Subheading.TLabel"
        ).pack(anchor="w")
        ttk.Label(
            demo_box,
            text=("These passwords apply to accounts created by this demo setup. "
                  "If an email already existed in your database, its original password is kept."),
            wraplength=440,
            justify="left"
        ).pack(anchor="w", pady=(6, 0))

    def show_register(self):
        self.clear()
        outer = ttk.Frame(self.root, padding=40, style="Card.TFrame")
        outer.pack(expand=True, padx=25, pady=25)
        ttk.Label(outer, text="CREATE ACCOUNT", style="Title.TLabel").pack(pady=15)
        form = ttk.Frame(outer)
        form.pack()
        entries = {}
        fields = [("Full name", "name"), ("Email", "email"), ("Password", "password")]
        for i, (label, key) in enumerate(fields):
            ttk.Label(form, text=label).grid(row=i, column=0, sticky="w", pady=8)
            ent = ttk.Entry(form, width=35, show="*" if key == "password" else "")
            ent.grid(row=i, column=1, padx=10, pady=8)
            entries[key] = ent

        ttk.Label(form, text="Role").grid(row=3, column=0, sticky="w", pady=8)
        role = ttk.Combobox(form, values=["Student", "Instructor", "Admin"],
                            state="readonly", width=32)
        role.set("Student")
        role.grid(row=3, column=1, padx=10, pady=8)

        def register():
            name = entries["name"].get().strip()
            mail = entries["email"].get().strip().lower()
            pwd = entries["password"].get()
            selected_role = role.get()
            if not name or not mail or not pwd:
                messagebox.showwarning("Missing details", "Please fill in all fields.")
                return
            if "@" not in mail or "." not in mail:
                messagebox.showwarning("Invalid email", "Enter a valid email address.")
                return
            if len(pwd) < 4:
                messagebox.showwarning("Weak password", "Use at least 4 characters for this demo.")
                return
            try:
                with connect_db() as con:
                    con.execute(
                        "INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)",
                        (name, mail, hash_password(pwd), selected_role)
                    )
                messagebox.showinfo("Success", "Account created. You can now log in.")
                self.show_login()
            except sqlite3.IntegrityError:
                messagebox.showerror("Registration failed", "This email is already registered.")

        ttk.Button(outer, text="Register", command=register,
                   style="Accent.TButton").pack(fill="x", pady=15)
        ttk.Button(outer, text="Back to Login", command=self.show_login).pack(fill="x")

    def show_dashboard(self):
        self.clear()
        header = ttk.Frame(self.root, padding=(22, 16), style="Header.TFrame")
        header.pack(fill="x")
        ttk.Label(header, text="Assignment Submission Tracker",
                  style="Header.TLabel").pack(side="left")
        ttk.Label(header, text=f"{self.current_user['name']}  |  {self.current_user['role']}",
                  style="HeaderInfo.TLabel").pack(side="right")
        ttk.Button(header, text="Logout", command=self.show_login,
                   style="Header.TButton").pack(side="right", padx=16)

        # Deadline reminders are created when a student opens the dashboard.
        self.create_deadline_reminders()

        self.tabs = ttk.Notebook(self.root)
        self.tabs.pack(fill="both", expand=True, padx=15, pady=(0, 15))

        if self.current_user["role"] == "Student":
            self.student_tab()
        elif self.current_user["role"] == "Instructor":
            self.instructor_tab()
        else:
            self.admin_tab()
        self.notifications_tab()

    def make_tree(self, parent, columns, headings, widths=None):
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, padx=10, pady=10)
        tree = ttk.Treeview(frame, columns=columns, show="headings")
        for i, col in enumerate(columns):
            tree.heading(col, text=headings[i])
            tree.column(col, width=(widths[i] if widths else 130), anchor="w")
        yscroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        xscroll = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return tree

    # ------------------------------------------------------------------
    # Notifications (deadline reminders, submissions, grade-released alerts)
    # ------------------------------------------------------------------
    def create_deadline_reminders(self):
        if not self.current_user or self.current_user["role"] != "Student":
            return
        user_id = self.current_user["id"]
        today = datetime.now().date()
        last_day = today + timedelta(days=REMINDER_DAYS)
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        try:
            with connect_db() as con:
                due_soon = con.execute("""
                    SELECT a.title,a.due_date FROM assignments a
                    WHERE a.due_date >= ? AND a.due_date <= ?
                      AND NOT EXISTS (
                          SELECT 1 FROM submissions s
                          WHERE s.assignment_id=a.assignment_id AND s.student_id=?
                      )
                """, (today.isoformat(), last_day.isoformat(), user_id)).fetchall()
                for title, due in due_soon:
                    message = f"Reminder: '{title}' is due on {due}. Please submit before the deadline."
                    already = con.execute(
                        "SELECT 1 FROM notifications WHERE user_id=? AND type='Reminder' AND message=?",
                        (user_id, message)
                    ).fetchone()
                    if not already:
                        con.execute(
                            "INSERT INTO notifications(user_id,message,type,sent_at) VALUES(?,?,?,?)",
                            (user_id, message, "Reminder", now)
                        )
        except sqlite3.Error:
            pass  # reminders are a convenience; never block the login

    def notifications_tab(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="Notifications")
        toolbar = ttk.Frame(tab, padding=10)
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="Your notifications", style="Heading.TLabel").pack(side="left")
        ttk.Button(toolbar, text="Refresh", command=self.refresh_notifications).pack(side="right")
        self.notifications_tree = self.make_tree(
            tab, ("message", "type", "sent"),
            ("Message", "Type", "Date and time"), (560, 110, 180)
        )
        self.refresh_notifications()

    def refresh_notifications(self):
        if not hasattr(self, "notifications_tree"):
            return
        for item in self.notifications_tree.get_children():
            self.notifications_tree.delete(item)
        with connect_db() as con:
            rows = con.execute("""
                SELECT message,type,sent_at FROM notifications
                WHERE user_id=? ORDER BY notification_id DESC
            """, (self.current_user["id"],)).fetchall()
        for row in rows:
            self.notifications_tree.insert("", "end", values=row)

    # ------------------------------------------------------------------
    # Student: dashboard, assignments, submission, feedback
    # ------------------------------------------------------------------
    def student_tab(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="Assignments & Submissions")
        toolbar = ttk.Frame(tab, padding=10)
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="Available assignments", style="Heading.TLabel").pack(side="left")
        ttk.Button(toolbar, text="Refresh", command=self.refresh_student_assignments).pack(side="right")

        self.student_status_filter = tk.StringVar(value="All")
        status_box = ttk.Combobox(
            toolbar, textvariable=self.student_status_filter, state="readonly", width=12,
            values=["All", "Pending", "Submitted", "Late", "Graded"]
        )
        status_box.pack(side="right", padx=(4, 12))
        status_box.bind("<<ComboboxSelected>>", lambda event: self.refresh_student_assignments())
        ttk.Label(toolbar, text="Status").pack(side="right")
        self.student_search = tk.StringVar()
        self.student_search.trace_add("write", lambda *args: self.refresh_student_assignments())
        ttk.Entry(toolbar, textvariable=self.student_search, width=22).pack(side="right", padx=(4, 12))
        ttk.Label(toolbar, text="Search").pack(side="right")

        # Dashboard summary: pending / submitted / late / graded work.
        self.student_summary = tk.StringVar()
        ttk.Label(tab, textvariable=self.student_summary,
                  style="Heading.TLabel").pack(anchor="w", padx=12)

        self.assignment_tree = self.make_tree(
            tab, ("id", "title", "course", "due", "max", "status", "grade"),
            ("ID", "Assignment", "Course", "Due date", "Max score", "Status", "Grade"),
            (55, 190, 130, 145, 85, 100, 80)
        )
        actions = ttk.Frame(tab, padding=10)
        actions.pack(fill="x")
        ttk.Button(actions, text="Submit / Resubmit Assignment",
                   command=self.submit_assignment, style="Accent.TButton").pack(side="left")
        ttk.Button(actions, text="View Details",
                   command=self.view_assignment_details).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="Download Resources",
                   command=self.download_resources).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="View Grade & Feedback",
                   command=self.view_feedback).pack(side="left", padx=(8, 0))
        ttk.Button(actions, text="My Submission History",
                   command=self.view_my_history).pack(side="left", padx=(8, 0))
        ttk.Label(actions, text="Select an assignment row first.").pack(side="left", padx=12)
        self.refresh_student_assignments()

    def refresh_student_assignments(self):
        if not hasattr(self, "assignment_tree"):
            return
        for item in self.assignment_tree.get_children():
            self.assignment_tree.delete(item)
        query = f"""
            SELECT a.assignment_id,a.title,COALESCE(c.course_name,'General'),
                   a.due_date,a.max_score,
                   {STATUS_SQL},
                   COALESCE(CAST(g.score AS TEXT),'Not graded')
            FROM assignments a
            LEFT JOIN courses c ON a.course_id=c.course_id
            LEFT JOIN submissions s ON s.assignment_id=a.assignment_id AND s.student_id=?
            LEFT JOIN grades g ON g.submission_id=s.submission_id
            ORDER BY a.due_date
        """
        with connect_db() as con:
            rows = con.execute(query, (self.current_user["id"],)).fetchall()

        counts = {"Pending": 0, "Submitted": 0, "Late": 0, "Graded": 0}
        for row in rows:
            status = row[5]
            if status.startswith("Graded"):
                counts["Graded"] += 1
            elif status in counts:
                counts[status] += 1
        self.student_summary.set(
            f"Pending: {counts['Pending']}    Submitted: {counts['Submitted']}    "
            f"Late: {counts['Late']}    Graded: {counts['Graded']}"
        )

        term = self.student_search.get().strip().lower()
        wanted = self.student_status_filter.get()
        for row in rows:
            if term and term not in f"{row[1]} {row[2]}".lower():
                continue
            if not status_matches(row[5], wanted):
                continue
            self.assignment_tree.insert("", "end", values=row)

    def selected_assignment_id(self):
        selected = self.assignment_tree.selection()
        if not selected:
            messagebox.showwarning("Select assignment", "Select an assignment first.")
            return None
        return int(self.assignment_tree.item(selected[0], "values")[0])

    def view_assignment_details(self):
        assignment_id = self.selected_assignment_id()
        if assignment_id is None:
            return
        with connect_db() as con:
            row = con.execute("""
                SELECT a.title,COALESCE(c.course_name,'General'),a.description,a.due_date,
                       a.max_score,a.allowed_file_types,a.resource_path,COALESCE(u.name,'')
                FROM assignments a
                LEFT JOIN courses c ON a.course_id=c.course_id
                LEFT JOIN users u ON a.instructor_id=u.user_id
                WHERE a.assignment_id=?
            """, (assignment_id,)).fetchone()
        if not row:
            messagebox.showerror("Not found", "This assignment no longer exists.")
            return
        resource = original_file_name(row[6]) if row[6] else "None"
        messagebox.showinfo(
            "Assignment details",
            f"Title: {row[0]}\n"
            f"Course: {row[1]}\n"
            f"Instructor: {row[7] or 'Not recorded'}\n"
            f"Due date: {row[3]}\n"
            f"Maximum score: {row[4]:g}\n"
            f"Allowed file types: {row[5] or 'Any'}\n"
            f"Supporting file: {resource}\n\n"
            f"Instructions:\n{row[2] or 'No description provided.'}"
        )

    def download_resources(self):
        assignment_id = self.selected_assignment_id()
        if assignment_id is None:
            return
        with connect_db() as con:
            row = con.execute(
                "SELECT resource_path FROM assignments WHERE assignment_id=?", (assignment_id,)
            ).fetchone()
        path = row[0] if row else None
        if not path:
            messagebox.showinfo("No resources", "The instructor did not attach a supporting file.")
            return
        if not os.path.isfile(path):
            messagebox.showerror("File not found", "The supporting file is no longer available.")
            return
        name = original_file_name(path)
        destination = filedialog.asksaveasfilename(title="Save assignment resource", initialfile=name)
        if not destination:
            return
        try:
            shutil.copy2(path, destination)
            messagebox.showinfo("Downloaded", f"Saved to:\n{destination}")
        except OSError as exc:
            messagebox.showerror("Download failed", f"Could not save the file:\n{exc}")

    def view_feedback(self):
        assignment_id = self.selected_assignment_id()
        if assignment_id is None:
            return
        with connect_db() as con:
            row = con.execute("""
                SELECT a.title,g.score,a.max_score,g.feedback,g.graded_at,COALESCE(u.name,'')
                FROM submissions s
                JOIN assignments a ON a.assignment_id=s.assignment_id
                LEFT JOIN grades g ON g.submission_id=s.submission_id
                LEFT JOIN users u ON g.graded_by=u.user_id
                WHERE s.assignment_id=? AND s.student_id=?
            """, (assignment_id, self.current_user["id"])).fetchone()
        if not row:
            messagebox.showinfo("Not submitted", "You have not submitted this assignment yet.")
            return
        if row[1] is None:
            messagebox.showinfo("Not graded yet", "Your submission has not been graded yet.")
            return
        messagebox.showinfo(
            "Grade and feedback",
            f"Assignment: {row[0]}\n"
            f"Score: {row[1]:g} / {row[2]:g}\n"
            f"Graded by: {row[5] or 'Instructor'}\n"
            f"Graded at: {row[4]}\n\n"
            f"Feedback:\n{row[3] or 'No written feedback.'}"
        )

    def view_my_history(self):
        assignment_id = self.selected_assignment_id()
        if assignment_id is None:
            return
        with connect_db() as con:
            row = con.execute(
                "SELECT submission_id FROM submissions WHERE assignment_id=? AND student_id=?",
                (assignment_id, self.current_user["id"])
            ).fetchone()
        if not row:
            messagebox.showinfo("Not submitted", "You have not submitted this assignment yet.")
            return
        self.show_version_history(row[0], "My submission history")

    def show_version_history(self, submission_id, heading):
        """Version control: lists every upload made for one submission."""
        win, card = self.make_dialog("Submission versions", 760, 400)
        ttk.Label(card, text=heading, style="Heading.TLabel").pack(anchor="w")
        tree = self.make_tree(
            card, ("version", "submitted", "status", "file"),
            ("Version", "Submitted at", "Status", "File"), (70, 150, 90, 380)
        )
        with connect_db() as con:
            rows = con.execute("""
                SELECT version_no,submitted_at,status,file_path FROM submission_versions
                WHERE submission_id=? ORDER BY version_no DESC
            """, (submission_id,)).fetchall()
        for version_no, submitted_at, status, file_path in rows:
            tree.insert("", "end", values=(version_no, submitted_at, status, original_file_name(file_path)),
                        tags=(file_path,))

        def open_selected():
            selected = tree.selection()
            if not selected:
                messagebox.showwarning("Select version", "Select a version first.", parent=win)
                return
            self.launch_file(tree.item(selected[0], "tags")[0])

        buttons = ttk.Frame(card)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="Open Selected Version", command=open_selected,
                   style="Accent.TButton").pack(side="left")
        ttk.Button(buttons, text="Close", command=win.destroy).pack(side="right")

    def submit_assignment(self):
        assignment_id = self.selected_assignment_id()
        if assignment_id is None:
            return
        with connect_db() as con:
            assignment = con.execute(
                "SELECT title,due_date,allowed_file_types,instructor_id FROM assignments WHERE assignment_id=?",
                (assignment_id,)
            ).fetchone()
        if not assignment:
            return

        path = filedialog.askopenfilename(title="Choose assignment file")
        if not path:
            return
        allowed = [x.strip().lower() for x in (assignment[2] or "").split(",") if x.strip()]
        extension = os.path.splitext(path)[1].lower()
        if allowed and extension not in allowed:
            messagebox.showerror("File type not allowed",
                                 "Allowed file types: " + ", ".join(allowed))
            return

        # Automatic timestamp + late-submission detection.
        submitted_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        status = "Late" if submitted_at > assignment[1] + " 23:59:59" else "Submitted"

        # Keep a copy inside the project folder so the instructor can open it later.
        try:
            stored_path = store_file(
                path, SUBMISSION_DIR,
                f"student_{self.current_user['id']}_assignment_{assignment_id}"
            )
        except OSError as exc:
            messagebox.showerror("Submission failed", f"Could not save a copy of the selected file:\n{exc}")
            return

        with connect_db() as con:
            existing = con.execute(
                "SELECT submission_id FROM submissions WHERE assignment_id=? AND student_id=?",
                (assignment_id, self.current_user["id"])
            ).fetchone()
            if existing:
                submission_id = existing[0]
                con.execute("""
                    UPDATE submissions SET file_path=?,submitted_at=?,status=?
                    WHERE submission_id=?
                """, (stored_path, submitted_at, status, submission_id))
                # A new version needs a fresh review, so the old grade is cleared.
                con.execute("DELETE FROM grades WHERE submission_id=?", (submission_id,))
            else:
                cur = con.execute("""
                    INSERT INTO submissions(assignment_id,student_id,file_path,submitted_at,status)
                    VALUES(?,?,?,?,?)
                """, (assignment_id, self.current_user["id"], stored_path, submitted_at, status))
                submission_id = cur.lastrowid

            version_no = con.execute(
                "SELECT COALESCE(MAX(version_no),0)+1 FROM submission_versions WHERE submission_id=?",
                (submission_id,)
            ).fetchone()[0]
            con.execute("""
                INSERT INTO submission_versions(submission_id,version_no,file_path,submitted_at,status)
                VALUES(?,?,?,?,?)
            """, (submission_id, version_no, stored_path, submitted_at, status))

            con.execute(
                "INSERT INTO notifications(user_id,message,type,sent_at) VALUES(?,?,?,?)",
                (self.current_user["id"],
                 f"Your file for '{assignment[0]}' was submitted (version {version_no}, {status}).",
                 "Submission", submitted_at)
            )
            if assignment[3]:
                con.execute(
                    "INSERT INTO notifications(user_id,message,type,sent_at) VALUES(?,?,?,?)",
                    (assignment[3],
                     f"{self.current_user['name']} submitted '{assignment[0]}' "
                     f"(version {version_no}, {status}).",
                     "Submission", submitted_at)
                )
        messagebox.showinfo("Submission saved", f"Status: {status}\nVersion: {version_no}")
        self.refresh_student_assignments()
        self.refresh_notifications()

    # ------------------------------------------------------------------
    # Instructor
    # ------------------------------------------------------------------
    def instructor_tab(self):
        self.instructor_dashboard_tab()
        self.manage_assignments_tab()
        self.submissions_tab()

    def refresh_instructor_views(self):
        self.refresh_instructor_dashboard()
        self.refresh_my_assignments()
        self.refresh_instructor_submissions()

    # ---- dashboard -----------------------------------------------------
    def instructor_dashboard_tab(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="Dashboard")
        toolbar = ttk.Frame(tab, padding=10)
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="Class-wide submission status", style="Heading.TLabel").pack(side="left")
        ttk.Button(toolbar, text="Export Report (CSV)",
                   command=self.export_instructor_report).pack(side="right")
        ttk.Button(toolbar, text="Refresh",
                   command=self.refresh_instructor_dashboard).pack(side="right", padx=8)
        self.instructor_summary = tk.StringVar()
        ttk.Label(tab, textvariable=self.instructor_summary,
                  style="Subheading.TLabel").pack(anchor="w", padx=12)
        self.dashboard_tree = self.make_tree(
            tab, ("id", "title", "course", "due", "submitted", "late", "graded", "pending"),
            ("ID", "Assignment", "Course", "Due date", "Submissions", "Late", "Graded", "Pending review"),
            (55, 220, 150, 110, 100, 70, 80, 110)
        )
        self.refresh_instructor_dashboard()

    def refresh_instructor_dashboard(self):
        if not hasattr(self, "dashboard_tree"):
            return
        for item in self.dashboard_tree.get_children():
            self.dashboard_tree.delete(item)
        with connect_db() as con:
            rows = con.execute("""
                SELECT a.assignment_id,a.title,COALESCE(c.course_name,'General'),a.due_date,
                       COUNT(s.submission_id),
                       COALESCE(SUM(CASE WHEN s.status='Late' THEN 1 ELSE 0 END),0),
                       COUNT(g.grade_id),
                       COUNT(s.submission_id)-COUNT(g.grade_id)
                FROM assignments a
                LEFT JOIN courses c ON a.course_id=c.course_id
                LEFT JOIN submissions s ON s.assignment_id=a.assignment_id
                LEFT JOIN grades g ON g.submission_id=s.submission_id
                WHERE a.instructor_id=?
                GROUP BY a.assignment_id
                ORDER BY a.due_date
            """, (self.current_user["id"],)).fetchall()
        for row in rows:
            self.dashboard_tree.insert("", "end", values=row)
        total = lambda index: sum(int(r[index]) for r in rows)
        self.instructor_summary.set(
            f"Assignments: {len(rows)}    Submissions: {total(4)}    "
            f"Late: {total(5)}    Graded: {total(6)}    Pending review: {total(7)}"
        )

    def export_instructor_report(self):
        with connect_db() as con:
            rows = con.execute(f"""
                SELECT a.title,COALESCE(c.course_name,'General'),u.name,u.email,s.submitted_at,
                       {STATUS_SQL},COALESCE(CAST(g.score AS TEXT),'Not graded'),a.max_score,
                       COALESCE(g.feedback,'')
                FROM submissions s
                JOIN assignments a ON s.assignment_id=a.assignment_id
                LEFT JOIN courses c ON a.course_id=c.course_id
                JOIN users u ON s.student_id=u.user_id
                LEFT JOIN grades g ON g.submission_id=s.submission_id
                WHERE a.instructor_id=?
                ORDER BY a.title,u.name
            """, (self.current_user["id"],)).fetchall()
        if not rows:
            messagebox.showinfo("No data", "There are no submissions to report yet.")
            return
        self.export_csv(
            f"submission_report_{datetime.now():%Y%m%d}.csv",
            ["Assignment", "Course", "Student", "Email", "Submitted at", "Status",
             "Score", "Out of", "Feedback"],
            rows
        )

    # ---- create / edit / delete assignments --------------------------------
    def get_or_create_course(self, con, course_name, instructor_id):
        row = con.execute(
            "SELECT course_id FROM courses WHERE course_name=? AND instructor_id=?",
            (course_name, instructor_id)
        ).fetchone()
        if row:
            return row[0]
        cur = con.execute(
            "INSERT INTO courses(course_name,instructor_id) VALUES(?,?)",
            (course_name, instructor_id)
        )
        return cur.lastrowid

    def validate_assignment(self, title, due, score_text, types_text, parent=None):
        """Returns (max_score, allowed_types) or None after showing an error."""
        if not title:
            messagebox.showwarning("Missing title", "Enter an assignment title.", parent=parent)
            return None
        try:
            datetime.strptime(due, "%Y-%m-%d")
            max_score = float(score_text)
            if max_score <= 0:
                raise ValueError
        except ValueError:
            messagebox.showerror("Invalid details",
                                 "Enter due date as YYYY-MM-DD and a positive score.", parent=parent)
            return None
        return max_score, normalize_extensions(types_text)

    def manage_assignments_tab(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="Manage Assignments")
        form = ttk.LabelFrame(tab, text="Create assignment", padding=10)
        form.pack(fill="x", padx=10, pady=(10, 0))
        fields = {}
        labels = [
            ("Assignment title", "title"),
            ("Course name", "course"),
            ("Description / instructions", "description"),
            ("Due date (YYYY-MM-DD)", "due"),
            ("Maximum score", "score"),
            ("Allowed extensions (comma separated)", "types")
        ]
        for i, (label, key) in enumerate(labels):
            ttk.Label(form, text=label).grid(row=i, column=0, sticky="w", padx=5, pady=3)
            ent = ttk.Entry(form, width=55)
            ent.grid(row=i, column=1, sticky="ew", padx=5, pady=3)
            fields[key] = ent
        fields["due"].insert(0, datetime.now().strftime("%Y-%m-%d"))
        fields["score"].insert(0, "100")
        fields["types"].insert(0, DEFAULT_FILE_TYPES)
        form.columnconfigure(1, weight=1)

        # Optional supporting file that students can download.
        resource = {"path": None}
        ttk.Label(form, text="Supporting file (optional)").grid(
            row=len(labels), column=0, sticky="w", padx=5, pady=3)
        resource_row = ttk.Frame(form)
        resource_row.grid(row=len(labels), column=1, sticky="w", padx=5, pady=3)
        resource_label = ttk.Label(resource_row, text="No file selected")

        def choose_resource():
            chosen = filedialog.askopenfilename(title="Choose supporting file for students")
            if chosen:
                resource["path"] = chosen
                resource_label.config(text=os.path.basename(chosen))

        def clear_resource():
            resource["path"] = None
            resource_label.config(text="No file selected")

        ttk.Button(resource_row, text="Browse...", command=choose_resource).pack(side="left")
        ttk.Button(resource_row, text="Clear", command=clear_resource).pack(side="left", padx=6)
        resource_label.pack(side="left", padx=6)

        def create_assignment():
            title = fields["title"].get().strip()
            course = fields["course"].get().strip() or "General"
            description = fields["description"].get().strip()
            due = fields["due"].get().strip()
            checked = self.validate_assignment(title, due, fields["score"].get(),
                                               fields["types"].get())
            if checked is None:
                return
            max_score, types = checked
            try:
                stored_resource = None
                if resource["path"]:
                    stored_resource = store_file(resource["path"], RESOURCE_DIR, "resource")
                with connect_db() as con:
                    course_id = self.get_or_create_course(con, course, self.current_user["id"])
                    con.execute("""
                        INSERT INTO assignments(course_id,title,description,due_date,max_score,
                                                 allowed_file_types,instructor_id,resource_path)
                        VALUES(?,?,?,?,?,?,?,?)
                    """, (course_id, title, description, due, max_score, types,
                          self.current_user["id"], stored_resource))
            except (OSError, sqlite3.Error) as exc:
                messagebox.showerror("Could not create assignment", str(exc))
                return
            messagebox.showinfo("Created", "Assignment created successfully.")
            for entry in fields.values():
                entry.delete(0, "end")
            fields["score"].insert(0, "100")
            fields["types"].insert(0, DEFAULT_FILE_TYPES)
            fields["due"].insert(0, datetime.now().strftime("%Y-%m-%d"))
            clear_resource()
            self.refresh_instructor_views()

        ttk.Button(form, text="Create Assignment", command=create_assignment,
                   style="Accent.TButton").grid(row=len(labels) + 1, column=1, sticky="e", pady=6)

        ttk.Label(tab, text="Your assignments", style="Heading.TLabel").pack(
            anchor="w", padx=12, pady=(8, 0))
        actions = ttk.Frame(tab, padding=(10, 6))
        actions.pack(fill="x")
        ttk.Button(actions, text="Edit Selected", command=self.edit_assignment,
                   style="Accent.TButton").pack(side="left")
        ttk.Button(actions, text="Delete Selected", command=self.delete_assignment,
                   style="Danger.TButton").pack(side="left", padx=8)
        ttk.Button(actions, text="Refresh", command=self.refresh_my_assignments).pack(side="left")
        self.my_assignments_tree = self.make_tree(
            tab, ("id", "title", "course", "due", "max", "types", "resource", "subs"),
            ("ID", "Assignment", "Course", "Due date", "Max score", "File types", "Resource", "Submissions"),
            (50, 200, 130, 100, 80, 150, 80, 90)
        )
        self.refresh_my_assignments()

    def refresh_my_assignments(self):
        if not hasattr(self, "my_assignments_tree"):
            return
        for item in self.my_assignments_tree.get_children():
            self.my_assignments_tree.delete(item)
        with connect_db() as con:
            rows = con.execute("""
                SELECT a.assignment_id,a.title,COALESCE(c.course_name,'General'),a.due_date,
                       a.max_score,COALESCE(a.allowed_file_types,''),
                       CASE WHEN COALESCE(a.resource_path,'')<>'' THEN 'Yes' ELSE 'No' END,
                       COUNT(s.submission_id)
                FROM assignments a
                LEFT JOIN courses c ON a.course_id=c.course_id
                LEFT JOIN submissions s ON s.assignment_id=a.assignment_id
                WHERE a.instructor_id=?
                GROUP BY a.assignment_id
                ORDER BY a.due_date DESC
            """, (self.current_user["id"],)).fetchall()
        for row in rows:
            self.my_assignments_tree.insert("", "end", values=row)

    def selected_my_assignment(self):
        selected = self.my_assignments_tree.selection()
        if not selected:
            messagebox.showwarning("Select assignment", "Select an assignment row first.")
            return None
        return self.my_assignments_tree.item(selected[0], "values")

    def edit_assignment(self):
        values = self.selected_my_assignment()
        if not values:
            return
        assignment_id = int(values[0])
        with connect_db() as con:
            row = con.execute("""
                SELECT a.title,COALESCE(c.course_name,'General'),a.description,a.due_date,
                       a.max_score,a.allowed_file_types,a.resource_path
                FROM assignments a LEFT JOIN courses c ON a.course_id=c.course_id
                WHERE a.assignment_id=? AND a.instructor_id=?
            """, (assignment_id, self.current_user["id"])).fetchone()
        if not row:
            messagebox.showerror("Not found", "This assignment could not be found.")
            return

        win, card = self.make_dialog("Edit Assignment", 600, 470)
        ttk.Label(card, text="Edit Assignment", style="Heading.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        labels = [
            ("Assignment title", "title", row[0]),
            ("Course name", "course", row[1]),
            ("Description / instructions", "description", row[2] or ""),
            ("Due date (YYYY-MM-DD)", "due", row[3]),
            ("Maximum score", "score", f"{row[4]:g}"),
            ("Allowed extensions", "types", row[5] or ""),
        ]
        fields = {}
        for i, (label, key, value) in enumerate(labels, start=1):
            ttk.Label(card, text=label).grid(row=i, column=0, sticky="w", pady=4, padx=(0, 8))
            ent = ttk.Entry(card, width=45)
            ent.insert(0, value)
            ent.grid(row=i, column=1, sticky="ew", pady=4)
            fields[key] = ent
        card.columnconfigure(1, weight=1)

        state = {"new": None, "remove": False}
        current_name = original_file_name(row[6]) if row[6] else "No file"
        ttk.Label(card, text="Supporting file").grid(row=7, column=0, sticky="w", pady=4)
        file_row = ttk.Frame(card)
        file_row.grid(row=7, column=1, sticky="w", pady=4)
        file_label = ttk.Label(file_row, text=current_name)

        def choose_new():
            chosen = filedialog.askopenfilename(title="Choose supporting file", parent=win)
            if chosen:
                state["new"], state["remove"] = chosen, False
                file_label.config(text=os.path.basename(chosen))

        def remove_file():
            state["new"], state["remove"] = None, True
            file_label.config(text="No file")

        ttk.Button(file_row, text="Replace...", command=choose_new).pack(side="left")
        ttk.Button(file_row, text="Remove", command=remove_file).pack(side="left", padx=6)
        file_label.pack(side="left", padx=6)

        def save():
            title = fields["title"].get().strip()
            course = fields["course"].get().strip() or "General"
            due = fields["due"].get().strip()
            checked = self.validate_assignment(title, due, fields["score"].get(),
                                               fields["types"].get(), parent=win)
            if checked is None:
                return
            max_score, types = checked
            try:
                resource_path = row[6]
                if state["new"]:
                    resource_path = store_file(state["new"], RESOURCE_DIR, "resource")
                elif state["remove"]:
                    resource_path = None
                with connect_db() as con:
                    course_id = self.get_or_create_course(con, course, self.current_user["id"])
                    con.execute("""
                        UPDATE assignments
                        SET course_id=?,title=?,description=?,due_date=?,max_score=?,
                            allowed_file_types=?,resource_path=?
                        WHERE assignment_id=? AND instructor_id=?
                    """, (course_id, title, fields["description"].get().strip(), due, max_score,
                          types, resource_path, assignment_id, self.current_user["id"]))
            except (OSError, sqlite3.Error) as exc:
                messagebox.showerror("Could not save changes", str(exc), parent=win)
                return
            messagebox.showinfo("Saved", "Assignment updated.", parent=win)
            win.destroy()
            self.refresh_instructor_views()

        buttons = ttk.Frame(card)
        buttons.grid(row=8, column=0, columnspan=2, sticky="e", pady=(16, 0))
        ttk.Button(buttons, text="Cancel", command=win.destroy).pack(side="right")
        ttk.Button(buttons, text="Save Changes", command=save,
                   style="Accent.TButton").pack(side="right", padx=8)

    def delete_assignment(self):
        values = self.selected_my_assignment()
        if not values:
            return
        assignment_id, title, submissions = int(values[0]), values[1], int(values[7])
        warning = (f"Delete '{title}'?")
        if submissions:
            warning += (f"\n\nThis also removes {submissions} student submission(s), "
                        "their grades and version history from the database.")
        if not messagebox.askyesno("Delete assignment", warning, icon="warning"):
            return
        try:
            with connect_db() as con:
                owned = con.execute(
                    "SELECT 1 FROM assignments WHERE assignment_id=? AND instructor_id=?",
                    (assignment_id, self.current_user["id"])
                ).fetchone()
                if not owned:
                    messagebox.showerror("Not allowed", "You can only delete your own assignments.")
                    return
                ids = [r[0] for r in con.execute(
                    "SELECT submission_id FROM submissions WHERE assignment_id=?", (assignment_id,))]
                for submission_id in ids:
                    con.execute("DELETE FROM grades WHERE submission_id=?", (submission_id,))
                    con.execute("DELETE FROM submission_versions WHERE submission_id=?", (submission_id,))
                con.execute("DELETE FROM submissions WHERE assignment_id=?", (assignment_id,))
                con.execute("DELETE FROM assignments WHERE assignment_id=?", (assignment_id,))
        except sqlite3.Error as exc:
            messagebox.showerror("Database error", f"Could not delete the assignment: {exc}")
            return
        self.refresh_instructor_views()

    # ---- submissions ---------------------------------------------------------
    def submissions_tab(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="Submissions")
        toolbar = ttk.Frame(tab, padding=(10, 10, 10, 0))
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="Student submissions", style="Heading.TLabel").pack(side="left")
        self.submission_status_filter = tk.StringVar(value="All")
        status_box = ttk.Combobox(
            toolbar, textvariable=self.submission_status_filter, state="readonly", width=12,
            values=["All", "Submitted", "Late", "Graded"]
        )
        status_box.pack(side="right", padx=(4, 0))
        status_box.bind("<<ComboboxSelected>>", lambda event: self.refresh_instructor_submissions())
        ttk.Label(toolbar, text="Status").pack(side="right")
        self.submission_search = tk.StringVar()
        self.submission_search.trace_add("write", lambda *args: self.refresh_instructor_submissions())
        ttk.Entry(toolbar, textvariable=self.submission_search, width=24).pack(side="right", padx=(4, 12))
        ttk.Label(toolbar, text="Search").pack(side="right")

        # Keep the action buttons ABOVE the submissions table so they remain
        # visible even when the application window is short.
        actions = ttk.Frame(tab, padding=(10, 8))
        actions.pack(fill="x")
        ttk.Button(
            actions, text="Open Submitted File",
            command=self.open_submission_file, style="Accent.TButton"
        ).pack(side="left")
        ttk.Button(
            actions, text="Grade Selected",
            command=self.grade_submission
        ).pack(side="left", padx=8)
        ttk.Button(
            actions, text="Version History",
            command=self.show_selected_history
        ).pack(side="left")
        ttk.Button(
            actions, text="Refresh",
            command=self.refresh_instructor_submissions
        ).pack(side="left", padx=8)

        self.submission_tree = self.make_tree(
            tab, ("sid", "assignment", "student", "email", "file", "submitted", "status", "score", "maximum"),
            ("ID", "Assignment", "Student", "Email", "File path", "Submitted at", "Status", "Score", "Out of"),
            (45, 135, 105, 145, 175, 135, 95, 65, 65)
        )
        self.submission_tree.bind("<Double-1>", lambda event: self.open_submission_file())
        self.refresh_instructor_submissions()

    def refresh_instructor_submissions(self):
        if not hasattr(self, "submission_tree"):
            return
        for item in self.submission_tree.get_children():
            self.submission_tree.delete(item)
        query = f"""
            SELECT s.submission_id,a.title,u.name,u.email,s.file_path,s.submitted_at,{STATUS_SQL},
                   COALESCE(CAST(g.score AS TEXT),'Not graded'),a.max_score
            FROM submissions s
            JOIN assignments a ON s.assignment_id=a.assignment_id
            JOIN users u ON s.student_id=u.user_id
            LEFT JOIN grades g ON g.submission_id=s.submission_id
            WHERE a.instructor_id=?
            ORDER BY s.submitted_at DESC
        """
        with connect_db() as con:
            rows = con.execute(query, (self.current_user["id"],)).fetchall()
        term = self.submission_search.get().strip().lower()
        wanted = self.submission_status_filter.get()
        for row in rows:
            if term and term not in f"{row[1]} {row[2]} {row[3]}".lower():
                continue
            if not status_matches(row[6], wanted):
                continue
            self.submission_tree.insert("", "end", values=row)

    def selected_submission(self):
        selected = self.submission_tree.selection()
        if not selected:
            messagebox.showwarning("Select submission", "Select a submission row first.")
            return None
        return self.submission_tree.item(selected[0], "values")

    def show_selected_history(self):
        row = self.selected_submission()
        if not row:
            return
        self.show_version_history(int(row[0]), f"{row[2]} - {row[1]}")

    def open_submission_file(self):
        row = self.selected_submission()
        if not row:
            return

        submission_id = int(row[0])
        path = str(row[4]).strip() if row[4] else ""

        # Older submissions may still contain a path from before files were
        # copied into the project's submitted_files folder. If it is missing,
        # let the instructor locate the submitted document and repair the path.
        if not path or not os.path.isfile(path):
            messagebox.showinfo(
                "Locate submitted file",
                "The saved file location is unavailable. Please browse to the "
                "student's submitted file on this computer."
            )
            selected_path = filedialog.askopenfilename(
                title="Locate the student's submitted assignment",
                filetypes=[
                    ("Supported documents", "*.pdf *.docx *.doc *.txt"),
                    ("All files", "*.*")
                ]
            )
            if not selected_path:
                return

            try:
                stored_path = store_file(selected_path, SUBMISSION_DIR, f"submission_{submission_id}")
                with connect_db() as con:
                    con.execute(
                        "UPDATE submissions SET file_path=? WHERE submission_id=?",
                        (stored_path, submission_id)
                    )
                    con.execute("""
                        UPDATE submission_versions SET file_path=?
                        WHERE submission_id=? AND version_no=(
                            SELECT MAX(version_no) FROM submission_versions WHERE submission_id=?)
                    """, (stored_path, submission_id, submission_id))
                path = stored_path
                self.refresh_instructor_submissions()
            except (OSError, sqlite3.Error) as exc:
                messagebox.showerror(
                    "File access error",
                    f"Could not store or update the selected file:\n{exc}"
                )
                return

        self.launch_file(path)

    def grade_submission(self):
        row = self.selected_submission()
        if not row:
            return

        submission_id = int(row[0])
        win = tk.Toplevel(self.root)
        win.title("Grade Submission")
        win.geometry("500x560")
        win.minsize(460, 520)
        win.transient(self.root)
        win.grab_set()
        win.configure(bg="#EEF3F7")

        card = ttk.Frame(win, padding=22, style="Card.TFrame")
        card.pack(fill="both", expand=True, padx=14, pady=14)

        ttk.Label(card, text="Grade Assignment", style="Title.TLabel").pack(pady=(4, 12))
        ttk.Label(card, text=f"Assignment: {row[1]}", style="Heading.TLabel").pack(anchor="w")
        ttk.Label(card, text=f"Student: {row[2]}").pack(anchor="w", pady=(4, 12))

        try:
            with connect_db() as con:
                maximum_row = con.execute("""
                    SELECT a.max_score
                    FROM assignments a
                    JOIN submissions s ON s.assignment_id = a.assignment_id
                    WHERE s.submission_id = ?
                """, (submission_id,)).fetchone()
                existing_grade = con.execute("""
                    SELECT score, feedback FROM grades WHERE submission_id = ?
                """, (submission_id,)).fetchone()

            if maximum_row is None:
                messagebox.showerror("Error", "The assignment details could not be found.")
                win.destroy()
                return
            maximum = float(maximum_row[0])
        except sqlite3.Error as exc:
            messagebox.showerror("Database error", f"Could not load grading details: {exc}")
            win.destroy()
            return

        ttk.Label(card, text=f"Marks (maximum: {maximum:g})").pack(anchor="w", pady=(3, 4))
        score_entry = ttk.Entry(card)
        score_entry.pack(fill="x")
        ttk.Label(card, text="Teacher feedback").pack(anchor="w", pady=(12, 4))
        feedback_entry = tk.Text(card, height=5, width=45, font=("Segoe UI", 10),
                                 wrap="word", relief="solid", bd=1)
        feedback_entry.pack(fill="x")

        if existing_grade:
            score_entry.insert(0, str(existing_grade[0]))
            feedback_entry.insert("1.0", existing_grade[1] or "")

        def save_grade():
            raw_score = score_entry.get().strip()
            if not raw_score:
                messagebox.showwarning("Missing marks", "Please enter the student's marks.")
                return
            try:
                score = float(raw_score)
                if score < 0 or score > maximum:
                    messagebox.showerror(
                        "Invalid marks",
                        f"Enter marks between 0 and {maximum:g}."
                    )
                    return
            except ValueError:
                messagebox.showerror("Invalid marks", "Please enter marks as a number.")
                return

            feedback = feedback_entry.get("1.0", "end").strip()
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            try:
                with connect_db() as con:
                    # Use SELECT followed by UPDATE/INSERT for compatibility
                    # with older SQLite versions that do not support UPSERT.
                    grade_row = con.execute(
                        "SELECT grade_id FROM grades WHERE submission_id = ?",
                        (submission_id,)
                    ).fetchone()

                    if grade_row:
                        con.execute("""
                            UPDATE grades
                            SET score = ?, feedback = ?, graded_by = ?, graded_at = ?
                            WHERE submission_id = ?
                        """, (score, feedback, self.current_user["id"], now, submission_id))
                    else:
                        con.execute("""
                            INSERT INTO grades
                            (submission_id, score, feedback, graded_by, graded_at)
                            VALUES (?, ?, ?, ?, ?)
                        """, (submission_id, score, feedback, self.current_user["id"], now))

                    student_row = con.execute(
                        "SELECT student_id FROM submissions WHERE submission_id = ?",
                        (submission_id,)
                    ).fetchone()

                    if student_row:
                        con.execute("""
                            INSERT INTO notifications(user_id, message, type, sent_at)
                            VALUES (?, ?, ?, ?)
                        """, (
                            student_row[0],
                            f"Your assignment '{row[1]}' has been graded. Score: {score:g}/{maximum:g}.",
                            "Grade",
                            now
                        ))

                messagebox.showinfo("Grade saved", "Marks and feedback were saved successfully.")
                win.destroy()
                self.refresh_instructor_views()

            except sqlite3.Error as exc:
                messagebox.showerror("Database error", f"Could not save the grade: {exc}")

        buttons = ttk.Frame(card)
        buttons.pack(fill="x", pady=(12, 0))
        ttk.Button(buttons, text="Save Grade", command=save_grade,
                   style="Accent.TButton").pack(side="right")
        ttk.Button(buttons, text="Cancel", command=win.destroy).pack(side="right", padx=8)

    # ------------------------------------------------------------------
    # Admin: users, courses, system monitoring, reports, backup / recovery
    # ------------------------------------------------------------------
    def admin_tab(self):
        self.admin_users_tab()
        self.admin_courses_tab()
        self.admin_monitor_tab()

    # ---- users --------------------------------------------------------------
    def admin_users_tab(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="Admin - Users")
        ttk.Label(tab, text="Registered users", style="Heading.TLabel").pack(anchor="w", padx=12, pady=10)
        self.users_tree = self.make_tree(
            tab, ("id", "name", "email", "role"),
            ("User ID", "Name", "Email", "Role"), (80, 220, 300, 120)
        )
        actions = ttk.Frame(tab)
        actions.pack(fill="x", padx=12, pady=8)
        ttk.Button(actions, text="Change Role", command=self.change_user_role,
                   style="Accent.TButton").pack(side="left")
        ttk.Button(actions, text="Delete User", command=self.delete_user,
                   style="Danger.TButton").pack(side="left", padx=8)
        ttk.Button(actions, text="Refresh Users", command=self.refresh_users).pack(side="right")
        self.refresh_users()

    def refresh_users(self):
        if not hasattr(self, "users_tree"):
            return
        for item in self.users_tree.get_children():
            self.users_tree.delete(item)
        with connect_db() as con:
            rows = con.execute("SELECT user_id,name,email,role FROM users ORDER BY user_id").fetchall()
        for row in rows:
            self.users_tree.insert("", "end", values=row)

    def selected_user(self):
        selected = self.users_tree.selection()
        if not selected:
            messagebox.showwarning("Select user", "Select a user row first.")
            return None
        return self.users_tree.item(selected[0], "values")

    @staticmethod
    def user_owns_content(con, user_id):
        assignments = con.execute(
            "SELECT COUNT(*) FROM assignments WHERE instructor_id=?", (user_id,)).fetchone()[0]
        courses = con.execute(
            "SELECT COUNT(*) FROM courses WHERE instructor_id=?", (user_id,)).fetchone()[0]
        return assignments, courses

    def change_user_role(self):
        values = self.selected_user()
        if not values:
            return
        user_id, name, current_role = int(values[0]), values[1], values[3]
        if user_id == self.current_user["id"]:
            messagebox.showwarning("Not allowed", "You cannot change your own role.")
            return
        new_role = self.ask_choice("Change role", f"New role for {name}",
                                   ["Student", "Instructor", "Admin"], current_role)
        if not new_role or new_role == current_role:
            return
        with connect_db() as con:
            if current_role == "Instructor":
                assignments, courses = self.user_owns_content(con, user_id)
                if assignments or courses:
                    messagebox.showerror(
                        "Cannot change role",
                        "This instructor still owns courses or assignments. "
                        "Reassign or delete them first."
                    )
                    return
            con.execute("UPDATE users SET role=? WHERE user_id=?", (new_role, user_id))
        self.refresh_users()

    def delete_user(self):
        values = self.selected_user()
        if not values:
            return
        user_id, name = int(values[0]), values[1]
        if user_id == self.current_user["id"]:
            messagebox.showwarning("Not allowed", "You cannot delete your own account.")
            return
        with connect_db() as con:
            assignments, courses = self.user_owns_content(con, user_id)
            if assignments or courses:
                messagebox.showerror(
                    "Cannot delete user",
                    "This user still owns courses or assignments. "
                    "Reassign or delete them first."
                )
                return
        if not messagebox.askyesno(
            "Delete user",
            f"Delete {name}?\n\nTheir submissions, grades, version history and "
            "notifications will also be removed.", icon="warning"
        ):
            return
        try:
            with connect_db() as con:
                ids = [r[0] for r in con.execute(
                    "SELECT submission_id FROM submissions WHERE student_id=?", (user_id,))]
                for submission_id in ids:
                    con.execute("DELETE FROM grades WHERE submission_id=?", (submission_id,))
                    con.execute("DELETE FROM submission_versions WHERE submission_id=?", (submission_id,))
                con.execute("DELETE FROM submissions WHERE student_id=?", (user_id,))
                con.execute("DELETE FROM notifications WHERE user_id=?", (user_id,))
                con.execute("DELETE FROM users WHERE user_id=?", (user_id,))
        except sqlite3.Error as exc:
            messagebox.showerror("Database error", f"Could not delete the user: {exc}")
            return
        self.refresh_users()

    # ---- courses ------------------------------------------------------------
    def admin_courses_tab(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="Admin - Courses")
        ttk.Label(tab, text="Courses", style="Heading.TLabel").pack(anchor="w", padx=12, pady=10)
        actions = ttk.Frame(tab)
        actions.pack(fill="x", padx=12)
        ttk.Button(actions, text="Add Course", command=lambda: self.course_dialog(),
                   style="Accent.TButton").pack(side="left")
        ttk.Button(actions, text="Edit Course",
                   command=self.edit_selected_course).pack(side="left", padx=8)
        ttk.Button(actions, text="Delete Course", command=self.delete_course,
                   style="Danger.TButton").pack(side="left")
        ttk.Button(actions, text="Refresh", command=self.refresh_courses).pack(side="right")
        self.courses_tree = self.make_tree(
            tab, ("id", "name", "instructor", "assignments"),
            ("Course ID", "Course name", "Instructor", "Assignments"), (90, 300, 250, 110)
        )
        self.refresh_courses()

    def refresh_courses(self):
        if not hasattr(self, "courses_tree"):
            return
        for item in self.courses_tree.get_children():
            self.courses_tree.delete(item)
        with connect_db() as con:
            rows = con.execute("""
                SELECT c.course_id,c.course_name,COALESCE(u.name,'Unassigned'),COUNT(a.assignment_id)
                FROM courses c
                LEFT JOIN users u ON c.instructor_id=u.user_id
                LEFT JOIN assignments a ON a.course_id=c.course_id
                GROUP BY c.course_id ORDER BY c.course_id
            """).fetchall()
        for row in rows:
            self.courses_tree.insert("", "end", values=row)

    def edit_selected_course(self):
        selected = self.courses_tree.selection()
        if not selected:
            messagebox.showwarning("Select course", "Select a course row first.")
            return
        self.course_dialog(int(self.courses_tree.item(selected[0], "values")[0]))

    def course_dialog(self, course_id=None):
        with connect_db() as con:
            instructors = con.execute(
                "SELECT user_id,name FROM users WHERE role='Instructor' ORDER BY name").fetchall()
            current = None
            if course_id is not None:
                current = con.execute(
                    "SELECT course_name,instructor_id FROM courses WHERE course_id=?",
                    (course_id,)).fetchone()
                if not current:
                    messagebox.showerror("Not found", "This course no longer exists.")
                    return
        options = ["Unassigned"] + [f"{uid} - {uname}" for uid, uname in instructors]
        win, card = self.make_dialog("Edit Course" if course_id else "Add Course", 440, 280)
        ttk.Label(card, text="Course name").pack(anchor="w")
        name_entry = ttk.Entry(card)
        name_entry.pack(fill="x", pady=(2, 10))
        ttk.Label(card, text="Instructor").pack(anchor="w")
        instructor_box = ttk.Combobox(card, values=options, state="readonly")
        instructor_box.pack(fill="x", pady=(2, 10))
        instructor_box.set("Unassigned")
        if current:
            name_entry.insert(0, current[0])
            for option in options[1:]:
                if option.startswith(f"{current[1]} - "):
                    instructor_box.set(option)

        def save():
            course_name = name_entry.get().strip()
            if not course_name:
                messagebox.showwarning("Missing name", "Enter a course name.", parent=win)
                return
            choice = instructor_box.get()
            instructor_id = None if choice == "Unassigned" else int(choice.split(" - ")[0])
            with connect_db() as con:
                if course_id is None:
                    con.execute("INSERT INTO courses(course_name,instructor_id) VALUES(?,?)",
                                (course_name, instructor_id))
                else:
                    con.execute("UPDATE courses SET course_name=?,instructor_id=? WHERE course_id=?",
                                (course_name, instructor_id, course_id))
            win.destroy()
            self.refresh_courses()

        buttons = ttk.Frame(card)
        buttons.pack(fill="x", pady=(12, 0))
        ttk.Button(buttons, text="Save", command=save, style="Accent.TButton").pack(side="right")
        ttk.Button(buttons, text="Cancel", command=win.destroy).pack(side="right", padx=8)

    def delete_course(self):
        selected = self.courses_tree.selection()
        if not selected:
            messagebox.showwarning("Select course", "Select a course row first.")
            return
        values = self.courses_tree.item(selected[0], "values")
        course_id, name, assignment_count = int(values[0]), values[1], int(values[3])
        if assignment_count:
            messagebox.showerror(
                "Cannot delete course",
                f"'{name}' still has {assignment_count} assignment(s). Delete them first."
            )
            return
        if not messagebox.askyesno("Delete course", f"Delete course '{name}'?", icon="warning"):
            return
        with connect_db() as con:
            con.execute("DELETE FROM courses WHERE course_id=?", (course_id,))
        self.refresh_courses()

    # ---- monitoring, reports, backup ---------------------------------------
    def admin_monitor_tab(self):
        tab = ttk.Frame(self.tabs)
        self.tabs.add(tab, text="Admin - Monitor & Reports")
        toolbar = ttk.Frame(tab, padding=10)
        toolbar.pack(fill="x")
        ttk.Label(toolbar, text="System activity", style="Heading.TLabel").pack(side="left")
        ttk.Button(toolbar, text="Restore Backup", command=self.restore_database).pack(side="right")
        ttk.Button(toolbar, text="Backup Database",
                   command=self.backup_database).pack(side="right", padx=8)
        ttk.Button(toolbar, text="Export System Report (CSV)",
                   command=self.export_system_report).pack(side="right")
        ttk.Button(toolbar, text="Refresh",
                   command=self.refresh_monitor).pack(side="right", padx=8)
        self.metrics_tree = self.make_tree(
            tab, ("metric", "value"), ("Metric", "Value"), (300, 120))
        self.metrics_tree.master.pack_configure(expand=False)
        self.metrics_tree.configure(height=8)
        ttk.Label(tab, text="Recent activity", style="Heading.TLabel").pack(anchor="w", padx=12)
        self.activity_tree = self.make_tree(
            tab, ("when", "user", "type", "message"),
            ("Date and time", "User", "Type", "Event"), (150, 140, 90, 520)
        )
        self.refresh_monitor()

    def refresh_monitor(self):
        if not hasattr(self, "metrics_tree"):
            return
        for tree in (self.metrics_tree, self.activity_tree):
            for item in tree.get_children():
                tree.delete(item)
        with connect_db() as con:
            def count(sql):
                return con.execute(sql).fetchone()[0]
            metrics = [
                ("Registered users", count("SELECT COUNT(*) FROM users")),
                ("   Students / Instructors / Admins",
                 " / ".join(str(count(f"SELECT COUNT(*) FROM users WHERE role='{r}'"))
                            for r in ("Student", "Instructor", "Admin"))),
                ("Courses", count("SELECT COUNT(*) FROM courses")),
                ("Assignments", count("SELECT COUNT(*) FROM assignments")),
                ("Submissions", count("SELECT COUNT(*) FROM submissions")),
                ("   Late submissions", count("SELECT COUNT(*) FROM submissions WHERE status='Late'")),
                ("   Graded", count("SELECT COUNT(*) FROM grades")),
                ("   Awaiting grading", count(
                    "SELECT COUNT(*) FROM submissions s "
                    "WHERE NOT EXISTS (SELECT 1 FROM grades g WHERE g.submission_id=s.submission_id)")),
            ]
            activity = con.execute("""
                SELECT n.sent_at,COALESCE(u.name,'Unknown'),COALESCE(n.type,''),n.message
                FROM notifications n LEFT JOIN users u ON n.user_id=u.user_id
                ORDER BY n.notification_id DESC LIMIT 50
            """).fetchall()
        for metric in metrics:
            self.metrics_tree.insert("", "end", values=metric)
        for row in activity:
            self.activity_tree.insert("", "end", values=row)

    def export_system_report(self):
        with connect_db() as con:
            rows = con.execute(f"""
                SELECT COALESCE(c.course_name,'General'),a.title,COALESCE(i.name,''),
                       u.name,u.email,s.submitted_at,{STATUS_SQL},
                       COALESCE(CAST(g.score AS TEXT),'Not graded'),a.max_score
                FROM submissions s
                JOIN assignments a ON s.assignment_id=a.assignment_id
                LEFT JOIN courses c ON a.course_id=c.course_id
                LEFT JOIN users i ON a.instructor_id=i.user_id
                JOIN users u ON s.student_id=u.user_id
                LEFT JOIN grades g ON g.submission_id=s.submission_id
                ORDER BY c.course_name,a.title,u.name
            """).fetchall()
        if not rows:
            messagebox.showinfo("No data", "There are no submissions to report yet.")
            return
        self.export_csv(
            f"system_report_{datetime.now():%Y%m%d}.csv",
            ["Course", "Assignment", "Instructor", "Student", "Email", "Submitted at",
             "Status", "Score", "Out of"],
            rows
        )

    def backup_database(self):
        destination = filedialog.asksaveasfilename(
            title="Save database backup", defaultextension=".db",
            initialfile=f"assignment_tracker_backup_{datetime.now():%Y%m%d_%H%M%S}.db",
            filetypes=[("SQLite database", "*.db"), ("All files", "*.*")]
        )
        if not destination:
            return
        if os.path.abspath(destination) == os.path.abspath(DB_NAME):
            messagebox.showerror("Backup failed", "Choose a different file from the live database.")
            return
        source = target = None
        try:
            source = connect_db()
            target = sqlite3.connect(destination)
            source.backup(target)
            messagebox.showinfo(
                "Backup complete",
                f"Database backup saved to:\n{destination}\n\n"
                "Uploaded files stay in the 'submitted_files' and 'assignment_resources' "
                "folders - copy those folders too for a full backup."
            )
        except (sqlite3.Error, OSError) as exc:
            messagebox.showerror("Backup failed", f"Could not create the backup:\n{exc}")
        finally:
            for connection in (source, target):
                if connection is not None:
                    connection.close()

    def restore_database(self):
        backup_file = filedialog.askopenfilename(
            title="Choose a backup to restore",
            filetypes=[("SQLite database", "*.db"), ("All files", "*.*")]
        )
        if not backup_file:
            return
        if os.path.abspath(backup_file) == os.path.abspath(DB_NAME):
            messagebox.showerror("Restore failed", "That is the live database. Choose a backup copy.")
            return
        source = target = safety = None
        try:
            source = sqlite3.connect(backup_file)
            tables = {r[0] for r in source.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"users", "assignments", "submissions", "grades"} <= tables:
                messagebox.showerror("Restore failed",
                                     "This file is not an Assignment Submission Tracker backup.")
                return
            if not messagebox.askyesno(
                "Restore backup",
                "Restoring replaces ALL current data with the backup.\n"
                "A safety copy of the current database is saved first.\n\nContinue?",
                icon="warning"
            ):
                return
            os.makedirs(BACKUP_DIR, exist_ok=True)
            safety_path = os.path.join(
                BACKUP_DIR, f"before_restore_{datetime.now():%Y%m%d_%H%M%S}.db")
            current = connect_db()
            safety = sqlite3.connect(safety_path)
            current.backup(safety)
            safety.close()
            safety = None
            current.close()
            target = connect_db()
            source.backup(target)
        except (sqlite3.Error, OSError) as exc:
            messagebox.showerror("Restore failed", f"Could not restore the backup:\n{exc}")
            return
        finally:
            for connection in (source, target, safety):
                if connection is not None:
                    connection.close()
        initialize_database()  # upgrade older backups to the current layout
        messagebox.showinfo("Restore complete",
                            "The backup was restored. Please log in again.\n\n"
                            f"A copy of the previous data was saved in:\n{BACKUP_DIR}")
        self.show_login()


if __name__ == "__main__":
    initialize_database()
    create_demo_accounts()
    root = tk.Tk()
    app = AssignmentTracker(root)
    root.mainloop()
