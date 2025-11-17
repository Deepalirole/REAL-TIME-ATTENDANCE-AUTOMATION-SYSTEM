# final_with_otp.py
# Automated Attendance System with OTP, Supabase & Modern Tkinter UI

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

import cv2
import os
import csv
import numpy as np
from PIL import Image
import pandas as pd
import datetime
import time
import smtplib

from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
from email.message import EmailMessage

from supabase import create_client, Client

import sqlite3
import secrets
import hashlib
import ssl

from dotenv import load_dotenv
from email_validator import validate_email, EmailNotValidError


# ===================== ENV & SUPABASE SETUP =====================

# ===================== ENV & SUPABASE SETUP =====================

# We already imported load_dotenv and os at the top.
# Just load .env from the current working directory (same as test_env.py).
load_dotenv(override=True)

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

# Debug prints – you can remove these later
print("DEBUG SUPABASE_URL:", SUPABASE_URL)
print("DEBUG SUPABASE_KEY length:", len(SUPABASE_KEY) if SUPABASE_KEY else 0)

supabase: Client | None = None
if SUPABASE_URL and SUPABASE_KEY:
    try:
        supabase = create_client(SUPABASE_URL, SUPABASE_KEY)
        print("Supabase client created.")
    except Exception as e:
        print("Could not create Supabase client:", e)
        supabase = None
else:
    print("Supabase not configured (SUPABASE_URL / SUPABASE_KEY missing).")

# Email config from .env
EMAIL_ADDRESS = os.getenv("EMAIL_ADDRESS")
EMAIL_PASSWORD = os.getenv("EMAIL_PASSWORD")
OTP_EXPIRY_MINUTES = int(os.getenv("OTP_EXPIRY_MINUTES", "10"))

print("DEBUG EMAIL_ADDRESS:", EMAIL_ADDRESS)
print("DEBUG EMAIL_PASSWORD length:", len(EMAIL_PASSWORD) if EMAIL_PASSWORD else 0)


# ===================== SUPABASE ATTENDANCE UPLOAD =====================

def upload_attendance_to_supabase(student_id, name, timestamp):
    """
    Upload a single attendance entry to Supabase.
    If Supabase is not configured, it just prints a warning.
    """
    if supabase is None:
        print("[Supabase] Skipped upload (not configured).")
        return

    try:
        date_part, time_part = timestamp.split()
        data = {
            "id": str(student_id),
            "name": name,
            "date": date_part,
            "time": time_part,
            "status": "Present"
        }
        supabase.table("attendance").insert(data).execute()
        print(f"[Supabase] Uploaded: {name} at {timestamp}")
    except Exception as e:
        print("[Supabase] Upload failed:", e)


# ===================== OTP MANAGER =====================

class OTPManager:
    def __init__(self, db_path="otp_store.db"):
        if not EMAIL_ADDRESS or not EMAIL_PASSWORD:
            raise RuntimeError(
                "Please set EMAIL_ADDRESS and EMAIL_PASSWORD in .env (Gmail App Password)."
            )
        self.db_path = db_path
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._create_tables()

    def _create_tables(self):
        cur = self.conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS email_otps (
                rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT,
                otp_hash TEXT,
                salt TEXT,
                expires_at TEXT,
                attempts INTEGER DEFAULT 0,
                consumed INTEGER DEFAULT 0,
                created_at TEXT
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS verified_emails (
                email TEXT PRIMARY KEY,
                verified_at TEXT
            )
        """)
        self.conn.commit()

    def _hash_otp(self, otp, salt):
        return hashlib.sha256((otp + salt).encode()).hexdigest()

    def _send_email_smtp(self, to_email, otp):
        msg = EmailMessage()
        msg["Subject"] = "Your Attendance App OTP"
        msg["From"] = EMAIL_ADDRESS
        msg["To"] = to_email
        msg.set_content(
            f"Your verification OTP is: {otp}\n"
            f"It expires in {OTP_EXPIRY_MINUTES} minutes."
        )

        context = ssl.create_default_context()
        with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context) as smtp:
            smtp.login(EMAIL_ADDRESS, EMAIL_PASSWORD)
            smtp.send_message(msg)

    def create_and_send_otp(self, email):
        """Generate OTP, persist hashed, send email. Returns True on success."""
        try:
            otp = f"{secrets.randbelow(10**6):06d}"
            salt = secrets.token_hex(8)
            otp_hash = self._hash_otp(otp, salt)
            now = datetime.datetime.utcnow()
            expires_at = (now + datetime.timedelta(minutes=OTP_EXPIRY_MINUTES)).isoformat()

            cur = self.conn.cursor()
            cur.execute(
                """
                INSERT INTO email_otps
                    (email, otp_hash, salt, expires_at, attempts, consumed, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (email, otp_hash, salt, expires_at, 0, 0, now.isoformat())
            )
            self.conn.commit()

            # send email
            self._send_email_smtp(email, otp)
            return True
        except Exception as e:
            print("Error creating/sending OTP:", e)
            return False

    def verify_otp(self, email, otp_input, max_attempts=5):
        """
        Verify OTP — return (True, message) on success, (False, message) otherwise.
        message in {'verified','invalid_otp','expired','too_many_attempts',...}
        """
        cur = self.conn.cursor()
        cur.execute("""
            SELECT rowid, otp_hash, salt, expires_at, attempts, consumed
            FROM email_otps
            WHERE email=?
            ORDER BY created_at DESC
            """, (email,))
        row = cur.fetchone()
        if not row:
            return False, "no_otp_found"

        rowid, otp_hash, salt, expires_at, attempts, consumed = row
        if consumed:
            return False, "otp_already_used"

        # check expiry
        try:
            expires_dt = datetime.datetime.fromisoformat(expires_at)
        except Exception:
            cur.execute("UPDATE email_otps SET consumed=1 WHERE rowid=?", (rowid,))
            self.conn.commit()
            return False, "expired"

        if datetime.datetime.utcnow() > expires_dt:
            cur.execute("UPDATE email_otps SET consumed=1 WHERE rowid=?", (rowid,))
            self.conn.commit()
            return False, "expired"

        # increment attempts
        attempts = attempts + 1
        cur.execute("UPDATE email_otps SET attempts=? WHERE rowid=?", (attempts, rowid))
        self.conn.commit()
        if attempts > max_attempts:
            cur.execute("UPDATE email_otps SET consumed=1 WHERE rowid=?", (rowid,))
            self.conn.commit()
            return False, "too_many_attempts"

        # verify hash
        if self._hash_otp(otp_input, salt) == otp_hash:
            cur.execute("UPDATE email_otps SET consumed=1 WHERE rowid=?", (rowid,))
            cur.execute(
                "INSERT OR REPLACE INTO verified_emails (email, verified_at) VALUES (?, ?)",
                (email, datetime.datetime.utcnow().isoformat())
            )
            self.conn.commit()
            return True, "verified"

        return False, "invalid_otp"

    def is_verified(self, email):
        cur = self.conn.cursor()
        cur.execute("SELECT email FROM verified_emails WHERE email=?", (email,))
        return cur.fetchone() is not None

    def cleanup_expired(self):
        cur = self.conn.cursor()
        cur.execute(
            "DELETE FROM email_otps WHERE consumed=1 OR expires_at < ?",
            (datetime.datetime.utcnow().isoformat(),)
        )
        self.conn.commit()


# global OTP manager instance
otp_manager = OTPManager()


# ===================== MAIN ATTENDANCE UI =====================

class AttendanceManagementSystem:
    """
    This window is the 'Register / Track Session' screen:
    - Name, USN/ID, Mobile / Gmail
    - Take Image, Train Image, Track Session, Quit
    """

    def __init__(self, master):
        self.window = master
        self.window.title("Automated Attendance System - Register / Track")
        self.window.geometry("960x600")
        self.window.minsize(900, 540)
        self.window.configure(background="#0b2648")  # deep blue

        # ttk styling
        self.style = ttk.Style()
        self.style.theme_use('clam')

        self.style.configure(
            "Main.TLabel",
            background="#0b2648",
            foreground="white",
            font=("Segoe UI", 14)
        )
        self.style.configure(
            "Title.TLabel",
            background="#0b2648",
            foreground="white",
            font=("Segoe UI", 24, "bold")
        )
        self.style.configure(
            "CardTitle.TLabel",
            background="#fdfdfd",
            foreground="#2c3e50",
            font=("Segoe UI", 18, "bold")
        )
        self.style.configure(
            "CardText.TLabel",
            background="#fdfdfd",
            foreground="#555555",
            font=("Segoe UI", 11)
        )
        self.style.configure(
            "TEntry",
            padding=4,
            font=("Segoe UI", 11)
        )

        self.create_widgets()

    def create_widgets(self):
        # Background frame
        bg_frame = tk.Frame(self.window, bg="#0b2648")
        bg_frame.pack(fill=tk.BOTH, expand=True)

        # Title section
        title_container = tk.Frame(bg_frame, bg="#0b2648")
        title_container.pack(fill=tk.X, pady=(25, 10))

        title_label = ttk.Label(
            title_container,
            text="Automated Attendance System",
            style="Title.TLabel"
        )
        title_label.pack()

        subtitle = ttk.Label(
            title_container,
            text="Register New Student  •  Capture & Train  •  Track Session",
            style="Main.TLabel",
            font=("Segoe UI", 11)
        )
        subtitle.pack(pady=(8, 0))

        # Center card
        card_outer = tk.Frame(bg_frame, bg="#0b2648")
        card_outer.pack(expand=True)

        card = tk.Frame(
            card_outer,
            bg="#fdfdfd",
            bd=0,
            highlightthickness=0,
            padx=40,
            pady=30
        )
        card.pack()

        # Card header
        card_title = ttk.Label(
            card,
            text="Register New Student",
            style="CardTitle.TLabel"
        )
        card_title.pack(anchor="center", pady=(0, 10))

        card_desc = ttk.Label(
            card,
            text="Enter student details, capture face images and train the model.",
            style="CardText.TLabel"
        )
        card_desc.pack(anchor="center", pady=(0, 15))

        # Form
        form = tk.Frame(card, bg="#fdfdfd")
        form.pack(fill=tk.X, pady=(5, 10))

        # Name
        ttk.Label(form, text="Name", style="CardText.TLabel").grid(
            row=0, column=0, sticky="w", padx=(0, 10), pady=6
        )
        self.txt2 = ttk.Entry(form, width=35)
        self.txt2.grid(row=0, column=1, pady=6, sticky="ew")

        # USN / ID
        ttk.Label(form, text="USN / ID", style="CardText.TLabel").grid(
            row=1, column=0, sticky="w", padx=(0, 10), pady=6
        )
        self.txt = ttk.Entry(form, width=35)
        self.txt.grid(row=1, column=1, pady=6, sticky="ew")

        # Email / Mobile
        ttk.Label(form, text="Gmail", style="CardText.TLabel").grid(
            row=2, column=0, sticky="w", padx=(0, 10), pady=6
        )
        self.email_entry = ttk.Entry(form, width=35)
        self.email_entry.grid(row=2, column=1, pady=6, sticky="ew")

        form.columnconfigure(1, weight=1)

        # Status label (OTP / validation messages)
        self.message = tk.Label(
            card,
            text="",
            bg="#fdfdfd",
            fg="#c0392b",
            font=("Segoe UI", 10, "italic"),
            wraplength=400,
            justify="center"
        )
        self.message.pack(pady=(5, 5))

        # Buttons row
        btn_frame = tk.Frame(card, bg="#fdfdfd")
        btn_frame.pack(fill=tk.X, pady=(10, 0))

        def make_button(parent, text, command, green=True):
            if green:
                bg_color = "#27ae60"
                active_bg = "#219150"
            else:
                bg_color = "#e74c3c"
                active_bg = "#c0392b"
            return tk.Button(
                parent,
                text=text,
                command=command,
                font=("Segoe UI", 11, "bold"),
                bg=bg_color,
                fg="white",
                activebackground=active_bg,
                activeforeground="white",
                bd=0,
                padx=18,
                pady=6,
                cursor="hand2"
            )

        take_btn = make_button(btn_frame, "Take Image", self.TakeImages)
        train_btn = make_button(btn_frame, "Train Image", self.TrainImages)
        track_btn = make_button(btn_frame, "Track Session", self.TrackImages)
        quit_btn = make_button(btn_frame, "Quit", self.window.destroy, green=False)

        take_btn.grid(row=0, column=0, padx=5, pady=5)
        train_btn.grid(row=0, column=1, padx=5, pady=5)
        track_btn.grid(row=0, column=2, padx=5, pady=5)
        quit_btn.grid(row=0, column=3, padx=5, pady=5)

        # Second message area (for attendance dataframe text)
        self.message2 = tk.Label(
            bg_frame,
            text="",
            bg="#0b2648",
            fg="white",
            font=("Segoe UI", 10),
            wraplength=900,
            justify="left"
        )
        self.message2.pack(side=tk.BOTTOM, pady=(0, 15))

    # ========== Helper & Main Functions ==========

    def is_number(self, s):
        try:
            float(s)
            return True
        except ValueError:
            return False

    def TakeImages(self):
        Id = self.txt.get().strip()
        name = self.txt2.get().strip()
        if not (self.is_number(Id) and name.replace(" ", "").isalpha()):
            self.message.config(text="Enter valid numeric USN/ID and alphabetical Name.")
            return

        email_address = self.email_entry.get().strip().lower()
        if not email_address:
            self.message.config(text="Enter an email address / Gmail for OTP verification.")
            return

        # validate basic email format (if it looks like email)
        if "@" in email_address:
            try:
                validate_email(email_address)
            except EmailNotValidError:
                self.message.config(text="Enter a valid email address.")
                return

        # OTP flow
        if not otp_manager.is_verified(email_address):
            sent = otp_manager.create_and_send_otp(email_address)
            if not sent:
                self.message.config(text="Failed to send OTP. Check SMTP / internet.")
                return

            attempts_left = 5
            verified = False
            while attempts_left > 0 and not verified:
                user_otp = simpledialog.askstring(
                    "OTP Verification",
                    f"Enter the 6-digit OTP sent to {email_address}\n"
                    f"(Attempts left: {attempts_left})",
                    parent=self.window
                )
                if user_otp is None:
                    self.message.config(text="OTP verification cancelled.")
                    return

                ok, msg = otp_manager.verify_otp(email_address, user_otp.strip())
                if ok:
                    verified = True
                    break
                else:
                    attempts_left -= 1
                    if msg == "expired":
                        messagebox.showwarning(
                            "OTP Expired",
                            "OTP expired. A new OTP will be sent."
                        )
                        sent = otp_manager.create_and_send_otp(email_address)
                        if not sent:
                            self.message.config(text="Failed to resend OTP.")
                            return
                        attempts_left = 5
                    elif msg == "too_many_attempts":
                        messagebox.showerror(
                            "Locked",
                            "Too many attempts. Please try again later."
                        )
                        return
                    else:
                        messagebox.showerror(
                            "Invalid OTP",
                            "The OTP you entered is invalid. Try again."
                        )

            if not verified:
                self.message.config(text="Email verification failed. Cannot proceed.")
                return
            else:
                self.message.config(
                    text=f"Email {email_address} verified. Proceeding to capture images..."
                )
        else:
            self.message.config(
                text=f"Email {email_address} already verified. Proceeding to capture images..."
            )

        # ---- Capture face images ----
        cam = cv2.VideoCapture(1)  # use 0 if your main camera is at index 0
        detector = cv2.CascadeClassifier("haarcascade_frontalface_default.xml")
        sampleNum = 0

        os.makedirs("TrainingImage", exist_ok=True)
        os.makedirs("StudentDetails", exist_ok=True)

        while True:
            ret, img = cam.read()
            if not ret:
                self.message.config(text="Camera not available.")
                break

            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            faces = detector.detectMultiScale(gray, 1.3, 5)

            for x, y, w, h in faces:
                sampleNum += 1
                cv2.imwrite(
                    f"TrainingImage/{name}.{Id}.{sampleNum}.jpg",
                    gray[y:y + h, x:x + w]
                )
                cv2.rectangle(img, (x, y), (x + w, y + h), (255, 0, 0), 2)
                cv2.imshow('Capture Faces - Press q to quit', img)

            if cv2.waitKey(100) & 0xFF == ord('q') or sampleNum >= 60:
                break

        cam.release()
        cv2.destroyAllWindows()

        # Save student details
        csv_path = "StudentDetails/StudentDetails.csv"
        file_exists = os.path.exists(csv_path) and os.path.getsize(csv_path) > 0
        with open(csv_path, "a+", newline="") as file:
            writer = csv.writer(file)
            if not file_exists:
                writer.writerow(["Id", "Name"])
            writer.writerow([Id, name])

        self.message.config(text=f"Images Saved for ID: {Id}  Name: {name}")

    def TrainImages(self):
        os.makedirs("TrainingImageLabel", exist_ok=True)
        recognizer = cv2.face.LBPHFaceRecognizer_create()
        faces, Ids = self.getImagesAndLabels("TrainingImage")
        if not faces:
            self.message.config(text="No training images found.")
            return
        recognizer.train(faces, np.array(Ids))
        recognizer.save("TrainingImageLabel/Trainner.yml")
        self.message.config(text="Images trained successfully.")

    def getImagesAndLabels(self, path):
        if not os.path.exists(path):
            return [], []
        imagePaths = [os.path.join(path, f) for f in os.listdir(path)]
        faces, Ids = [], []
        for imagePath in imagePaths:
            try:
                gray_img = Image.open(imagePath).convert('L')
                imageNp = np.array(gray_img, 'uint8')
                Id = int(os.path.split(imagePath)[-1].split(".")[1])
                faces.append(imageNp)
                Ids.append(Id)
            except Exception:
                # skip any corrupted or unexpected files
                continue
        return faces, Ids

    def get_current_session(self):
        if not os.path.exists("session_counter.txt"):
            with open("session_counter.txt", "w") as f:
                f.write("1")
            return 1
        with open("session_counter.txt", "r") as f:
            return int(f.read())

    def increment_session(self):
        current = self.get_current_session()
        with open("session_counter.txt", "w") as f:
            f.write(str(current + 1))
        return current

    def TrackImages(self):
        # Load recognizer and student details
        if not os.path.exists("TrainingImageLabel/Trainner.yml"):
            messagebox.showerror("Error", "No trained model found. Train images first.")
            return
        if not os.path.exists("StudentDetails/StudentDetails.csv"):
            messagebox.showerror("Error", "No StudentDetails.csv found. Take images first.")
            return

        recognizer = cv2.face.LBPHFaceRecognizer_create()
        recognizer.read("TrainingImageLabel/Trainner.yml")
        faceCascade = cv2.CascadeClassifier("haarcascade_frontalface_default.xml")
        df = pd.read_csv("StudentDetails/StudentDetails.csv")

        cam = cv2.VideoCapture(1)
        font = cv2.FONT_HERSHEY_SIMPLEX
        attendance = pd.DataFrame(columns=["Id", "Name", "Date", "Time"])

        while True:
            ret, im = cam.read()
            if not ret:
                break
            gray = cv2.cvtColor(im, cv2.COLOR_BGR2GRAY)
            faces = faceCascade.detectMultiScale(gray, 1.2, 5)

            for x, y, w, h in faces:
                Id, conf = recognizer.predict(gray[y:y + h, x:x + w])
                if conf < 60:
                    ts = time.time()
                    date_str = datetime.datetime.fromtimestamp(ts).strftime('%Y-%m-%d')
                    time_str = datetime.datetime.fromtimestamp(ts).strftime('%H:%M:%S')
                    name = df.loc[df['Id'] == Id]['Name'].values[0]
                    attendance.loc[len(attendance)] = [Id, name, date_str, time_str]
                    upload_attendance_to_supabase(Id, name, f"{date_str} {time_str}")
                    label_text = f"{Id} - {name}"
                else:
                    label_text = "Unknown"

                cv2.rectangle(im, (x, y), (x + w, y + h), (255, 0, 0), 2)
                cv2.putText(im, label_text, (x, y + h + 20),
                            font, 0.7, (255, 255, 255), 2)

            cv2.imshow("Tracking - Press q to stop", im)
            if cv2.waitKey(1) & 0xFF == ord('q'):
                break

        # Save attendance
        session_number = self.increment_session()
        os.makedirs("Attendance", exist_ok=True)
        file_name = f"Attendance/Session_{session_number}.csv"

        if not attendance.empty:
            attendance.drop_duplicates(['Id'], inplace=True)
            attendance.to_csv(file_name, index=False)

        cam.release()
        cv2.destroyAllWindows()

        # Email CSV to teacher (if email entered)
        email_address = self.email_entry.get().strip()
        if email_address and os.path.exists(file_name) and EMAIL_ADDRESS and EMAIL_PASSWORD:
            try:
                sender_email = EMAIL_ADDRESS
                sender_password = EMAIL_PASSWORD

                msg = MIMEMultipart()
                msg['From'] = sender_email
                msg['To'] = email_address
                msg['Subject'] = f"Attendance Report - Session {session_number}"
                msg.attach(MIMEText("Attached is the attendance report for this session.", 'plain'))

                with open(file_name, "rb") as f:
                    part = MIMEBase('application', 'octet-stream')
                    part.set_payload(f.read())
                    encoders.encode_base64(part)
                    part.add_header(
                        'Content-Disposition',
                        f'attachment; filename={os.path.basename(file_name)}'
                    )
                    msg.attach(part)

                server = smtplib.SMTP('smtp.gmail.com', 587)
                server.starttls()
                server.login(sender_email, sender_password)
                server.sendmail(sender_email, email_address, msg.as_string())
                server.quit()
                messagebox.showinfo("Success", "Attendance report sent to your email!")
            except Exception as e:
                messagebox.showerror("Error", f"Failed to send email: {str(e)}")

        self.message2.config(text=str(attendance))


# ===================== LANDING PAGE (HOME SCREEN) =====================

class LandingPage:
    """
    First screen: shows two cards
    - Register New Student
    - Track Today's Session
    """

    def __init__(self, master):
        self.root = master
        self.root.title("Automated Attendance System")
        self.root.geometry("1280x720")
        self.root.minsize(960, 540)
        self.root.configure(bg="#0b2648")   # deep blue background

        # Title
        title_frame = tk.Frame(self.root, bg="#0b2648")
        title_frame.pack(fill=tk.X, pady=(30, 10))

        title_label = tk.Label(
            title_frame,
            text="Automated Attendance System",
            bg="#0b2648",
            fg="white",
            font=("Segoe UI", 28, "bold")
        )
        title_label.pack()

        subtitle = tk.Label(
            title_frame,
            text="Face Recognition  •  Real-Time Attendance  •  One-Time Registration",
            bg="#0b2648",
            fg="#d0e4ff",
            font=("Segoe UI", 12)
        )
        subtitle.pack(pady=(8, 0))

        # Center cards
        center = tk.Frame(self.root, bg="#0b2648")
        center.pack(expand=True)

        cards = tk.Frame(center, bg="#0b2648")
        cards.pack()

        # Card factory
        def make_card(parent, title, text):
            card = tk.Frame(
                parent,
                bg="#fdfdfd",
                bd=0,
                highlightthickness=0,
                padx=30,
                pady=25
            )
            t = tk.Label(
                card,
                text=title,
                bg="#fdfdfd",
                fg="#2c3e50",
                font=("Segoe UI", 16, "bold")
            )
            t.pack(anchor="center", pady=(0, 8))

            desc = tk.Label(
                card,
                text=text,
                bg="#fdfdfd",
                fg="#555555",
                font=("Segoe UI", 11),
                wraplength=280,
                justify="center"
            )
            desc.pack(anchor="center", pady=(0, 15))

            return card

        # Register card
        reg_card = make_card(
            cards,
            "Register New Student",
            "Enter details, capture images and train the model for new students."
        )
        reg_card.grid(row=0, column=0, padx=25, pady=10)

        reg_btn = tk.Button(
            reg_card,
            text="Go to Register",
            command=self.open_register_window,
            font=("Segoe UI", 11, "bold"),
            bg="#27ae60",
            fg="white",
            activebackground="#219150",
            activeforeground="white",
            bd=0,
            padx=20,
            pady=7,
            cursor="hand2"
        )
        reg_btn.pack(pady=(5, 0))

        # Tracking card
        track_card = make_card(
            cards,
            "Track Today’s Session",
            "Open tracking screen to mark today’s attendance using face recognition."
        )
        track_card.grid(row=0, column=1, padx=25, pady=10)

        track_btn = tk.Button(
            track_card,
            text="Go to Tracking",
            command=self.open_tracking_window,
            font=("Segoe UI", 11, "bold"),
            bg="#27ae60",
            fg="white",
            activebackground="#219150",
            activeforeground="white",
            bd=0,
            padx=20,
            pady=7,
            cursor="hand2"
        )
        track_btn.pack(pady=(5, 0))

        # Footer
        footer = tk.Label(
            self.root,
            text="© 2025 Face-based Attendance System",
            bg="#0b2648",
            fg="#8aa2cc",
            font=("Segoe UI", 10)
        )
        footer.pack(side=tk.BOTTOM, pady=(0, 15))

    def open_register_window(self):
        reg_win = tk.Toplevel(self.root)
        AttendanceManagementSystem(reg_win)

    def open_tracking_window(self):
        track_win = tk.Toplevel(self.root)
        app = AttendanceManagementSystem(track_win)
        app.message.config(text="Enter email (optional) and click 'Track Session' to start.")


# ===================== MAIN =====================

def main():
    root = tk.Tk()
    LandingPage(root)
    root.mainloop()


if __name__ == "__main__":
    main()
