# REAL-TIME-ATTENDANCE-AUTOMATION-SYSTEM
Project Description

The Real-Time Face Recognition Attendance System is an end-to-end intelligent attendance automation solution built using Python, OpenCV, Tkinter, Supabase, and Gmail SMTP. It replaces traditional manual attendance methods with a fast, secure, and AI-driven system capable of detecting, recognizing, and recording student presence in real time.

This project captures student face images, trains a recognition model, identifies students during class, and automatically marks attendance into the database. To maintain high security, the system includes a first-time login OTP verification module where users verify their identity using a Gmail-based OTP before accessing any features. Attendance data is securely stored in Supabase (PostgreSQL) and can be automatically emailed as CSV reports.

The project is designed as a modular, production-ready application with a clean folder structure containing separate components for UI, face recognition, caching, Supabase storage, OTP handling, and email automation.

✨ Key Features
🔹 1. Real-Time Face Detection & Recognition

Uses Haar Cascade for face detection

LBPH (Local Binary Patterns Histogram) model for robust recognition

Works efficiently in real-time even on standard webcams

🔹 2. OTP-Based Authentication (Gmail SMTP)

First-time users must verify via a 6-digit OTP

OTP stored securely with expiry time

Prevents unauthorized use of the application

🔹 3. Modular Architecture (Production-Ready)

Clean separation into ui, services, and config folders

Easy to extend, debug, and integrate with other systems

🔹 4. Supabase Integration (Cloud Database)

Stores student details and attendance records

Ensures persistent, cloud-synced data

Secure access via environment variables

🔹 5. Automated Email Attendance Reports

Generates daily/weekly/monthly CSV reports

Emails report to admin with a single click

Supports attachments via EmailMessage API

🔹 6. User-Friendly Tkinter GUI

Simple and intuitive interface

Buttons for Register → Train → Track → Attendance Report

Live webcam preview

🔹 7. Automatic Dataset Creation & Training

Captures face dataset per user ID

Stores in a standardized directory

One-click training of LBPH model

🔹 8. Error Handling & Validation

Prevents invalid student IDs and names

Prevents training without dataset

Prevents tracking without trained model

How the System Works
1️⃣ Student Registration

Enter ID & Name

Capture 100–200 face images

Images stored in /dataset

2️⃣ Model Training

LBPH model is trained on collected images

Model saved as trainer.yml

3️⃣ Real-Time Recognition

Webcam reads live frames

Detects face → identifies student ID

Attendance instantly marked in Supabase + local CSV

4️⃣ Email Reporting

Admin can export report

CSV file emailed using a Gmail App Password

5️⃣ Secure Access via OTP

When the system is run for the first time:

Sends OTP to admin Gmail

User enters OTP

System unlocks

Tech Stack

Component	Technology

GUI	Tkinter

Face Detection	     OpenCV Haar Cascade

Face Recognition	   LBPH (OpenCV)

Backend Database	   Supabase (PostgreSQL)

Email Automation	   Gmail SMTP + App Password

Dataset Management	 Python, NumPy, 

Cloud Integration  	 Supabase Python 

Security	           OTP  Verification, SSL

Why This Project Is Unique

Fully modular, extendable, and deployable

Combines AI + Cloud + Security in one solution

Production-ready architecture

Accurate attendance tracking with automated reporting

Easy to integrate with college ERP systems

Use Cases

Schools & Colleges

Office or Lab Attendance

Training Centers

Secure Access Control Systems

Automated Check-In Systems
