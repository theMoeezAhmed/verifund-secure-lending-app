# VeriFund: Secure FinTech Lending App

VeriFund is a secure, mock peer-to-peer (P2P) lending platform built with Python and Flask. This project was developed for a university cybersecurity assignment to demonstrate the practical implementation and manual testing of critical, defense-oriented security features in a FinTech context.

The application allows users to register, log in, request mock loans, and fund loans from other users, with all core actions being logged and sensitive data being protected.



## 🛡️ Core Security Features

This application was built specifically to include and test the following security features as required by the assignment:

* **User Registration & Login:** Secure user authentication with password hashing.
* **Password Hashing (Bcrypt):** All user passwords are securely hashed and salted using `Flask-Bcrypt`, preventing plaintext password storage (Test #7).
* **Password Validation:** Enforces strong password rules (minimum 8 characters) during registration (Test #2).
* **Input Validation:** All user input forms (login, registration, loan requests) are validated using `Flask-WTF` to prevent common vulnerabilities like XSS and Injection (Test #1, #3, #10, #12).
* **Secure Session Management:** Uses `Flask-Login` for secure session handling, including idle session timeouts (Test #5) and protection against unauthorized access (Test #4).
* **Data Encryption (Fernet):** Sensitive data (the "Reason for Loan" field) is fully encrypted using the `cryptography` library (Fernet) before being stored in the database (Test #18).
* **Audit / Activity Logs:** Tracks all significant user actions (login, logout, loan creation, funding, profile updates) and displays them on the dashboard.
* **Access Control:** Business logic prevents users from performing unauthorized actions, such as funding their own loan request (Test #14).
* **Secure File Upload Validation:** Restricts file uploads to a strict whitelist of file types (`.pdf`, `.png`, `.jpg`, etc.) and sanitizes filenames (Test #8).
* **Login Attempt Lockout:** Automatically locks an account for 15 minutes after 5 consecutive failed login attempts to mitigate brute-force attacks (Test #16).
* **Secure Error Handling:** Provides generic, user-friendly 404 and 500 error pages in production mode (`debug=False`) to prevent leaking stack traces or sensitive system information (Test #9, #17).
* **CSRF Protection:** `Flask-WTF` provides Cross-Site Request Forgery (CSRF) protection by default for all forms.

## 🛠️ Tech Stack

* **Backend:** Python 3, Flask
* **Database:** SQLAlchemy (with SQLite for simplicity)
* **Security & Forms:** Flask-Login, Flask-Bcrypt, Flask-WTF
* **Encryption:** `cryptography` (Fernet symmetric encryption)
* **Frontend:** Tailwind CSS (loaded via a CDN for simplicity)

## 🚀 How to Run This Project

1.  **Clone the repository (or download the ZIP):**
    ```bash
    git clone [https://github.com/YourUsername/verifund-secure-lending-app.git](https://github.com/YourUsername/verifund-secure-lending-app.git)
    cd verifund-secure-lending-app
    ```

2.  **Create and activate a virtual environment:**
    ```bash
    # For macOS/Linux
    python3 -m venv venv
    source venv/bin/activate

    # For Windows
    python -m venv venv
    venv\Scripts\activate
    ```

3.  **Install the required dependencies:**
    ```bash
    pip install -r requirements.txt
    ```

4.  **Run the application:**
    ```bash
    python app.py
    ```

5.  **Open the app in your browser:**
    Navigate to `http://127.0.0.1:5000`

## 🧪 Cybersecurity Test Plan

This application was designed to be manually tested against the `Cybersecurity_Test_Plan.md` file included in this repository.

The 20-point test plan provides step-by-step instructions to verify every security feature listed above, from SQL Injection and XSS to session expiry and encrypted data verification.
