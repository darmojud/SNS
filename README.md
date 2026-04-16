# SQL Injection Attack and Defense - Lab 5

## Team Members

- **Member A**: Setup & Insecure App Development (Phase 1)
- **Member B**: Offensive Security - Attack Implementation (Phase 2)
- **Member C**: Defensive Security - Secure App & Documentation (Phase 3)

## Project Overview

This project demonstrates SQL injection vulnerabilities and their mitigation techniques through two web applications:

1. **vulnerable_app**: An intentionally insecure login system
2. **secure_app**: A hardened version with proper security measures

---

## Phase 1: Setup & Insecure App (COMPLETED)

### Prerequisites

- XAMPP (Apache + MySQL + PHP)
- Web browser
- Text editor

### Installation Steps

#### 1. Install XAMPP

- Download XAMPP from [https://www.apachefriends.org](https://www.apachefriends.org)
- Install and launch XAMPP Control Panel
- Start **Apache** and **MySQL** services

#### 2. Setup Project Files

```bash
# Copy the project to XAMPP's htdocs directory
# Windows: C:\xampp\htdocs\lab5
# macOS: /Applications/XAMPP/htdocs/lab5
# Linux: /opt/lampp/htdocs/lab5
```

#### 3. Create Database

1. Open phpMyAdmin: `http://localhost/phpmyadmin`
2. Run the SQL commands from `database_setup.sql`:

```sql
CREATE DATABASE IF NOT EXISTS lab5;
USE lab5;

CREATE TABLE IF NOT EXISTS users (
    username VARCHAR(50),
    password VARCHAR(50)
);

INSERT INTO users VALUES ('user1', 'pass1');
INSERT INTO users VALUES ('admin', 'admin123');
```

#### 4. Access the Application

- Vulnerable App: `http://localhost/lab5/vulnerable_app/`
- Test credentials:
  - Username: `user1` | Password: `pass1`
  - Username: `admin` | Password: `admin123`

---

## Project Structure

```
lab5/
├── database_setup.sql          # Database creation script
├── README.md                   # This file
├── vulnerable_app/             # Phase 1: Insecure application
│   ├── index.php              # Login page
│   ├── authentication.php     # Vulnerable authentication logic
│   ├── connection.php         # Database connection
│   └── style.css              # Styling
├── secure_app/                # Phase 3: Secure application (TBD)
│   ├── index.php
│   ├── authentication.php
│   └── connection.php
├── Screenshots/               # Attack demonstrations (TBD)
└── SECURITY.md               # Security documentation (TBD)
```

---

## Vulnerable Application Details

### Files Created (Phase 1)

#### 1. `connection.php`

- Establishes MySQL database connection
- Uses default XAMPP credentials (root with no password)
- Connects to `lab5` database

#### 2. `index.php`

- HTML login form with username and password fields
- Displays error/success messages
- Shows test credentials for convenience
- Includes warning about intentional vulnerabilities

#### 3. `authentication.php`

- **INTENTIONALLY VULNERABLE** SQL query:
  ```php
  $sql = "SELECT * FROM users WHERE username='$username' AND password='$password'";
  ```
- Direct string concatenation without sanitization
- Displays executed SQL query for educational purposes
- Shows SQL errors to help with error-based injection
- Displays all matched user records

#### 4. `style.css`

- Modern, responsive design
- Gradient background
- Clean form styling
- Color-coded message boxes

### Vulnerabilities Introduced

The vulnerable application contains the following intentional security flaws:

1. **SQL Injection**: Direct concatenation of user input into SQL queries
2. **No Input Validation**: Accepts any input without sanitization
3. **Error Disclosure**: Displays SQL errors to users
4. **Query Exposure**: Shows the executed SQL query
5. **Plain Text Passwords**: Stores passwords without hashing

---

## Testing Normal Functionality

### Test Case 1: Valid Login

1. Navigate to `http://localhost/lab5/vulnerable_app/`
2. Enter username: `user1`
3. Enter password: `pass1`
4. Click "Login"
5. **Expected Result**: Login successful, displays welcome message

### Test Case 2: Invalid Login

1. Enter username: `wronguser`
2. Enter password: `wrongpass`
3. Click "Login"
4. **Expected Result**: Login failed message

---

## Next Steps

### Phase 2: Offensive Security (Member B)

- [ ] Authentication bypass attacks
- [ ] UNION-based SQL injection
- [ ] Blind SQL injection
- [ ] Database modification attacks
- [ ] Screenshot documentation

### Phase 3: Defensive Security (Member C)

- [ ] Implement prepared statements
- [ ] Add password hashing
- [ ] Input validation
- [ ] Error suppression
- [ ] Create SECURITY.md documentation

---

## Important Notes

**WARNING**: This application is intentionally vulnerable and should NEVER be deployed in a production environment.

**Educational Purpose**: This project is for learning about SQL injection vulnerabilities and their prevention.

**No Copying**: Ensure all code is original. Duplicate submissions result in zero marks for both parties.

---

## Resources

- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [PHP Prepared Statements](https://www.php.net/manual/en/mysqli.quickstart.prepared-statements.php)
- [SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

---

## Submission Checklist

- [X] Database setup script
- [X] vulnerable_app/ directory with all files
- [X] Normal login functionality working
- [ ] Attack demonstrations (Phase 2)
- [ ] secure_app/ directory (Phase 3)
- [ ] Screenshots/ directory
- [ ] SECURITY.md documentation
- [ ] Final .zip file

---

**Last Updated**: Phase 1 Complete
**Status**: Ready for Phase 2 (Attack Implementation)
