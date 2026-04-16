# Screenshots Directory

This directory contains all screenshots for the SQL Injection Lab 5 assignment.

## Phase 1 Screenshots (Member A)

### Required Screenshots:
1. **01_database_before.png** - Database state before any attacks
   - Show phpMyAdmin with lab5 database
   - Display users table with original 2 records
   - Clearly visible: user1/pass1 and admin/admin123

2. **02_normal_login.png** - Successful normal login
   - Login page with valid credentials entered
   - Or successful login result page

3. **03_sql_query_display.png** - SQL query visibility
   - Screenshot showing the executed SQL query
   - Demonstrates the vulnerability feature

## Phase 2 Screenshots (Member B - To Be Added)

### Attack Demonstrations:
4. **04_auth_bypass_payload.png** - Authentication bypass attack
   - Show the SQL injection payload used
   - Example: `admin' OR '1'='1`

5. **05_auth_bypass_success.png** - Successful bypass
   - Login successful without knowing password

6. **06_union_attack_payload.png** - UNION-based injection
   - Show UNION SELECT payload

7. **07_union_attack_result.png** - Data extraction result
   - Multiple users displayed

8. **08_blind_injection_demo.png** - Blind SQL injection
   - Logical condition testing

9. **09_database_before_modification.png** - Before database modification
   - phpMyAdmin showing original data

10. **10_modification_payload.png** - Database modification attack
    - SQL injection payload to INSERT or UPDATE

11. **11_database_after_modification.png** - After database modification
    - phpMyAdmin showing modified data
    - New user added OR admin password changed

## Phase 3 Screenshots (Member C - To Be Added)

### Security Verification:
12. **12_secure_app_login.png** - Secure application login page

13. **13_attack_fails_auth_bypass.png** - Auth bypass fails on secure app

14. **14_attack_fails_union.png** - UNION attack fails on secure app

15. **15_no_sql_errors.png** - No SQL errors displayed

16. **16_prepared_statements_code.png** - Code showing prepared statements

## Screenshot Guidelines

### Quality Requirements:
- **Resolution**: Minimum 1280x720 pixels
- **Format**: PNG or JPG
- **Clarity**: Text must be readable
- **Content**: Show relevant information clearly
- **Annotations**: Add arrows or highlights if needed

### What to Include:
- Browser URL bar (showing localhost/lab5/...)
- Relevant form inputs or payloads
- Results or error messages
- Database state (for before/after comparisons)
- Code snippets (if demonstrating fixes)

### What to Avoid:
- Blurry or low-resolution images
- Cropped content that removes context
- Screenshots without visible URLs
- Missing timestamps (if relevant)

## Naming Convention

Format: `##_description.png`
- `##` = Two-digit number (01, 02, 03...)
- `description` = Brief description with underscores
- Extension: `.png` preferred

## Submission Checklist

Phase 1 (Member A):
- [ ] Database before attacks
- [ ] Normal login demonstration
- [ ] SQL query visibility

Phase 2 (Member B):
- [ ] All attack payloads
- [ ] Attack success demonstrations
- [ ] Database modification proof (before & after)

Phase 3 (Member C):
- [ ] Secure app demonstration
- [ ] Failed attack attempts
- [ ] Security features in code

---

**Note**: All screenshots must be original and taken from your own implementation. Screenshots copied from other sources or groups will result in penalties.