<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vulnerable Login System - Lab 5</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <div class="container">
        <div class="login-box">
            <h1>Login System</h1>
            <h3>Vulnerable Application</h3>
            
            <?php
            // Display error message if login failed
            if (isset($_GET['error'])) {
                echo '<div class="error-message">Invalid username or password!</div>';
            }
            
            // Display success message if login succeeded
            if (isset($_GET['success'])) {
                echo '<div class="success-message">Login successful! Welcome, ' . htmlspecialchars($_GET['user']) . '</div>';
            }
            ?>
            
            <form action="authentication.php" method="POST">
                <div class="form-group">
                    <label for="username">Username:</label>
                    <input type="text" id="username" name="username" required>
                </div>
                
                <div class="form-group">
                    <label for="password">Password:</label>
                    <input type="password" id="password" name="password" required>
                </div>
                
                <button type="submit" class="login-btn">Login</button>
            </form>
            
            <div class="info-box">
                <h4>Test Credentials:</h4>
                <p>Username: user1 | Password: pass1</p>
                <p>Username: admin | Password: admin123</p>
            </div>
            
            <div class="warning-box">
                <strong>WARNING:</strong> This is an intentionally vulnerable application.
            </div>
        </div>
    </div>
</body>
</html>

