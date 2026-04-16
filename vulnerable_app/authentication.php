<?php

ob_start();
?>
<!DOCTYPE html>
<html>
<head>
    <title>Authentication Result</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 20px; }
        .container { max-width: 800px; margin: 0 auto; }
    </style>
</head>
<body>
<div class="container">
<?php

// Include database connection
include 'connection.php';

// Get username and password from POST request
$username = isset($_POST['username']) ? $_POST['username'] : '';
$password = isset($_POST['password']) ? $_POST['password'] : '';

// VULNERABLE SQL QUERY - Intentionally insecure!
// This query is susceptible to SQL injection attacks
$sql = "SELECT * FROM users WHERE username='$username' AND password='$password'";

// Display the SQL query for debugging (helps with attack demonstration)
echo "<div style='background: #f0f0f0; padding: 10px; margin: 20px 0; border: 1px solid #ccc;'>";
echo "<strong>Executed SQL Query:</strong><br>";
echo "<code>" . htmlspecialchars($sql) . "</code>";
echo "</div>";

// Check if the query contains multiple statements (for database modification attacks)
if (strpos($sql, ';') !== false) {

    if ($conn->multi_query($sql)) {
        $query_count = 0;
        do {
            $query_count++;
            // Store first result set
            if ($result = $conn->store_result()) {
                if ($query_count == 1 && $result->num_rows > 0) {
                    // First query (SELECT) returned results
                    $row = $result->fetch_assoc();
                    $logged_in_user = $row['username'];
                    
                    echo "<div style='background: #d4edda; padding: 20px; margin: 20px 0; border: 1px solid #c3e6cb; color: #155724;'>";
                    echo "<h2>Login Successful!</h2>";
                    echo "<p>Welcome, <strong>" . htmlspecialchars($logged_in_user) . "</strong></p>";
                    echo "<p>You have successfully logged in to the system.</p>";
                    echo "</div>";
                    
                    // Display all matched users
                    echo "<div style='background: #fff3cd; padding: 20px; margin: 20px 0; border: 1px solid #ffeaa7;'>";
                    echo "<h3>Matched User Records:</h3>";
                    echo "<table border='1' cellpadding='10' style='border-collapse: collapse;'>";
                    echo "<tr><th>Username</th><th>Password</th></tr>";
                    
                    $result->data_seek(0);
                    while ($row = $result->fetch_assoc()) {
                        echo "<tr>";
                        echo "<td>" . htmlspecialchars($row['username']) . "</td>";
                        echo "<td>" . htmlspecialchars($row['password']) . "</td>";
                        echo "</tr>";
                    }
                    echo "</table>";
                    echo "</div>";
                }
                $result->free();
            }
            
            // Check for more results
            if ($conn->more_results()) {
                // Move to next result
            }
        } while ($conn->next_result());
        
        // Display success message for database modification
        echo "<div style='background: #d4edda; padding: 20px; margin: 20px 0; border: 1px solid #c3e6cb; color: #155724;'>";
        echo "<h3>Database Modification Executed!</h3>";
        echo "<p>Executed " . $query_count . " SQL statement(s).</p>";
        echo "</div>";
        
    } else {
        // Multi-query failed
        echo "<div style='background: #f8d7da; padding: 20px; margin: 20px 0; border: 1px solid #f5c6cb; color: #721c24;'>";
        echo "<h3>SQL Error:</h3>";
        echo "<pre>" . htmlspecialchars($conn->error) . "</pre>";
        echo "</div>";
    }
} else {
    // Single query execution (normal case)
    $result = $conn->query($sql);
    
    // Check if query executed successfully
    if ($result === false) {
        // Query failed - display error
        echo "<div style='background: #f8d7da; padding: 20px; margin: 20px 0; border: 1px solid #f5c6cb; color: #721c24;'>";
        echo "<h3>SQL Error:</h3>";
        echo "<pre>" . htmlspecialchars($conn->error) . "</pre>";
        echo "</div>";
    } elseif ($result->num_rows > 0) {
        // Login successful
        $row = $result->fetch_assoc();
        $logged_in_user = $row['username'];
        
        echo "<div style='background: #d4edda; padding: 20px; margin: 20px 0; border: 1px solid #c3e6cb; color: #155724;'>";
        echo "<h2>Login Successful!</h2>";
        echo "<p>Welcome, <strong>" . htmlspecialchars($logged_in_user) . "</strong></p>";
        echo "<p>You have successfully logged in to the system.</p>";
        echo "</div>";
        
        // Display all matched users (useful for demonstrating UNION attacks)
        echo "<div style='background: #fff3cd; padding: 20px; margin: 20px 0; border: 1px solid #ffeaa7;'>";
        echo "<h3>Matched User Records:</h3>";
        echo "<table border='1' cellpadding='10' style='border-collapse: collapse;'>";
        echo "<tr><th>Username</th><th>Password</th></tr>";
        
        // Reset result pointer and display all rows
        $result->data_seek(0);
        while ($row = $result->fetch_assoc()) {
            echo "<tr>";
            echo "<td>" . htmlspecialchars($row['username']) . "</td>";
            echo "<td>" . htmlspecialchars($row['password']) . "</td>";
            echo "</tr>";
        }
        echo "</table>";
        echo "</div>";
        
    } else {
        // Login failed - query executed but no rows returned
        echo "<div style='background: #f8d7da; padding: 20px; margin: 20px 0; border: 1px solid #f5c6cb; color: #721c24;'>";
        echo "<h2>Login Failed!</h2>";
        echo "<p>Invalid username or password.</p>";
        echo "<p><em>Note: The query executed successfully but returned 0 rows.</em></p>";
        echo "</div>";
    }
}

// Link back to login page
echo "<div style='text-align: center; margin: 20px 0;'>";
echo "<a href='index.php' style='padding: 10px 20px; background: #007bff; color: white; text-decoration: none; border-radius: 5px;'>Back to Login</a>";
echo "</div>";

// Close connection
$conn->close();
?>
</div>
</body>
</html>
<?php
ob_end_flush();
?>

