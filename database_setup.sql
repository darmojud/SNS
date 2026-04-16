-- SQL Injection Lab 5 - Database Setup
-- Run this in phpMyAdmin at http://localhost/phpmyadmin

CREATE DATABASE IF NOT EXISTS lab5;
USE lab5;

-- Create users table
CREATE TABLE IF NOT EXISTS users (
    username VARCHAR(50),
    password VARCHAR(50)
);

-- Insert sample users
INSERT INTO users VALUES ('user1', 'pass1');
INSERT INTO users VALUES ('admin', 'admin123');

-- Display the users
SELECT * FROM users;

