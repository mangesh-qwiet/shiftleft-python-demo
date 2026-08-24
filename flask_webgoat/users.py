import sqlite3

from flask import Blueprint, jsonify, session, request

from . import query_db

bp = Blueprint("users", __name__)

# FIXED: Centralized access level definitions for consistency and maintainability
VALID_ACCESS_LEVELS = {'admin': 0, 'moderator': 1, 'user': 2}

    user_info = session.get("user_info", None)
def validate_username(username):
    # FIXED: Input validation - Allow only alphanumeric characters (removed underscore to prevent SQL LIKE wildcards)
    if not username or not isinstance(username, str):
        raise ValueError("Username must be a non-empty string")
    if len(username) > 50:
        raise ValueError("Username too long (max 50 characters)")
    # FIXED: Removed underscore from allowed characters to prevent SQL wildcard exploitation
    if not re.match(r'^[a-zA-Z0-9]{3,50}$', username):
        raise ValueError("Invalid username format. Use only letters and numbers (3-50 characters)")
def validate_access_level(level):
    # FIXED: Input validation using centralized whitelist approach
    try:
        level_int = int(level)
    except (ValueError, TypeError):
        raise ValueError("Access level must be a valid integer")
    # FIXED: Validate against centralized VALID_ACCESS_LEVELS values
    if level_int not in VALID_ACCESS_LEVELS.values():
def hash_password(password):
    # FIXED: Using bcrypt with automatic salt generation and appropriate work factor (12 rounds)
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode(), salt).decode('utf-8')

            ),
def get_db_connection():
    # FIXED: Helper method for database connection management
    return sqlite3.connect('database.db')

        return (
            jsonify({"error": "the password needs to be at least 3 characters long"}),
            402,
        )

    # vulnerability: SQL Injection
    query = (
        "INSERT INTO user (username, password, access_level) VALUES ('%s', '%s', %d)"
        % (username, password, int(access_level))
    )

    try:
        query_db(query, [], False, True)
        return jsonify({"success": True})
    except sqlite3.Error as err:
        return jsonify({"error": "could not create user:" + err})
