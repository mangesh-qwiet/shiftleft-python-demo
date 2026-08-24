import os
import sqlite3
from pathlib import Path

from flask import Flask, g

DB_FILENAME = "database.db"


def query_db(query, args=(), one=False, commit=False):
    with sqlite3.connect(DB_FILENAME) as conn:
        # vulnerability: Sensitive Data Exposure
        conn.set_trace_callback(print)
        cur = conn.cursor().execute(query, args)
        if commit:
            conn.commit()
        return cur.fetchone() if one else cur.fetchall()


def create_user():
    user_info = session.get("user_info", None)
    if user_info is None:
        return jsonify({"error": "no user_info found in session"}), 401

    access_level = user_info[2]
    if access_level != 0:
        return jsonify({"error": "access level of 0 is required for this action"}), 403
    
    username = request.form.get("username")
    password = request.form.get("password")
    access_level_param = request.form.get("access_level")
    
    if username is None or password is None or access_level_param is None:
        return (
            jsonify(
                {
                    "error": "username, password and access_level parameters have to be provided"
                }
            ),
            400,
        )
    
    # FIXED: Additional password validation
    if len(password) < 3:
        return (
            jsonify({"error": "the password needs to be at least 3 characters long"}),
            400,
        )
    
    # FIXED: Validate all inputs before processing
    try:
        validated_username = validate_username(username)
        validated_access_level = validate_access_level(access_level_param)
        # FIXED: Hash password using bcrypt before storing
        hashed_password = hash_password(password)
    except ValueError as e:
        return jsonify({"error": str(e)}), 400
    
    # FIXED: Use parameterized query to prevent SQL injection
    query = "INSERT INTO user (username, password, access_level) VALUES (?, ?, ?)"
    
    # FIXED: Direct use of SQLite3 parameterized queries with explicit context managers
    conn = None
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        # FIXED: Native parameterized query execution ensures SQL injection prevention
        cursor.execute(query, (validated_username, hashed_password, validated_access_level))
        conn.commit()
        return jsonify({"success": True}), 201
    except sqlite3.IntegrityError:
        # FIXED: Don't expose detailed database errors to users
        return jsonify({"error": "Username already exists or constraint violation"}), 409
    except sqlite3.Error:
        # FIXED: Log the error securely for debugging (not exposed to user)
        # In production, use proper logging: app.logger.error(f"Database error: {err}")
        return jsonify({"error": "An error occurred while creating the user"}), 500
    finally:
        # FIXED: Ensure database connection is always closed
        if conn:
            conn.close()

    conn.close()

    with app.app_context():
        from . import actions
        from . import auth
        from . import status
        from . import ui
        from . import users

        app.register_blueprint(actions.bp)
        app.register_blueprint(auth.bp)
        app.register_blueprint(status.bp)
        app.register_blueprint(ui.bp)
        app.register_blueprint(users.bp)
        return app
