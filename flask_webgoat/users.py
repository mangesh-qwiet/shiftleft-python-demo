import sqlite3

from flask import Blueprint, jsonify, session, request

from . import query_db

bp = Blueprint("users", __name__)


@bp.route("/create_user", methods=["POST"])
def create_user():
    user_info = session.get("user_info", None)
    if user_info is None:
        return jsonify({"error": "no user_info found in session"}), 401

    access_level = user_info[2]
    if access_level != 0:
        return jsonify({"error": "access level of 0 is required for this action"}), 403
    
    username = request.form.get("username")
    password = request.form.get("password")
    access_level_input = request.form.get("access_level")
    
    if username is None or password is None or access_level_input is None:
        return jsonify({
            "error": "username, password and access_level parameters have to be provided"
        }), 400
    
    if len(password) < 3:
        return jsonify({"error": "the password needs to be at least 3 characters long"}), 400
    
    # Input validation
    if len(username) > 50:
        return jsonify({"error": "username must be 50 characters or less"}), 400
    
    # Validate access_level is a valid integer
    try:
        access_level_value = int(access_level_input)
        if access_level_value < 0 or access_level_value > 10:
            return jsonify({"error": "access_level must be between 0 and 10"}), 400
    except ValueError:
        return jsonify({"error": "access_level must be a valid integer"}), 400
    
    # Hash the password before storing
    hashed_password = generate_password_hash(password, method='pbkdf2:sha256')
    
    # Use parameterized query to prevent SQL injection
    query = "INSERT INTO user (username, password, access_level) VALUES (?, ?, ?)"
    
    try:
        query_db(query, [username, hashed_password, access_level_value], False, True)
        return jsonify({"success": True}), 201
    except sqlite3.IntegrityError:
        return jsonify({"error": "username already exists"}), 409
    except sqlite3.Error as err:
        # Avoid exposing detailed database error messages to users
        return jsonify({"error": "could not create user"}), 500

