from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = "supersecretkey"

DATABASE = "app.db"

# ---------------------------
# DATABASE SETUP
# ---------------------------
def init_db():
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    # Users table
    c.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT,
            password TEXT NOT NULL
        )
    ''')
    # Admin table
    c.execute('''
        CREATE TABLE IF NOT EXISTS admins (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

init_db()


# ---------------------------
# HELPER FUNCTIONS
# ---------------------------
def get_user(username):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("SELECT * FROM users WHERE username=?", (username,))
    user = c.fetchone()
    conn.close()
    return user

def get_admin(username):
    conn = sqlite3.connect(DATABASE)
    c = conn.cursor()
    c.execute("SELECT * FROM admins WHERE username=?", (username,))
    admin = c.fetchone()
    conn.close()
    return admin


# ---------------------------
# WELCOME PAGE
# ---------------------------
@app.route('/')
def welcome_page():
    return render_template('welcome_page.html')


# ---------------------------
# REGISTRATION ROUTES
# ---------------------------
@app.route('/registration_user', methods=['GET', 'POST'])
def registration_user():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form.get('email', '')
        password = request.form['password']
        confirm_password = request.form.get('confirm_password', password)

        if password != confirm_password:
            flash("Passwords do not match", "error")
            return redirect(url_for('registration_user'))

        if get_user(username):
            flash("Username already exists", "error")
            return redirect(url_for('registration_user'))

        hashed_password = generate_password_hash(password)
        conn = sqlite3.connect(DATABASE)
        c = conn.cursor()
        c.execute("INSERT INTO users (username, email, password) VALUES (?, ?, ?)",
                  (username, email, hashed_password))
        conn.commit()
        conn.close()

        session['user'] = username
        return redirect(url_for('user_dashboard', section='home'))

    return render_template('registration_user.html')


@app.route('/registration_admin', methods=['GET', 'POST'])
def registration_admin():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        confirm_password = request.form.get('confirm_password', password)

        if password != confirm_password:
            flash("Passwords do not match", "error")
            return redirect(url_for('registration_admin'))

        if get_admin(username):
            flash("Admin username already exists", "error")
            return redirect(url_for('registration_admin'))

        hashed_password = generate_password_hash(password)
        conn = sqlite3.connect(DATABASE)
        c = conn.cursor()
        c.execute("INSERT INTO admins (username, password) VALUES (?, ?)",
                  (username, hashed_password))
        conn.commit()
        conn.close()

        session['admin'] = username
        return redirect(url_for('admin_dashboard', section='home'))

    return render_template('registration_admin.html')


# ---------------------------
# LOGIN ROUTES
# ---------------------------
@app.route('/login_user', methods=['GET', 'POST'])
def login_user():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = get_user(username)

        if user and check_password_hash(user[3], password):
            session['user'] = username
            return redirect(url_for('user_dashboard', section='home'))
        else:
            flash("Invalid credentials", "error")
            return redirect(url_for('login_user'))

    return render_template('login_user.html')


@app.route('/login_admin', methods=['GET', 'POST'])
def login_admin():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        admin = get_admin(username)

        if admin and check_password_hash(admin[2], password):
            session['admin'] = username
            return redirect(url_for('admin_dashboard', section='home'))
        else:
            flash("Invalid credentials", "error")
            return redirect(url_for('login_admin'))

    return render_template('login_admin.html')


# ---------------------------
# DASHBOARDS (Single route with sections)
# ---------------------------
@app.route('/user_dashboard')
@app.route('/user_dashboard/<section>')
def user_dashboard(section='home'):
    if 'user' not in session:
        return redirect(url_for('login_user'))
    # section can be: home, feedback, analysis, ratings, topcomplaints
    return render_template('user_dashboard.html', section=section)


@app.route('/admin_dashboard')
@app.route('/admin_dashboard/<section>')
def admin_dashboard(section='home'):
    if 'admin' not in session:
        return redirect(url_for('login_admin'))
    # section can be: home, feedback, commonproblems, peoplerating, analysis
    return render_template('admin_dashboard.html', section=section)


# ---------------------------
# LOGOUT
# ---------------------------
@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out successfully", "info")
    return redirect(url_for('welcome_page'))


# ---------------------------
# RUN APP
# ---------------------------
if __name__ == "__main__":
    app.run(debug=True)
