from flask import Flask, render_template, request, redirect
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta

app = Flask(__name__)
app.config['SECRET_KEY'] = 'techhub-secret'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///users.db'

db = SQLAlchemy(app)

login_manager = LoginManager()
login_manager.init_app(app)


# 👤 User Model
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True)
    password = db.Column(db.String(150))


# 🔐 Login attempts (Anti brute force)
class LoginAttempt(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True)
    attempts = db.Column(db.Integer, default=0)
    blocked_until = db.Column(db.DateTime, nullable=True)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# 🏠 Home
@app.route("/")
def home():
    return render_template("index.html")


# 🐧 Linux
@app.route("/linux")
def linux():
    return render_template("linux.html")


# 📱 Termux
@app.route("/termux")
def termux():
    return render_template("termux.html")


# 🛡 Security
@app.route("/security")
def security():
    return render_template("security.html")


# 📝 Register
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form['username']
        password = request.form['password']

        exist = User.query.filter_by(username=username).first()
        if exist:
            return "این یوزرنیم قبلاً استفاده شده!"

        hashed = generate_password_hash(password)

        user = User(username=username, password=hashed)
        db.session.add(user)
        db.session.commit()

        return redirect("/login")

    return render_template("register.html")


# 🔑 Login (FULL SAFE VERSION)
@app.route("/login", methods=["GET", "POST"])
def login():
    error = None

    if request.method == "POST":
        username = request.form['username']
        password = request.form['password']

        user = User.query.filter_by(username=username).first()

        attempt = LoginAttempt.query.filter_by(username=username).first()

        if not attempt:
            attempt = LoginAttempt(username=username, attempts=0)
            db.session.add(attempt)
            db.session.commit()

        # ⛔ Block check
        if attempt.blocked_until and datetime.now() < attempt.blocked_until:
            return "⛔ حساب موقتاً قفل است"

        # ✔ Success login
        if user and check_password_hash(user.password, password):
            attempt.attempts = 0
            attempt.blocked_until = None
            db.session.commit()

            login_user(user)
            return redirect("/dashboard")

        # ❌ Wrong login
        attempt.attempts += 1

        if attempt.attempts >= 5:
            attempt.blocked_until = datetime.now() + timedelta(seconds=60)
            attempt.attempts = 0

        db.session.commit()

        error = "نام کاربری یا رمز اشتباه است!"

    return render_template("login.html", error=error)


# 📊 Dashboard
@app.route("/dashboard")
@login_required
def dashboard():
    return render_template("dashboard.html", user=current_user)


# 🛑 Logout
@app.route("/logout")
@login_required
def logout():
    logout_user()
    return redirect("/")


# 🧠 Create DB tables
import os

if __name__ == "__main__":
    with app.app_context():
        db.create_all()

    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
