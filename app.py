from flask import Flask, request, render_template, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
import os

# MFA imports
import pyotp

# ----------------------------------------------------
# APP SETUP
# ----------------------------------------------------
app = Flask(__name__, template_folder="web_interface", instance_relative_config=True)
app.config["SECRET_KEY"] = "supersecret"

# Correct DB path inside instance folder
db_path = os.path.join(app.instance_path, "users.db")
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///" + db_path
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)

# ----------------------------------------------------
# DATABASE MODEL
# ----------------------------------------------------
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String(50))
    last_name = db.Column(db.String(50))
    username = db.Column(db.String(50), unique=True)
    password_hash = db.Column(db.String(128))
    mfa_secret = db.Column(db.String(32))
    mfa_enabled = db.Column(db.Boolean, default=False)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)


# ----------------------------------------------------
# ROUTES
# ----------------------------------------------------

@app.route("/")
def home():
    return redirect("/login")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]

        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            # After password match → go to MFA page
            return redirect(url_for("mfa_verify_page", username=username))

        flash("Invalid username or password", "error")
        return redirect("/login")

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        first_name = request.form["first-name"]
        last_name = request.form["last-name"]
        username = request.form["username"]
        password = request.form["password"]

        # Check if user exists
        if User.query.filter_by(username=username).first():
            flash("Username already taken!", "error")
            return redirect("/register")

        # Create user with MFA secret
        user = User(
            first_name=first_name,
            last_name=last_name,
            username=username,
            mfa_secret=pyotp.random_base32()
        )
        user.set_password(password)

        db.session.add(user)
        db.session.commit()

        flash("Registration successful!", "success")
        return redirect(url_for("mfa_setup", username=username))

    return render_template("register.html")


# ----------------------------------------------------
# MFA SETUP (SHOW SECRET CODE)
# ----------------------------------------------------

@app.route("/mfa-setup/<username>")
def mfa_setup(username):
    user = User.query.filter_by(username=username).first_or_404()

    # Get their secret
    secret = user.mfa_secret

    return render_template("mfa_setup.html", username=username, secret=secret)



# ----------------------------------------------------
# MFA VERIFY PAGE (user enters 6 digit code)
# ----------------------------------------------------

@app.route("/mfa/<username>")
def mfa_verify_page(username):
    return render_template("mfa_verify.html", username=username)


@app.route("/mfa-verify", methods=["POST"])
def mfa_verify():
    username = request.form["username"]
    code = request.form["token"]

    user = User.query.filter_by(username=username).first_or_404()
    totp = pyotp.TOTP(user.mfa_secret)

    if totp.verify(code):
        flash("MFA success — You are logged in!", "success")
        return "You are logged in!"
    else:
        flash("Invalid MFA code!", "error")
        return redirect(url_for("mfa_verify_page", username=username))

    
# ----------------------------------------------------
# DATABASE CREATION
# ----------------------------------------------------
if __name__ == "__main__":
    with app.app_context():
        os.makedirs(app.instance_path, exist_ok=True)
        if not os.path.exists(db_path):
            db.create_all()
            print("Database created at", db_path)

    app.run(debug=True)
